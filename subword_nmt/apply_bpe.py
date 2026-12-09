#!/usr/bin/env python
# -*- coding: utf-8 -*-
# Author: Rico Sennrich

"""Use operations learned with learn_bpe.py to encode a new text.
The text will not be smaller, but use only a fixed vocabulary, with rare words
encoded as variable-length sequences of subword units.

Reference:
Rico Sennrich, Barry Haddow and Alexandra Birch (2015). Neural Machine Translation of Rare Words with Subword Units.
Proceedings of the 54th Annual Meeting of the Association for Computational Linguistics (ACL 2016). Berlin, Germany.
"""

from __future__ import unicode_literals, division

import sys
import os
import inspect
import codecs
import io
import argparse
import re
import warnings
import random
import tempfile
from multiprocessing import Pool, cpu_count
from contextlib import contextmanager
import hashlib
import threading
from collections import OrderedDict

_MIB = 1024 * 1024
DEFAULT_CACHE_MAX_ENTRIES = 4096
DEFAULT_CACHE_MAX_BYTES = 3 * _MIB
DEFAULT_COLD_CACHE_ENTRIES = 512
_CACHE_ENTRY_OVERHEAD = 256


def _deep_size(value, seen=None):
    if seen is None:
        seen = set()
    value_id = id(value)
    if value_id in seen:
        return 0
    seen.add(value_id)
    total = sys.getsizeof(value)
    if isinstance(value, (str, bytes, int, float, bool)) or value is None:
        return total
    if isinstance(value, dict):
        for key, item in value.items():
            total += _deep_size(key, seen)
            total += _deep_size(item, seen)
    elif isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            total += _deep_size(item, seen)
    return total


def _digest_vocabulary(vocabulary):
    digest = hashlib.sha256()
    for word in sorted(vocabulary, key=lambda item: repr(item)):
        if isinstance(word, bytes):
            digest.update(b"bytes:")
            digest.update(word)
        else:
            digest.update("text:".encode("utf-8"))
            digest.update(str(word).encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()[:16]


class VersionedVocabulary(set):

    def __init__(self, vocabulary=(), version="vocabulary"):
        super(VersionedVocabulary, self).__init__(vocabulary)
        self.version = version
        self.revision = 0

    def add(self, item):
        if item not in self:
            super(VersionedVocabulary, self).add(item)
            self.revision += 1

    def remove(self, item):
        super(VersionedVocabulary, self).remove(item)
        self.revision += 1

    def discard(self, item):
        if item in self:
            super(VersionedVocabulary, self).discard(item)
            self.revision += 1

    def pop(self):
        item = super(VersionedVocabulary, self).pop()
        self.revision += 1
        return item

    def clear(self):
        if self:
            super(VersionedVocabulary, self).clear()
            self.revision += 1

    def update(self, *iterables):
        before = len(self)
        for iterable in iterables:
            super(VersionedVocabulary, self).update(iterable)
        if len(self) != before:
            self.revision += 1

    def intersection_update(self, *others):
        before = len(self)
        super(VersionedVocabulary, self).intersection_update(*others)
        if len(self) != before:
            self.revision += 1

    def difference_update(self, *others):
        before = len(self)
        super(VersionedVocabulary, self).difference_update(*others)
        if len(self) != before:
            self.revision += 1

    def symmetric_difference_update(self, other):
        before = len(self)
        super(VersionedVocabulary, self).symmetric_difference_update(other)
        if len(self) != before:
            self.revision += 1


class VocabularySnapshot(object):

    __slots__ = ("words", "version", "revision", "digest")

    def __init__(self, vocabulary, version=None, revision=None):
        if isinstance(vocabulary, VocabularySnapshot):
            self.words = vocabulary.words
            self.version = version or vocabulary.version
            self.revision = vocabulary.revision if revision is None else revision
            self.digest = vocabulary.digest
            return

        if isinstance(vocabulary, VersionedVocabulary):
            words = frozenset(vocabulary)
            source_version = vocabulary.version
            source_revision = vocabulary.revision
        else:
            words = frozenset(vocabulary)
            source_version = "vocabulary"
            source_revision = 0

        self.words = words
        self.version = version or source_version
        self.revision = source_revision if revision is None else revision
        self.digest = _digest_vocabulary(words)

    def __contains__(self, item):
        return item in self.words


class _CacheScope(object):

    __slots__ = ("cache", "scope_id")

    def __init__(self, cache, scope_id):
        self.cache = cache
        self.scope_id = scope_id

    def __contains__(self, word):
        try:
            self.cache._get((self.scope_id, word))
        except KeyError:
            return False
        return True

    def __getitem__(self, word):
        return self.cache._get((self.scope_id, word))

    def __setitem__(self, word, value):
        self.cache._put((self.scope_id, word), value)

    def get(self, word, default=None):
        try:
            return self[word]
        except KeyError:
            return default


class BoundedSemanticCache(object):

    def __init__(self, max_entries=DEFAULT_CACHE_MAX_ENTRIES,
                 max_bytes=DEFAULT_CACHE_MAX_BYTES,
                 cold_max_entries=DEFAULT_COLD_CACHE_ENTRIES):
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.cold_max_entries = min(cold_max_entries, max_entries)
        self._lock = threading.RLock()
        self._cold = OrderedDict()
        self._hot = OrderedDict()
        self._bytes = 0
        self.hits = 0
        self.misses = 0
        self.evictions = 0
        self.promotions = 0

    def __getstate__(self):
        state = self.__dict__.copy()
        state["_lock"] = None
        return state

    def __setstate__(self, state):
        self.__dict__.update(state)
        self._lock = threading.RLock()

    def scope(self, scope_id):
        return _CacheScope(self, scope_id)

    def __len__(self):
        with self._lock:
            return len(self._cold) + len(self._hot)

    def memory_usage(self):
        with self._lock:
            return self._bytes

    def stats(self):
        with self._lock:
            return {
                "entries": len(self._cold) + len(self._hot),
                "cold_entries": len(self._cold),
                "hot_entries": len(self._hot),
                "memory_bytes": self._bytes,
                "max_entries": self.max_entries,
                "max_bytes": self.max_bytes,
                "hits": self.hits,
                "misses": self.misses,
                "evictions": self.evictions,
                "promotions": self.promotions,
            }

    def clear(self, scope_id=None):
        with self._lock:
            if scope_id is None:
                self._cold.clear()
                self._hot.clear()
                self._bytes = 0
                return
            for tier in (self._cold, self._hot):
                keys = [key for key in tier if key[0] == scope_id]
                for key in keys:
                    self._remove_locked(tier, key)

    def promote_scope(self, scope_id):
        with self._lock:
            keys = [key for key in self._cold if key[0] == scope_id]
            for key in keys:
                value, cost, uses = self._cold.pop(key)
                self._hot[key] = (value, cost)
            self._evict_locked()

    def _get(self, key):
        with self._lock:
            if key in self._hot:
                value, cost = self._hot[key]
                self._hot.move_to_end(key)
                self.hits += 1
                return value

            if key in self._cold:
                value, cost, uses = self._cold.pop(key)
                uses += 1
                if uses >= 2:
                    self._hot[key] = (value, cost)
                    self.promotions += 1
                else:
                    self._cold[key] = (value, cost, uses)
                self.hits += 1
                return value

            self.misses += 1
            raise KeyError(key)

    def _put(self, key, value):
        with self._lock:
            if key in self._hot:
                _, cost = self._hot.pop(key)
                self._bytes -= cost
            elif key in self._cold:
                _, cost, _ = self._cold.pop(key)
                self._bytes -= cost

            cost = _deep_size(key) + _deep_size(value) + _CACHE_ENTRY_OVERHEAD
            self._bytes += cost
            self._cold[key] = (value, cost, 1)
            self._evict_locked()

    def _remove_locked(self, tier, key):
        entry = tier.pop(key)
        cost = entry[1]
        self._bytes -= cost
        self.evictions += 1

    def _evict_oldest_locked(self):
        if self._cold:
            key = next(iter(self._cold))
            self._remove_locked(self._cold, key)
        elif self._hot:
            key = next(iter(self._hot))
            self._remove_locked(self._hot, key)

    def _evict_locked(self):
        while len(self._cold) > self.cold_max_entries:
            key = next(iter(self._cold))
            self._remove_locked(self._cold, key)

        while len(self._cold) + len(self._hot) > self.max_entries:
            self._evict_oldest_locked()

        while self._bytes > self.max_bytes and (self._cold or self._hot):
            self._evict_oldest_locked()


class SegmentationRequest(object):

    __slots__ = ("request_id", "model_version", "text", "tokens",
                 "vocabulary", "vocabulary_version", "dropout")

    def __init__(self, text=None, tokens=None, model_version=None,
                 vocabulary=None, vocabulary_version=None, request_id=None, dropout=0):
        if text is None and tokens is None:
            raise ValueError("A segmentation request requires text or tokens")
        self.request_id = request_id
        self.model_version = model_version
        self.text = text
        self.tokens = list(tokens) if tokens is not None else None
        self.vocabulary_version = vocabulary_version
        self.dropout = dropout
        if vocabulary is None:
            self.vocabulary = None
        elif isinstance(vocabulary, VocabularySnapshot):
            self.vocabulary = vocabulary
        else:
            self.vocabulary = VocabularySnapshot(
                vocabulary, version=vocabulary_version)


class VersionedBPEWorker(object):

    def __init__(self, max_entries=DEFAULT_CACHE_MAX_ENTRIES,
                 max_bytes=DEFAULT_CACHE_MAX_BYTES,
                 cold_max_entries=DEFAULT_COLD_CACHE_ENTRIES):
        self.cache = BoundedSemanticCache(
            max_entries=max_entries,
            max_bytes=max_bytes,
            cold_max_entries=cold_max_entries)
        self._models = {}
        self._lock = threading.RLock()

    def register_model(self, model_version, codes, **kwargs):
        with self._lock:
            if model_version in self._models:
                raise KeyError("Model version already registered: {0}".format(model_version))
            kwargs.setdefault("cache", self.cache)
            bpe = BPE(codes, model_version=model_version, **kwargs)
            self._models[model_version] = bpe
            return bpe

    def model(self, model_version):
        return self._models[model_version]

    def process(self, request):
        bpe = self._models.get(request.model_version)
        if bpe is None:
            if request.model_version is None and len(self._models) == 1:
                bpe = next(iter(self._models.values()))
            else:
                raise KeyError("Unknown model version: {0}".format(request.model_version))

        if request.text is not None:
            return bpe.process_line(
                request.text,
                dropout=request.dropout,
                vocabulary=request.vocabulary)
        return bpe.segment_tokens(
            request.tokens,
            dropout=request.dropout,
            vocabulary=request.vocabulary)

    def process_batch(self, requests):
        return [self.process(request) for request in requests]

    def warm(self, model_version, tokens, vocabulary=None, vocabulary_version=None):
        bpe = self.model(model_version)
        bpe.warm(tokens, vocabulary=vocabulary,
                 vocabulary_version=vocabulary_version)
        return self

    def stats(self):
        return self.cache.stats()


def _configuration_fingerprint(bpe):
    merge_material = sorted(
        ((tuple(pair), rank) for pair, rank in bpe.bpe_codes.items()),
        key=lambda item: repr(item[0]))
    material = "\x1f".join([
        str(bpe.is_bytes),
        ".".join(str(part) for part in bpe.version),
        bpe.separator if isinstance(bpe.separator, str) else repr(bpe.separator),
        repr(bpe.glossaries),
        repr(merge_material),
    ])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]

class BPE(object):

    def __init__(self, codes, merges=-1, separator='@@', vocab=None, glossaries=None,
                 is_bytes=False, model_version=None, cache=None,
                 cache_max_entries=DEFAULT_CACHE_MAX_ENTRIES,
                 cache_max_bytes=DEFAULT_CACHE_MAX_BYTES,
                 cold_cache_entries=DEFAULT_COLD_CACHE_ENTRIES):

        codes.seek(0)
        offset=1

        # check version information
        if is_bytes:
            firstline = codes.readline()
            self.version = (0, 2)
            offset += 1
        else:
            firstline = codes.readline()
            if firstline.startswith('#version:'):
                self.version = tuple([int(x) for x in re.sub(r'(\.0+)*$','', firstline.split()[-1]).split(".")])
                offset += 1
            else:
                self.version = (0, 1)
                codes.seek(0)


        self.strip_chars = b'\r\n ' if is_bytes else '\r\n '
        self.newline_char = b'\n' if is_bytes else '\n'
        self.split_char = b' ' if is_bytes else ' '

        self.bpe_codes = [tuple(item.strip(self.strip_chars).split(self.split_char)) for (n, item) in enumerate(codes.read().rstrip(self.newline_char).split(self.newline_char)) if (n < merges or merges == -1)]

        for i, item in enumerate(self.bpe_codes):
            if len(item) != 2:
                sys.stderr.write('Error: invalid line {0} in BPE codes file: {1}\n'.format(i+offset, self.split_char.join(item)))
                sys.stderr.write('The line should exist of exactly two subword units, separated by whitespace\n')
                sys.exit(1)

        self.is_bytes = is_bytes

        # some hacking to deal with duplicates (only consider first instance)
        self.bpe_codes = dict([(code,i) for (i,code) in reversed(list(enumerate(self.bpe_codes)))])

        self.bpe_codes_reverse = dict([(pair[0] + pair[1], pair) for pair,i in self.bpe_codes.items()])

        self.separator = separator

        if vocab is None:
            self.vocab = None
        elif isinstance(vocab, (VersionedVocabulary, VocabularySnapshot)):
            self.vocab = vocab
        else:
            self.vocab = VersionedVocabulary(vocab)

        if glossaries:
            if is_bytes:
                glossaries = [item.encode('utf-8') for item in glossaries]
                self.glossaries_regex = re.compile(b'^(' + b'|'.join(glossaries) + b')$')
            else:
                self.glossaries_regex = re.compile('^({})$'.format('|'.join(glossaries)))
        else:
            self.glossaries_regex = None

        self.glossaries = glossaries if glossaries else []

        self.model_version = model_version or "default"
        self.config_fingerprint = _configuration_fingerprint(self)
        if isinstance(cache, BoundedSemanticCache):
            self._semantic_cache = cache
        elif cache is None:
            self._semantic_cache = BoundedSemanticCache(
                max_entries=cache_max_entries,
                max_bytes=cache_max_bytes,
                cold_max_entries=cold_cache_entries)
        else:
            self._semantic_cache = None
            self.cache = cache

        if self._semantic_cache is not None:
            self.cache = self._semantic_cache

    def _resolve_vocabulary(self, vocabulary, vocabulary_version):
        if vocabulary is None:
            return self.vocab
        if isinstance(vocabulary, VocabularySnapshot):
            if vocabulary_version is not None:
                return VocabularySnapshot(vocabulary, version=vocabulary_version)
            return vocabulary
        if isinstance(vocabulary, VersionedVocabulary):
            return vocabulary
        return VocabularySnapshot(vocabulary, version=vocabulary_version)

    def _cache_scope_id(self, vocabulary, vocabulary_version=None, model_version=None):
        model_identity = model_version or self.model_version
        if isinstance(vocabulary, VocabularySnapshot):
            vocabulary_identity = (
                "snapshot", vocabulary.version, vocabulary.revision, vocabulary.digest)
        elif isinstance(vocabulary, VersionedVocabulary):
            vocabulary_identity = (
                "versioned", vocabulary.version, vocabulary.revision, id(vocabulary))
        elif vocabulary is None:
            vocabulary_identity = ("none",)
        else:
            vocabulary_identity = (
                "set", vocabulary_version or "vocabulary", _digest_vocabulary(vocabulary))
        return (model_identity, self.config_fingerprint, vocabulary_identity)

    def _cache_view(self, vocabulary, vocabulary_version=None, model_version=None):
        if self._semantic_cache is None:
            return self.cache
        scope_id = self._cache_scope_id(
            vocabulary, vocabulary_version, model_version)
        return self._semantic_cache.scope(scope_id)

    def warm(self, tokens, vocabulary=None, vocabulary_version=None, model_version=None):
        active_vocabulary = self._resolve_vocabulary(
            vocabulary, vocabulary_version)
        self.segment_tokens(
            list(tokens),
            vocabulary=active_vocabulary,
            model_version=model_version)
        if self._semantic_cache is not None:
            scope_id = self._cache_scope_id(
                active_vocabulary, vocabulary_version, model_version)
            self._semantic_cache.promote_scope(scope_id)
        return self

    def process_lines(self, filename, outfile, dropout=0, num_workers=1):

        if sys.version_info < (3, 0) :
            print("Parallel mode is only supported in Python3")
            sys.exit(1)

        if num_workers == 1:
            _process_lines(self, filename, outfile, dropout, 0, 0)
        elif num_workers > 1:
            mode = 'rb' if self.is_bytes else 'r'
            with open_file(filename, mode) as f:
                size = os.fstat(f.fileno()).st_size
                chunk_size = int(size / num_workers)
                offsets = [0 for _ in range(num_workers + 1)]
                for i in range(1, num_workers):
                    f.seek(chunk_size * i)
                    pos = f.tell()
                    while True:
                        try:
                            line = f.readline()
                            break
                        except UnicodeDecodeError:
                            pos -= 1
                            f.seek(pos)
                    offsets[i] = f.tell()
                    assert 0 <= offsets[i] < 1e20, "Bad new line separator, e.g. '\\r'"
            res_files = []
            pool = Pool(processes=num_workers)
            for i in range(num_workers):
                tmp = tempfile.NamedTemporaryFile(delete=False)
                tmp.close()
                res_files.append(tmp)
                pool.apply_async(_process_lines, (self, filename, tmp.name, dropout, offsets[i], offsets[i + 1]))
            pool.close()
            pool.join()
            for i in range(num_workers):
                with open_file(res_files[i].name, mode) as fi:
                    for line in fi:
                        outfile.write(line)
                os.remove(res_files[i].name)
        else:
            raise ValueError('`num_workers` is expected to be a positive number, but got {}.'.format(num_workers))

    def process_line(self, line, dropout=0, vocabulary=None,
                     vocabulary_version=None, model_version=None):
        """segment line, dealing with leading and trailing whitespace"""

        out = b"" if self.is_bytes else ""

        leading_whitespace = len(line)-len(line.lstrip(self.strip_chars))
        if leading_whitespace:
            out += line[:leading_whitespace]

        out += self.segment(
            line, dropout,
            vocabulary=vocabulary,
            vocabulary_version=vocabulary_version,
            model_version=model_version)

        trailing_whitespace = len(line)-len(line.rstrip(self.strip_chars))
        if trailing_whitespace and trailing_whitespace != len(line):
            out += line[-trailing_whitespace:]

        return out

    def segment(self, sentence, dropout=0, vocabulary=None,
                vocabulary_version=None, model_version=None):
        """segment single sentence (whitespace-tokenized string) with BPE encoding"""
        segments = self.segment_tokens(
            sentence.strip(self.strip_chars).split(self.split_char),
            dropout,
            vocabulary=vocabulary,
            vocabulary_version=vocabulary_version,
            model_version=model_version)
        return self.split_char.join(segments)

    def segment_tokens(self, tokens, dropout=0, vocabulary=None,
                       vocabulary_version=None, model_version=None):
        """segment a sequence of tokens with BPE encoding"""
        output = []
        active_vocabulary = self._resolve_vocabulary(
            vocabulary, vocabulary_version)
        cache_view = self._cache_view(
            active_vocabulary, vocabulary_version, model_version)
        for word in tokens:
            # eliminate double spaces
            if not word:
                continue
            new_word = [out for segment in self._isolate_glossaries(word)
                        for out in encode(segment,
                                          self.bpe_codes,
                                          self.bpe_codes_reverse,
                                          active_vocabulary,
                                          self.separator,
                                          self.version,
                                          cache_view,
                                          self.glossaries_regex,
                                          self.is_bytes,
                                          dropout)]

            for item in new_word[:-1]:
                output.append(item + self.separator)
            output.append(new_word[-1])

        return output

    def _isolate_glossaries(self, word):
        word_segments = [word]
        for gloss in self.glossaries:
            word_segments = [out_segments for segment in word_segments
                                 for out_segments in isolate_glossary(segment, gloss, self.is_bytes)]
        return word_segments

def _process_lines(bpe, filename, outfile, dropout, begin, end):

    write_mode = 'wb' if bpe.is_bytes else 'w'
    read_mode = 'rb' if bpe.is_bytes else 'r'

    if isinstance(outfile, str):
        fo = open_file(outfile, write_mode)
    else:
        fo = outfile
    with open_file(filename, read_mode) as f:
        f.seek(begin)
        line = f.readline()
        while line:
            pos = f.tell()
            assert 0 <= pos < 1e20, "Bad new line separator, e.g. '\\r'"
            if end > 0 and pos > end:
                break
            fo.write(bpe.process_line(line, dropout))
            line = f.readline()
    if isinstance(outfile, str):
        fo.close()

@contextmanager
def open_file(filename, mode):
    if mode in ('r', 'w'):
        f = open(filename, mode, encoding="utf-8")
    elif mode in ('rb', 'wb'):
        f = open(filename, mode)
    try:
        yield f
    finally:
        f.close()

def create_parser(subparsers=None):

    if subparsers:
        parser = subparsers.add_parser('apply-bpe',
            formatter_class=argparse.RawDescriptionHelpFormatter,
            description="learn BPE-based word segmentation")
    else:
        parser = argparse.ArgumentParser(
            formatter_class=argparse.RawDescriptionHelpFormatter,
            description="learn BPE-based word segmentation")

    parser.add_argument(
        '--input', '-i', type=argparse.FileType('rb'), default=sys.stdin,
        metavar='PATH',
        help="Input file (default: standard input).")
    parser.add_argument(
        '--codes', '-c', type=argparse.FileType('rb'), metavar='PATH',
        required=True,
        help="File with BPE codes (created by learn_bpe.py).")
    parser.add_argument(
        '--merges', '-m', type=int, default=-1,
        metavar='INT',
        help="Use this many BPE operations (<= number of learned symbols)"+
             "default: Apply all the learned merge operations")
    parser.add_argument(
        '--output', '-o', type=argparse.FileType('wb'), default=sys.stdout,
        metavar='PATH',
        help="Output file (default: standard output)")
    parser.add_argument(
        '--separator', '-s', type=bytes, default=b'@@', metavar='STR',
        help="Separator between non-final subword units (default: '%(default)s'))")
    parser.add_argument(
        '--vocabulary', type=argparse.FileType('rb'), default=None,
        metavar="PATH",
        help="Vocabulary file (built with get_vocab.py). If provided, this script reverts any merge operations that produce an OOV.")
    parser.add_argument(
        '--vocabulary-threshold', type=int, default=None,
        metavar="INT",
        help="Vocabulary threshold. If vocabulary is provided, any word with frequency < threshold will be treated as OOV")
    parser.add_argument(
        '--dropout', type=float, default=0,
        metavar="P",
        help="Dropout BPE merge operations with probability P (Provilkov et al., 2019). Use this on training data only.")
    parser.add_argument(
        '--glossaries', type=str, nargs='+', default=None,
        metavar="STR",
        help="Glossaries. Words matching any of the words/regex provided in glossaries will not be affected "+
             "by the BPE (i.e. they will neither be broken into subwords, nor concatenated with other subwords. "+
             "Can be provided as a list of words/regex after the --glossaries argument. Enclose each regex in quotes.")
    parser.add_argument(
        '--seed', type=int, default=None,
        metavar="S",
        help="Random seed for the random number generators (e.g. for BPE dropout with --dropout).")
    parser.add_argument(
        '--num-workers', type=int, default=1,
        help="Number of processors to process texts, only supported in Python3. If -1, set `multiprocessing.cpu_count()`. (default: %(default)s)")

    return parser

def encode(orig, bpe_codes, bpe_codes_reverse, vocab, separator, version, cache, glossaries_regex=None, is_bytes=False, dropout=0):
    """Encode word based on list of BPE merge operations, which are applied consecutively
    """

    if not dropout:
        try:
            return cache[orig]
        except KeyError:
            pass

    if glossaries_regex and glossaries_regex.match(orig):
        cache[orig] = (orig,)
        return (orig,)

    if len(orig) == 1:
        return (orig,)

    eow = b'</w>' if is_bytes else '</w>'

    if is_bytes:
        word = list(map(lambda b: bytes([b]), orig[:-1])) + [orig[-1:] + eow]
    elif version == (0, 1):
        word = list(orig) + ['</w>']
    elif version == (0, 2): # more consistent handling of word-final segments
        word = list(orig[:-1]) + [orig[-1] + eow]
    else:
        raise NotImplementedError

    while len(word) > 1:

        # get list of symbol pairs; optionally apply dropout
        pairs = [(bpe_codes[pair],i,pair) for (i,pair) in enumerate(zip(word, word[1:])) if (not dropout or random.random() > dropout) and pair in bpe_codes]

        if not pairs:
            break

        #get first merge operation in list of BPE codes
        bigram = min(pairs)[2]

        # find start position of all pairs that we want to merge
        positions = [i for (rank,i,pair) in pairs if pair == bigram]

        i = 0
        new_word = []
        if is_bytes:
            bigram = b''.join(bigram)
        else:
            bigram = ''.join(bigram)
        for j in positions:
            # merges are invalid if they start before current position. This can happen if there are overlapping pairs: (x x x -> xx x)
            if j < i:
                continue
            new_word.extend(word[i:j]) # all symbols before merged pair
            new_word.append(bigram) # merged pair
            i = j+2 # continue after merged pair
        new_word.extend(word[i:]) # add all symbols until end of word
        word = new_word

    # don't print end-of-word symbols
    if word[-1] == eow:
        word = word[:-1]
    elif word[-1].endswith(eow):
        word[-1] = word[-1][:-4]

    word = tuple(word)
    if vocab:
        word = check_vocab_and_split(word, bpe_codes_reverse, vocab, separator)

    cache[orig] = word
    return word

def recursive_split(segment, bpe_codes, vocab, separator, final=False):
    """Recursively split segment into smaller units (by reversing BPE merges)
    until all units are either in-vocabulary, or cannot be split futher."""

    try:
        if final:
            left, right = bpe_codes[segment + '</w>']
            right = right[:-4]
        else:
            left, right = bpe_codes[segment]
    except:
        #sys.stderr.write('cannot split {0} further.\n'.format(segment))
        yield segment
        return

    if left + separator in vocab:
        yield left
    else:
        for item in recursive_split(left, bpe_codes, vocab, separator, False):
            yield item

    if (final and right in vocab) or (not final and right + separator in vocab):
        yield right
    else:
        for item in recursive_split(right, bpe_codes, vocab, separator, final):
            yield item

def check_vocab_and_split(orig, bpe_codes, vocab, separator):
    """Check for each segment in word if it is in-vocabulary,
    and segment OOV segments into smaller units by reversing the BPE merge operations"""

    out = []

    for segment in orig[:-1]:
        if segment + separator in vocab:
            out.append(segment)
        else:
            #sys.stderr.write('OOV: {0}\n'.format(segment))
            for item in recursive_split(segment, bpe_codes, vocab, separator, False):
                out.append(item)

    segment = orig[-1]
    if segment in vocab:
        out.append(segment)
    else:
        #sys.stderr.write('OOV: {0}\n'.format(segment))
        for item in recursive_split(segment, bpe_codes, vocab, separator, True):
            out.append(item)

    return out


def read_vocabulary(vocab_file, threshold):
    """read vocabulary file produced by get_vocab.py, and filter according to frequency threshold.
    """

    vocabulary = set()

    for line in vocab_file:
        word, freq = line.strip('\r\n ').split(' ')
        freq = int(freq)
        if threshold == None or freq >= threshold:
            vocabulary.add(word)

    return vocabulary

def isolate_glossary(word, glossary, is_bytes=False):
    """
    Isolate a glossary present inside a word.

    Returns a list of subwords. In which all 'glossary' glossaries are isolated

    For example, if 'USA' is the glossary and '1934USABUSA' the word, the return value is:
        ['1934', 'USA', 'B', 'USA']
    """

    if is_bytes:
        pattern = b'^'+glossary+b'$'
    else:
        pattern = '^'+glossary+'$'
    strip_chars = b'\r\n ' if is_bytes else '\r\n '
    empty_string = b'' if is_bytes else ''

    # regex equivalent of (if word == glossary or glossary not in word)
    if re.match(pattern, word) or not re.search(glossary, word):
        return [word]
    else:
        if is_bytes:
            segments = re.split(rb'(' + glossary + rb')', word)
            segments, ending = segments[:-1], segments[-1:]
            segments = list(filter(None, segments)) # Remove empty strings in regex group.
            return segments + [ending[0].strip(strip_chars)] if ending != empty_string else segments
        else:
            segments = re.split(r'({})'.format(glossary), word)
            segments, ending = segments[:-1], segments[-1]
            segments = list(filter(None, segments)) # Remove empty strings in regex group.
            return segments + [ending.strip(strip_chars)] if ending != empty_string else segments

# first line of BPE code file indicates if it is byte-level or UTF-8
def get_byte_mode(code_file_name):
    firstline = open(code_file_name, mode='rb').readline()
    if firstline.endswith(b'byte\n'):
        return True
    else:
        return False

if __name__ == '__main__':

    currentdir = os.path.dirname(os.path.abspath(inspect.getfile(inspect.currentframe())))
    newdir = os.path.join(currentdir, 'subword_nmt')
    if os.path.isdir(newdir):
        warnings.warn(
            "this script's location has moved to {0}. This symbolic link will be removed in a future version. Please point to the new location, or install the package and use the command 'subword-nmt'".format(newdir),
            DeprecationWarning
        )

    # python 2/3 compatibility
    if sys.version_info < (3, 0):
        print("Python 2 is deprecated. Use Python 3")
        sys.exit(1)
    else:
        sys.stdin = io.TextIOWrapper(sys.stdin.buffer, encoding='utf-8')
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', write_through=True, line_buffering=True)

    parser = create_parser()
    args = parser.parse_args()

    if args.num_workers <= 0:
        args.num_workers = cpu_count()

    # check if codes are bytes or UTF-8
    is_bytes = get_byte_mode(args.codes.name)

    args.separator = args.separator.decode('UTF-8') if not is_bytes else args.separator

    # read/write files as bytes or UTF-8, depending on mode

    if is_bytes:
        if args.input.name == '<stdin>':
            args.input = sys.stdin.buffer
        if args.output.name == '<stdout>':
            args.output = sys.stdout.buffer
    else:
        args.codes = codecs.open(args.codes.name, encoding='utf-8')
        if args.input.name != '<stdin>':
            args.input = codecs.open(args.input.name, encoding='utf-8')
        if args.output.name != '<stdout>':
            args.output = codecs.open(args.output.name, 'w', encoding='utf-8')
        if args.vocabulary:
            args.vocabulary = codecs.open(args.vocabulary.name, encoding='utf-8')


    if args.vocabulary:
        vocabulary = read_vocabulary(args.vocabulary, args.vocabulary_threshold)
    else:
        vocabulary = None

    if args.seed is not None:
        random.seed(args.seed)

    bpe = BPE(args.codes, args.merges, args.separator, vocabulary, args.glossaries, is_bytes)

    if args.input.name == '<stdin>' or args.num_workers == 1:
        if args.num_workers > 1:
            warnings.warn("In parallel mode, the input cannot be STDIN. Using 1 processor instead.")
        for line in args.input:
            args.output.write(bpe.process_line(line, args.dropout))
    else:
        bpe.process_lines(args.input.name, args.output, args.dropout, args.num_workers)

    # close files
    args.codes.close()
    if args.input.name != '<stdin>':
        args.input.close()
    if args.output.name != '<stdout>':
        args.output.close()
    if args.vocabulary:
        args.vocabulary.close()

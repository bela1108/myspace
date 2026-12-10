#!/usr/bin/env python
# -*- coding: utf-8 -*-

import io
import sys
import codecs
import argparse

from .learn_bpe import learn_bpe
from .apply_bpe import BPE, read_vocabulary, get_byte_mode
from .get_vocab import get_vocab
from .learn_joint_bpe_and_vocab import learn_joint_bpe_and_vocab

from .learn_bpe import create_parser as create_learn_bpe_parser
from .apply_bpe import create_parser as create_apply_bpe_parser
from .get_vocab import create_parser as create_get_vocab_parser
from .learn_joint_bpe_and_vocab import create_parser as create_learn_joint_bpe_and_vocab_parser

def main():
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawTextHelpFormatter,
        description="subword-nmt: unsupervised word segmentation for neural machine translation and text generation ")
    subparsers = parser.add_subparsers(dest='command',
                                       help="""command to run. Run one of the commands with '-h' for more info.

learn-bpe: learn BPE merge operations on input text.
apply-bpe: apply given BPE operations to input text.
get-vocab: extract vocabulary and word frequencies from input text.
learn-joint-bpe-and-vocab: executes recommended workflow for joint BPE.""")

    learn_bpe_parser = create_learn_bpe_parser(subparsers)
    apply_bpe_parser = create_apply_bpe_parser(subparsers)
    get_vocab_parser = create_get_vocab_parser(subparsers)
    learn_joint_bpe_and_vocab_parser = create_learn_joint_bpe_and_vocab_parser(subparsers)

    args = parser.parse_args()

    if args.command == 'learn-bpe':
        if args.byte:
            if args.input.name == '<stdin>':
                args.input = sys.stdin.buffer
            if args.output.name == '<stdout>':
                args.output = sys.stdout.buffer
        else:
            # read/write files as UTF-8
            if args.input.name != '<stdin>':
                args.input = codecs.open(args.input.name, encoding='utf-8')
            if args.output.name != '<stdout>':
                args.output = codecs.open(args.output.name, 'w', encoding='utf-8')

        learn_bpe(args.input, args.output, args.symbols, args.min_frequency, args.verbose, 
                  is_dict=args.dict_input, is_bytes=args.byte, total_symbols=args.total_symbols)
    elif args.command == 'apply-bpe':
        is_bytes = get_byte_mode(args.codes.name)

        if is_bytes:
            if args.input.name == '<stdin>':
                args.input = sys.stdin.buffer
            if args.output.name == '<stdout>':
                args.output = sys.stdout.buffer
        else:
            # read/write files as UTF-8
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

        if not is_bytes and isinstance(args.separator, bytes):
            args.separator = args.separator.decode('UTF-8')

        bpe = BPE(args.codes, args.merges, args.separator, vocabulary, args.glossaries, is_bytes)

        if getattr(args, 'stream', False):
            if is_bytes:
                raise NotImplementedError('--stream supports UTF-8 character BPE; use line mode for --byte codes')
            from .streaming import StreamingBPE
            streamer = StreamingBPE(bpe=bpe, dropout=args.dropout)
            chunk_size = max(1, getattr(args, 'stream_chunk_size', 65536))
            while True:
                chunk = args.input.read(chunk_size)
                if not chunk:
                    break
                args.output.write(streamer.feed(chunk))
            args.output.write(streamer.finish())
        else:
            for line in args.input:
                args.output.write(bpe.process_line(line, args.dropout))

    elif args.command == 'get-vocab':
        if args.input.name != '<stdin>':
            args.input = codecs.open(args.input.name, encoding='utf-8')
        if args.output.name != '<stdout>':
            args.output = codecs.open(args.output.name, 'w', encoding='utf-8')
        get_vocab(args.input, args.output)
    elif args.command == 'learn-joint-bpe-and-vocab':
        learn_joint_bpe_and_vocab(args)
    else:
        raise Exception('Invalid command provided')

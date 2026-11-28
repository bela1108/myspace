#!/usr/bin/env python
"""
olereview.py

Static review records for Office and OLE attachments.

The goal of this module is to keep the evidence behind an attachment risk
conclusion, instead of reducing it to a file name and a risk word.  A review
stores three kinds of records in separate namespaces:

- type_inference: what ftguess concludes from the file content
- container: what olefile/zipfile observes in the container
- manual_decision: what a human reviewer confirms

Files are identified by their SHA-256 digest, never by their file name.  Two
different files with the same name therefore get separate record directories
and separate decisions.

Usage:
    olereview review <file> [<file> ...] [--reviewer NAME]
    olereview decide <digest|path|name> --verdict VERDICT --risk RISK \
        --reviewer NAME [--rationale TEXT]
    olereview show <digest|path|name> [--json]
    olereview list [--name NAME] [--json]
    olereview export [--format json|csv] [--output FILE]

olereview is part of the python-oletools package:
http://www.decalage.info/python/oletools
"""

from __future__ import print_function

__version__ = '0.1.0'

import argparse
import contextlib
import csv
import datetime
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import uuid
import zipfile
import xml.etree.ElementTree as ET

import olefile

# IMPORTANT: it should be possible to run oletools directly as scripts in any
# directory without installing them with pip or setup.py.
_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

from oletools import ftguess

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None


# === CONSTANTS ===============================================================

SCHEMA = 'oletools-static-review/1'
DEFAULT_STORE = os.environ.get('OLEREVIEW_STORE', '.olereview')

SOURCE_TYPE = 'type_inference'
SOURCE_CONTAINER = 'container'
SOURCE_MANUAL = 'manual'

VERDICTS = ('benign', 'suspicious', 'malicious', 'inconclusive')
RISKS = ('none', 'low', 'medium', 'high', 'unknown')

HEX_DIGEST_RE = re.compile(r'^[0-9a-fA-F]{8,64}$')
FULL_DIGEST_RE = re.compile(r'^[0-9a-f]{64}$')


class ReviewError(Exception):
    """Base error for olereview operations."""


class AmbiguousTarget(ReviewError):
    """A name or digest prefix matches more than one stored file."""

    def __init__(self, target, candidates):
        self.target = target
        self.candidates = candidates
        lines = ["target %r matches %d files; use a SHA-256 digest or full path:"
                 % (target, len(candidates))]
        for candidate in candidates:
            lines.append('  sha256:%s  %s' % (candidate['digest'], candidate['display']))
        ReviewError.__init__(self, '\n'.join(lines))


class TargetNotFound(ReviewError):
    """A target does not match any stored file."""


# === SMALL UTILITIES =========================================================

try:
    _UTC = datetime.timezone.utc
except AttributeError:  # Python 2
    _UTC = None


def _utcnow():
    if _UTC is not None:
        return datetime.datetime.now(_UTC)
    return datetime.datetime.utcnow()


def _now():
    """UTC timestamp with microseconds, sortable as a string."""
    return _utcnow().strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _new_id(prefix):
    stamp = _utcnow().strftime('%Y%m%dT%H%M%S%f')
    return '%s-%s-%s' % (prefix, stamp, uuid.uuid4().hex[:8])


def _digest_label(digest):
    return 'sha256:%s' % digest


def _normalize_digest(value):
    value = value.strip().lower()
    if value.startswith('sha256:'):
        value = value[7:]
    if not FULL_DIGEST_RE.match(value):
        raise ReviewError('not a full SHA-256 digest: %r' % value)
    return value


def _jsonable(value):
    """Convert values returned by olefile/zipfile into JSON-safe values."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        try:
            return value.decode('utf-8')
        except UnicodeDecodeError:
            return value.hex()
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return dict((str(key), _jsonable(item)) for key, item in value.items())
    return str(value)


def _ensure_dir(path):
    if not os.path.isdir(path):
        os.makedirs(path)


def _atomic_write_json(path, data):
    _ensure_dir(os.path.dirname(path))
    fd, tmp_path = tempfile.mkstemp(prefix='.olereview-', dir=os.path.dirname(path), text=True)
    try:
        with io.open(fd, 'w', encoding='utf-8') as handle:
            json.dump(data, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write('\n')
            handle.flush()
            os.fsync(handle.fileno())
        if hasattr(os, 'replace'):
            os.replace(tmp_path, path)
        else:  # Python 2
            os.rename(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _append_jsonl(path, data):
    _ensure_dir(os.path.dirname(path))
    line = json.dumps(data, sort_keys=True, ensure_ascii=False)
    with io.open(path, 'a', encoding='utf-8') as handle:
        handle.write(line + '\n')
        handle.flush()
        os.fsync(handle.fileno())


def _read_json(path):
    try:
        with io.open(path, 'r', encoding='utf-8') as handle:
            return json.load(handle)
    except (IOError, OSError) as exc:
        raise ReviewError('cannot read %s: %s' % (path, exc))
    except ValueError as exc:
        raise ReviewError('invalid JSON in %s: %s' % (path, exc))


def _read_jsonl(path):
    records = []
    if not os.path.exists(path):
        return records
    try:
        with io.open(path, 'r', encoding='utf-8') as handle:
            for line_number, line in enumerate(handle, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    records.append(json.loads(line))
                except ValueError as exc:
                    raise ReviewError('invalid JSON on line %d of %s: %s'
                                      % (line_number, path, exc))
    except (IOError, OSError) as exc:
        raise ReviewError('cannot read %s: %s' % (path, exc))
    return records


@contextlib.contextmanager
def _locked(lock_path):
    """Best-effort cross-process lock for writers; POSIX only."""
    if fcntl is None:
        yield
        return
    _ensure_dir(os.path.dirname(lock_path))
    with open(lock_path, 'a') as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _file_hashes(path):
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, 'rb') as handle:
        while True:
            block = handle.read(1024 * 1024)
            if not block:
                break
            sha256.update(block)
            sha1.update(block)
            md5.update(block)
    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest()


def file_identity(path):
    """Return the content identity used as the primary key for a file."""
    if not os.path.isfile(path):
        raise ReviewError('not a regular file: %s' % path)
    abs_path = os.path.abspath(path)
    name = os.path.basename(abs_path)
    extension = os.path.splitext(name)[1].lower().lstrip('.')
    sha256, sha1, md5 = _file_hashes(abs_path)
    stat = os.stat(abs_path)
    if _UTC is not None:
        modified = datetime.datetime.fromtimestamp(stat.st_mtime, _UTC)
    else:
        modified = datetime.datetime.utcfromtimestamp(stat.st_mtime)
    return {
        'record_type': 'file_identity',
        'digest': sha256,
        'sha256': sha256,
        'sha1': sha1,
        'md5': md5,
        'size': stat.st_size,
        'name': name,
        'extension': extension or None,
        'path': abs_path,
        'modified_at': modified.strftime('%Y-%m-%dT%H:%M:%S.%fZ'),
        'first_seen': _now(),
    }


# === STATIC OBSERVATIONS =====================================================

def _magic_hex(path):
    try:
        with open(path, 'rb') as handle:
            return handle.read(8).hex()
    except (IOError, OSError):
        return None


def observe_type(path):
    """Run ftguess and return a self-contained type-inference observation."""
    name = os.path.basename(path)
    claimed_extension = os.path.splitext(name)[1].lower().lstrip('.') or None
    observed_at = _now()
    try:
        guesser = ftguess.ftype_guess(filepath=path)
        try:
            ftype = guesser.ftype
            detected_extensions = [str(item).lower() for item in (ftype.extensions or [])]
            extension_matches = None
            if claimed_extension and detected_extensions:
                extension_matches = claimed_extension in detected_extensions

            evidence = [
                'claimed extension: %s' % ('.' + claimed_extension if claimed_extension else 'none'),
                'detected container: %s' % guesser.container,
                'detected format: %s' % ftype.name,
            ]
            if extension_matches is not None:
                evidence.append('extension matches detected format: %s'
                                % ('yes' if extension_matches else 'no'))

            known_format = ftype.filetype != ftguess.FTYPE.UNKNOWN
            if known_format and detected_extensions:
                confidence = 'high'
            elif known_format:
                confidence = 'medium'
            else:
                confidence = 'low'

            return {
                'record_type': SOURCE_TYPE,
                'source': 'ftguess',
                'source_version': getattr(ftguess, '__version__', None),
                'observed_at': observed_at,
                'claimed_name': name,
                'claimed_extension': claimed_extension,
                'extension_matches': extension_matches,
                'detected_filetype': ftype.filetype,
                'format_name': ftype.name,
                'long_name': ftype.longname,
                'container': guesser.container,
                'application': guesser.application,
                'extensions': detected_extensions,
                'content_types': list(ftype.content_types or []),
                'puid': ftype.PUID,
                'may_contain_vba': bool(getattr(ftype, 'may_contain_vba', False)),
                'may_contain_xlm': bool(getattr(ftype, 'may_contain_xlm', False)),
                'root_clsid': guesser.root_clsid,
                'root_clsid_name': guesser.root_clsid_name,
                'main_part_content_type': guesser.main_part_content_type,
                'confidence': confidence,
                'magic_hex': _magic_hex(path),
                'evidence': evidence,
            }
        finally:
            try:
                guesser.close()
            except Exception:
                pass
            try:
                if guesser.olefile is not None:
                    guesser.olefile.close()
            except Exception:
                pass
    except Exception as exc:
        return {
            'record_type': SOURCE_TYPE,
            'source': 'ftguess',
            'source_version': getattr(ftguess, '__version__', None),
            'observed_at': observed_at,
            'claimed_name': name,
            'claimed_extension': claimed_extension,
            'extension_matches': None,
            'detected_filetype': None,
            'format_name': None,
            'long_name': None,
            'container': None,
            'application': None,
            'extensions': [],
            'content_types': [],
            'puid': None,
            'confidence': 'none',
            'magic_hex': _magic_hex(path),
            'error': '%s: %s' % (exc.__class__.__name__, exc),
        }


def _ole_metadata(ole):
    metadata = {}
    try:
        meta = ole.get_metadata()
    except Exception as exc:
        return {'error': '%s: %s' % (exc.__class__.__name__, exc)}
    fields = (
        'author', 'last_saved_by', 'creating_application', 'company',
        'title', 'subject', 'keywords', 'comments', 'template',
        'create_time', 'last_saved_time', 'last_printed',
        'codepage', 'revision_number', 'total_edit_time',
        'num_pages', 'num_words', 'num_chars', 'security',
    )
    for field in fields:
        if hasattr(meta, field):
            value = getattr(meta, field)
            if value not in (None, '', b''):
                metadata[field] = _jsonable(value)
    return metadata


def _inspect_ole(path):
    result = {
        'byte_container': 'OLE',
        'source': 'olefile',
        'source_version': getattr(olefile, '__version__', None),
        'encrypted': None,
        'has_encrypted_package': False,
        'has_vba': False,
        'macro_streams': [],
        'stream_count': 0,
        'streams': [],
        'streams_truncated': False,
        'root_clsid': None,
        'metadata': {},
    }
    ole = olefile.OleFileIO(path)
    try:
        streams = ['/'.join(parts) for parts in ole.listdir()]
        result['stream_count'] = len(streams)
        result['streams'] = streams[:500]
        result['streams_truncated'] = len(streams) > 500
        try:
            result['root_clsid'] = ole.root.clsid
        except Exception:
            pass
        result['metadata'] = _ole_metadata(ole)

        macro_streams = []
        for stream in streams:
            normalized = stream.replace('\\', '/').lower()
            if (normalized == 'vba'
                    or normalized.startswith('vba/')
                    or '/vba/' in normalized
                    or '_vba_project' in normalized
                    or normalized.endswith('vbaproject.bin')):
                macro_streams.append(stream)
        result['macro_streams'] = macro_streams[:100]
        result['has_vba'] = bool(macro_streams)
        result['has_encrypted_package'] = any(
            stream.replace('\\', '/').lower().endswith('encryptedpackage')
            for stream in streams)

        if result['has_encrypted_package']:
            result['encrypted'] = True
        else:
            try:
                from oletools import crypto
                result['encrypted'] = bool(crypto.is_encrypted(ole))
            except Exception as exc:
                result['encryption_check_error'] = '%s: %s' % (exc.__class__.__name__, exc)
    finally:
        ole.close()
    return result


def _zip_entries(zf):
    entries = []
    for info in zf.infolist()[:500]:
        entries.append({
            'name': info.filename,
            'size': info.file_size,
            'compressed_size': info.compress_size,
        })
    return entries


def _zip_external_relationships(zf):
    relationships = []
    for name in zf.namelist():
        if not name.lower().endswith('.rels'):
            continue
        try:
            root = ET.fromstring(zf.read(name))
        except Exception:
            continue
        for element in root.iter():
            if not str(element.tag).endswith('Relationship'):
                continue
            if element.get('TargetMode') != 'External':
                continue
            relationships.append({
                'part': name,
                'type': element.get('Type'),
                'target': element.get('Target'),
            })
    return relationships


def _zip_content_types(zf):
    content_types = {}
    try:
        root = ET.fromstring(zf.read('[Content_Types].xml'))
    except Exception:
        return content_types
    for element in root.iter():
        tag = str(element.tag)
        if tag.endswith('Override'):
            part = element.get('PartName')
            ctype = element.get('ContentType')
            if part and ctype:
                content_types[part.lstrip('/')] = ctype
        elif tag.endswith('Default'):
            extension = element.get('Extension')
            ctype = element.get('ContentType')
            if extension and ctype:
                content_types['*.' + extension.lower()] = ctype
    return content_types


def _inspect_zip(path):
    result = {
        'byte_container': 'Zip',
        'source': 'zipfile',
        'source_version': 'python %d.%d.%d' % sys.version_info[:3],
        'encrypted': False,
        'has_vba': False,
        'vba_parts': [],
        'zip_entry_count': 0,
        'zip_entries': [],
        'zip_entries_truncated': False,
        'external_relationships': [],
        'external_relationship_count': 0,
        'content_types': {},
    }
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        result['zip_entry_count'] = len(names)
        result['zip_entries'] = _zip_entries(zf)
        result['zip_entries_truncated'] = len(names) > 500
        vba_parts = [name for name in names
                     if name.lower().endswith('vbaproject.bin')
                     or name.lower().endswith('vbadata.xml')]
        result['vba_parts'] = vba_parts
        result['has_vba'] = bool(vba_parts)
        relationships = _zip_external_relationships(zf)
        result['external_relationships'] = relationships[:100]
        result['external_relationship_count'] = len(relationships)
        result['content_types'] = _zip_content_types(zf)
    return result


def observe_container(path, type_observation=None):
    """Inspect container attributes without turning them into a risk verdict."""
    observed_at = _now()
    try:
        if olefile.isOleFile(path):
            result = _inspect_ole(path)
            container = 'OLE'
        elif zipfile.is_zipfile(path):
            result = _inspect_zip(path)
            container = 'Zip'
            if type_observation:
                type_container = type_observation.get('container')
                if type_container in ('OpenXML', 'OpenDocument', 'Zip'):
                    container = type_container
        else:
            result = {
                'byte_container': 'Binary',
                'source': 'signature',
                'source_version': 'python %d.%d.%d' % sys.version_info[:3],
                'encrypted': None,
                'has_vba': False,
            }
            container = (type_observation or {}).get('container') or 'Binary'
        result.update({
            'record_type': SOURCE_CONTAINER,
            'observed_at': observed_at,
            'container': container,
            'magic_hex': _magic_hex(path),
        })
        return result
    except Exception as exc:
        return {
            'record_type': SOURCE_CONTAINER,
            'source': 'container',
            'source_version': 'python %d.%d.%d' % sys.version_info[:3],
            'observed_at': observed_at,
            'container': (type_observation or {}).get('container'),
            'magic_hex': _magic_hex(path),
            'error': '%s: %s' % (exc.__class__.__name__, exc),
        }


# === REVIEW STORE ============================================================

class ReviewStore(object):
    """Append-only directory store for static review records.

    Layout::

        <store>/schema.json
        <store>/files/<sha256>/identity.json
        <store>/files/<sha256>/names.jsonl
        <store>/files/<sha256>/reviews/<review_id>.json
        <store>/files/<sha256>/type_inference/<review_id>.json
        <store>/files/<sha256>/container/<review_id>.json
        <store>/files/<sha256>/manual/<decision_id>.json

    The digest directory is the boundary between same-named files.  Source
    records are written once and never rewritten by decisions.
    """

    def __init__(self, path=None, create=True):
        self.path = os.path.abspath(os.path.expanduser(path or DEFAULT_STORE))
        self.files_dir = os.path.join(self.path, 'files')
        self.lock_path = os.path.join(self.path, '.lock')
        if create:
            _ensure_dir(self.files_dir)
            self._ensure_schema()
        else:
            if not os.path.isdir(self.path):
                raise ReviewError('review store does not exist: %s' % self.path)
            self._check_schema()

    def _ensure_schema(self):
        schema_path = os.path.join(self.path, 'schema.json')
        if os.path.exists(schema_path):
            self._check_schema()
            return
        _atomic_write_json(schema_path, {
            'schema': SCHEMA,
            'created_at': _now(),
            'created_by': 'olereview %s' % __version__,
        })

    def _check_schema(self):
        schema_path = os.path.join(self.path, 'schema.json')
        if not os.path.exists(schema_path):
            raise ReviewError('not an olereview store (missing schema.json): %s' % self.path)
        schema = _read_json(schema_path)
        if schema.get('schema') != SCHEMA:
            raise ReviewError('unsupported review store schema %r (expected %r)'
                              % (schema.get('schema'), SCHEMA))

    def _file_dir(self, digest):
        return os.path.join(self.files_dir, digest)

    def _digests(self):
        if not os.path.isdir(self.files_dir):
            return []
        return sorted(name for name in os.listdir(self.files_dir)
                      if FULL_DIGEST_RE.match(name)
                      and os.path.isdir(os.path.join(self.files_dir, name)))

    def _identity_path(self, digest):
        return os.path.join(self._file_dir(digest), 'identity.json')

    def _names_path(self, digest):
        return os.path.join(self._file_dir(digest), 'names.jsonl')

    def _reviews_dir(self, digest):
        return os.path.join(self._file_dir(digest), 'reviews')

    def _manual_dir(self, digest):
        return os.path.join(self._file_dir(digest), 'manual')

    def _type_dir(self, digest):
        return os.path.join(self._file_dir(digest), 'type_inference')

    def _container_dir(self, digest):
        return os.path.join(self._file_dir(digest), 'container')

    def _append_name(self, identity):
        names_path = self._names_path(identity['digest'])
        existing = set()
        for entry in _read_jsonl(names_path):
            existing.add((entry.get('name'), entry.get('path')))
        key = (identity['name'], identity['path'])
        if key in existing:
            return
        _append_jsonl(names_path, {
            'record_type': 'file_name',
            'digest': identity['digest'],
            'name': identity['name'],
            'path': identity['path'],
            'extension': identity['extension'],
            'first_seen': identity['first_seen'],
        })

    def add_review(self, path, reviewer=None, note=None, reference=None):
        """Analyze a file and append one immutable review record."""
        identity = file_identity(path)
        type_observation = observe_type(path)
        container_observation = observe_container(path, type_observation)
        review_id = _new_id('R')
        created_at = _now()
        review = {
            'record_type': 'review',
            'schema': SCHEMA,
            'review_id': review_id,
            'digest': identity['digest'],
            'created_at': created_at,
            'reviewer': reviewer,
            'note': note,
            'reference': reference,
            'tool_versions': {
                'olereview': __version__,
                'ftguess': getattr(ftguess, '__version__', None),
                'olefile': getattr(olefile, '__version__', None),
            },
            'sources': {
                SOURCE_TYPE: '%s/%s.json' % (SOURCE_TYPE, review_id),
                SOURCE_CONTAINER: '%s/%s.json' % (SOURCE_CONTAINER, review_id),
            },
        }

        with _locked(self.lock_path):
            file_dir = self._file_dir(identity['digest'])
            _ensure_dir(file_dir)
            if not os.path.exists(self._identity_path(identity['digest'])):
                _atomic_write_json(self._identity_path(identity['digest']), identity)
            self._append_name(identity)
            _atomic_write_json(os.path.join(self._type_dir(identity['digest']),
                                            review_id + '.json'), type_observation)
            _atomic_write_json(os.path.join(self._container_dir(identity['digest']),
                                            review_id + '.json'), container_observation)
            _atomic_write_json(os.path.join(self._reviews_dir(identity['digest']),
                                            review_id + '.json'), review)

        return {
            'review_id': review_id,
            'digest': identity['digest'],
            'identity': identity,
            'type_inference': type_observation,
            'container': container_observation,
        }

    def add_decision(self, target, verdict, risk, reviewer, rationale=None,
                     review_id=None, reference=None, supersedes=None):
        """Append a manual decision.  It never modifies tool observations."""
        verdict = (verdict or '').strip().lower()
        risk = (risk or '').strip().lower()
        if verdict not in VERDICTS:
            raise ReviewError('invalid verdict %r (choose from %s)'
                              % (verdict, ', '.join(VERDICTS)))
        if risk not in RISKS:
            raise ReviewError('invalid risk %r (choose from %s)'
                              % (risk, ', '.join(RISKS)))
        reviewer = (reviewer or '').strip()
        if not reviewer:
            raise ReviewError('a reviewer name is required for a manual decision')

        digest = self.resolve(target)
        file_dir = self._file_dir(digest)
        if not os.path.isdir(file_dir):
            raise TargetNotFound('file is not in the review store: %s' % target)

        with _locked(self.lock_path):
            reviews = self._load_reviews(digest)
            if review_id is None and reviews:
                review_id = reviews[-1]['review_id']
            if review_id is not None:
                review_path = os.path.join(self._reviews_dir(digest), review_id + '.json')
                if not os.path.exists(review_path):
                    raise ReviewError('review %s does not exist for file %s'
                                      % (review_id, _digest_label(digest)))
                linked = _read_json(review_path)
                if linked.get('digest') != digest:
                    raise ReviewError('review %s belongs to another file' % review_id)

            decisions = self._load_decisions(digest)
            if supersedes is not None:
                known = set(item['decision_id'] for item in decisions)
                if supersedes not in known:
                    raise ReviewError('decision %s does not exist for this file' % supersedes)

            decision_id = _new_id('D')
            decision = {
                'record_type': 'manual_decision',
                'source': SOURCE_MANUAL,
                'decision_id': decision_id,
                'digest': digest,
                'created_at': _now(),
                'reviewer': reviewer,
                'verdict': verdict,
                'risk': risk,
                'rationale': rationale,
                'reference': reference,
                'based_on_review': review_id,
                'supersedes': supersedes,
            }
            _atomic_write_json(os.path.join(self._manual_dir(digest),
                                            decision_id + '.json'), decision)
        return decision

    def _load_names(self, digest):
        names = []
        seen = set()
        for entry in _read_jsonl(self._names_path(digest)):
            key = (entry.get('name'), entry.get('path'))
            if key not in seen:
                seen.add(key)
                names.append(entry)
        return names

    def _load_reviews(self, digest):
        reviews = []
        reviews_dir = self._reviews_dir(digest)
        if not os.path.isdir(reviews_dir):
            return reviews
        for filename in sorted(os.listdir(reviews_dir)):
            if not filename.endswith('.json'):
                continue
            review = _read_json(os.path.join(reviews_dir, filename))
            type_path = os.path.join(self._type_dir(digest), filename)
            container_path = os.path.join(self._container_dir(digest), filename)
            review['type_inference'] = _read_json(type_path) if os.path.exists(type_path) else None
            review['container'] = _read_json(container_path) if os.path.exists(container_path) else None
            reviews.append(review)
        reviews.sort(key=lambda item: (item.get('created_at') or '', item.get('review_id') or ''))
        return reviews

    def _load_decisions(self, digest):
        decisions = []
        manual_dir = self._manual_dir(digest)
        if not os.path.isdir(manual_dir):
            return decisions
        for filename in sorted(os.listdir(manual_dir)):
            if not filename.endswith('.json'):
                continue
            decisions.append(_read_json(os.path.join(manual_dir, filename)))
        decisions.sort(key=lambda item: (item.get('created_at') or '', item.get('decision_id') or ''))
        return decisions

    def get_file(self, target):
        """Return identity, names, reviews and decisions for one file."""
        digest = self.resolve(target)
        file_dir = self._file_dir(digest)
        if not os.path.isdir(file_dir):
            raise TargetNotFound('file is not in the review store: %s' % target)
        identity = _read_json(self._identity_path(digest))
        reviews = self._load_reviews(digest)
        decisions = self._load_decisions(digest)
        return {
            'schema': SCHEMA,
            'digest': digest,
            'identity': identity,
            'names': self._load_names(digest),
            'reviews': reviews,
            'decision': decisions[-1] if decisions else None,
            'decision_history': decisions,
        }

    def list_files(self, name=None):
        files = []
        for digest in self._digests():
            names = self._load_names(digest)
            if name is not None:
                wanted = name
                wanted_abs = os.path.abspath(wanted) if os.path.exists(wanted) else wanted
                matched = any(entry.get('name') == wanted
                              or os.path.basename(entry.get('path') or '') == wanted
                              or entry.get('path') == wanted_abs
                              for entry in names)
                if not matched:
                    continue
            identity = _read_json(self._identity_path(digest))
            decisions = self._load_decisions(digest)
            files.append({
                'digest': digest,
                'identity': identity,
                'names': names,
                'review_count': len(self._load_reviews(digest)),
                'decision': decisions[-1] if decisions else None,
            })
        return files

    def _candidate(self, digest):
        names = self._load_names(digest)
        if names:
            display = '%s (%s)' % (names[0].get('name'), names[0].get('path'))
        else:
            display = '<no name recorded>'
        return {'digest': digest, 'display': display}

    def resolve(self, target):
        """Resolve a digest, digest prefix, review/decision id, path or name."""
        if target is None or not str(target).strip():
            raise ReviewError('empty target')
        target = str(target).strip()
        raw = target.lower()
        if raw.startswith('sha256:'):
            raw = raw[7:]

        if HEX_DIGEST_RE.match(raw):
            matches = [digest for digest in self._digests() if digest.startswith(raw)]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise AmbiguousTarget(target, [self._candidate(d) for d in matches])
            # fall through: a file name may look like a hex string

        if target.startswith('R-') or target.startswith('D-'):
            for digest in self._digests():
                if target.startswith('R-'):
                    directory = self._reviews_dir(digest)
                else:
                    directory = self._manual_dir(digest)
                if os.path.exists(os.path.join(directory, target + '.json')):
                    return digest
            raise TargetNotFound('record not found: %s' % target)

        if os.path.exists(target):
            try:
                digest = file_identity(target)['digest']
            except ReviewError:
                digest = None
            if digest and os.path.isdir(self._file_dir(digest)):
                return digest
            if digest:
                raise TargetNotFound(
                    'file has not been reviewed: %s (sha256:%s)' % (target, digest))

        matches = []
        wanted_abs = os.path.abspath(target) if os.path.exists(target) else target
        for digest in self._digests():
            for entry in self._load_names(digest):
                if (entry.get('name') == target
                        or os.path.basename(entry.get('path') or '') == target
                        or entry.get('path') == wanted_abs
                        or entry.get('path') == target):
                    matches.append(digest)
                    break
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise AmbiguousTarget(target, [self._candidate(d) for d in matches])
        raise TargetNotFound('no stored file matches: %s' % target)

    def export(self):
        files = []
        for digest in self._digests():
            files.append(self.get_file(digest))
        return {
            'schema': SCHEMA,
            'generated_at': _now(),
            'tool': 'olereview %s' % __version__,
            'files': files,
        }


# === PRESENTATION ============================================================

def _yes_no(value):
    if value is None:
        return 'unknown'
    return 'yes' if value else 'no'


def _extension_status(type_observation):
    matches = type_observation.get('extension_matches')
    claimed = type_observation.get('claimed_extension')
    claimed_text = '.' + claimed if claimed else 'none'
    if matches is None:
        return claimed_text + ' (not comparable)'
    if matches:
        return claimed_text + ' (matches detected format)'
    return claimed_text + ' (MISMATCH: content says %s)' % (
        type_observation.get('format_name') or 'unknown')


def format_record(record):
    identity = record.get('identity') or {}
    names = record.get('names') or []
    lines = []
    lines.append('File')
    lines.append('  name: %s' % (names[0].get('name') if names else identity.get('name')))
    lines.append('  digest: %s' % _digest_label(record['digest']))
    lines.append('  size: %s bytes' % identity.get('size'))
    lines.append('  first seen: %s' % identity.get('first_seen'))
    if names:
        lines.append('  observed names:')
        for entry in names:
            lines.append('    - %s (%s)' % (entry.get('name'), entry.get('path')))

    lines.append('')
    lines.append('Tool observations (unconfirmed; source records are immutable)')
    reviews = record.get('reviews') or []
    if not reviews:
        lines.append('  none')
    for review in reviews:
        lines.append('  Review %s  %s' % (review.get('review_id'), review.get('created_at')))
        if review.get('reviewer'):
            lines.append('    reviewer: %s' % review['reviewer'])
        if review.get('reference'):
            lines.append('    reference: %s' % review['reference'])
        if review.get('note'):
            lines.append('    note: %s' % review['note'])

        type_observation = review.get('type_inference') or {}
        lines.append('    [type_inference -> %s]' % (type_observation.get('source') or 'missing'))
        if type_observation.get('error'):
            lines.append('      error: %s' % type_observation['error'])
        else:
            lines.append('      format: %s [%s]' % (
                type_observation.get('format_name'),
                type_observation.get('detected_filetype')))
            lines.append('      container: %s' % type_observation.get('container'))
            lines.append('      application: %s' % (type_observation.get('application') or 'unknown'))
            lines.append('      claimed extension: %s' % _extension_status(type_observation))
            lines.append('      PUID: %s' % (type_observation.get('puid') or 'n/a'))

        container = review.get('container') or {}
        lines.append('    [container -> %s]' % (container.get('source') or 'missing'))
        if container.get('error'):
            lines.append('      error: %s' % container['error'])
        else:
            label = container.get('container')
            byte_label = container.get('byte_container')
            if byte_label and byte_label != label:
                label = '%s (%s bytes)' % (label, byte_label)
            lines.append('      container: %s' % label)
            lines.append('      encrypted: %s' % _yes_no(container.get('encrypted')))
            lines.append('      VBA storage: %s' % _yes_no(container.get('has_vba')))
            if container.get('stream_count') is not None:
                lines.append('      OLE streams: %s' % container.get('stream_count'))
            if container.get('zip_entry_count') is not None:
                lines.append('      ZIP entries: %s' % container.get('zip_entry_count'))
            if container.get('external_relationship_count') is not None:
                lines.append('      external relationships: %s'
                             % container.get('external_relationship_count'))
            metadata = container.get('metadata') or {}
            if metadata:
                shown = []
                for key in ('author', 'creating_application', 'last_saved_by',
                            'create_time', 'last_saved_time'):
                    if metadata.get(key) not in (None, ''):
                        shown.append('%s=%s' % (key, metadata[key]))
                if shown:
                    lines.append('      metadata: %s' % '; '.join(shown))

    lines.append('')
    lines.append('Confirmed conclusions (manual decision source)')
    decisions = record.get('decision_history') or []
    if not decisions:
        lines.append('  none - no manual decision recorded; tool observations only')
    for index, decision in enumerate(decisions):
        latest = ' (latest)' if index == len(decisions) - 1 else ''
        lines.append('  %s  %s%s' % (decision.get('decision_id'),
                                     decision.get('created_at'), latest))
        lines.append('    reviewer: %s' % decision.get('reviewer'))
        lines.append('    verdict: %s' % decision.get('verdict'))
        lines.append('    risk: %s' % decision.get('risk'))
        if decision.get('rationale'):
            lines.append('    rationale: %s' % decision['rationale'])
        if decision.get('reference'):
            lines.append('    reference: %s' % decision['reference'])
        if decision.get('based_on_review'):
            lines.append('    based on review: %s' % decision['based_on_review'])
        if decision.get('supersedes'):
            lines.append('    supersedes: %s' % decision['supersedes'])
    return '\n'.join(lines)


def _display_name(record):
    names = record.get('names') or []
    if not names:
        return '<unnamed>'
    return names[0].get('name')


def _names_text(record):
    parts = []
    for entry in record.get('names') or []:
        parts.append('%s (%s)' % (entry.get('name'), entry.get('path')))
    return '; '.join(parts)


def format_list(files):
    lines = ['%-71s %10s  %s' % ('DIGEST', 'SIZE', 'NAMES')]
    for record in files:
        lines.append('%-71s %10s  %s' % (_digest_label(record['digest']),
                                         record['identity'].get('size'),
                                         _names_text(record)))
    if not files:
        lines.append('(no records)')
    return '\n'.join(lines)


def _csv_rows(records):
    header = [
        'sha256', 'size', 'names', 'review_id', 'reviewed_at', 'reviewer',
        'reference', 'type_source', 'format_name', 'detected_filetype',
        'container', 'application', 'claimed_extension', 'extension_matches',
        'puid', 'container_source', 'encrypted', 'has_vba', 'stream_count',
        'zip_entry_count', 'external_relationship_count', 'decision_id',
        'verdict', 'risk', 'decision_reviewer', 'decision_at', 'rationale',
    ]
    rows = [header]
    for record in records:
        names = _names_text(record).replace('\n', ' ')
        reviews = record.get('reviews') or [None]
        for review in reviews:
            type_observation = (review or {}).get('type_inference') or {}
            container = (review or {}).get('container') or {}
            decision = record.get('decision') or {}
            extension_matches = type_observation.get('extension_matches')
            if extension_matches is None:
                extension_text = ''
            else:
                extension_text = 'yes' if extension_matches else 'no'
            rows.append([
                record['digest'],
                record['identity'].get('size'),
                names,
                (review or {}).get('review_id', ''),
                (review or {}).get('created_at', ''),
                (review or {}).get('reviewer') or '',
                (review or {}).get('reference') or '',
                type_observation.get('source') or '',
                type_observation.get('format_name') or '',
                type_observation.get('detected_filetype') or '',
                container.get('container') or '',
                type_observation.get('application') or '',
                type_observation.get('claimed_extension') or '',
                extension_text,
                type_observation.get('puid') or '',
                container.get('source') or '',
                _yes_no(container.get('encrypted')),
                _yes_no(container.get('has_vba')),
                container.get('stream_count') if container.get('stream_count') is not None else '',
                container.get('zip_entry_count') if container.get('zip_entry_count') is not None else '',
                container.get('external_relationship_count') if container.get('external_relationship_count') is not None else '',
                decision.get('decision_id') or '',
                decision.get('verdict') or '',
                decision.get('risk') or '',
                decision.get('reviewer') or '',
                decision.get('created_at') or '',
                decision.get('rationale') or '',
            ])
    return rows


def format_csv(records):
    output = io.StringIO(newline='')
    writer = csv.writer(output, lineterminator='\n')
    for row in _csv_rows(records):
        writer.writerow(row)
    return output.getvalue()


# === CLI =====================================================================

def _add_store_argument(parser):
    parser.add_argument('--store', default=DEFAULT_STORE,
                        help='review record directory (default: %(default)s)')


def build_parser():
    parser = argparse.ArgumentParser(
        prog='olereview',
        description='Store static attachment review evidence by SHA-256 digest.')
    parser.add_argument('--version', action='version', version='olereview %s' % __version__)
    subparsers = parser.add_subparsers(dest='command')

    review_parser = subparsers.add_parser('review', help='analyze files and append review records')
    review_parser.add_argument('files', nargs='+', help='file(s) to review')
    review_parser.add_argument('--reviewer', help='person or workflow that ran the check')
    review_parser.add_argument('--note', help='free-form note for this review')
    review_parser.add_argument('--reference', help='ticket/attachment reference')
    review_parser.add_argument('--json', action='store_true', help='emit JSON')
    _add_store_argument(review_parser)

    decide_parser = subparsers.add_parser('decide', help='append a manual decision')
    decide_parser.add_argument('target', help='digest, digest prefix, path, name, review id or decision id')
    decide_parser.add_argument('--verdict', required=True, choices=VERDICTS)
    decide_parser.add_argument('--risk', required=True, choices=RISKS)
    decide_parser.add_argument('--reviewer', required=True, help='person making the decision')
    decide_parser.add_argument('--rationale', help='why this conclusion was reached')
    decide_parser.add_argument('--review-id', help='review this decision is based on (default: latest)')
    decide_parser.add_argument('--reference', help='ticket/attachment reference')
    decide_parser.add_argument('--supersedes', help='earlier decision id replaced by this one')
    decide_parser.add_argument('--json', action='store_true', help='emit JSON')
    _add_store_argument(decide_parser)

    show_parser = subparsers.add_parser('show', help='show tool observations and manual conclusions')
    show_parser.add_argument('target', help='digest, digest prefix, path, name, review id or decision id')
    show_parser.add_argument('--json', action='store_true', help='emit JSON')
    _add_store_argument(show_parser)

    list_parser = subparsers.add_parser('list', help='list stored files')
    list_parser.add_argument('--name', help='only files observed under this name/path')
    list_parser.add_argument('--json', action='store_true', help='emit JSON')
    _add_store_argument(list_parser)

    export_parser = subparsers.add_parser('export', help='export an audit report')
    export_parser.add_argument('--format', choices=('json', 'csv'), default='json')
    export_parser.add_argument('--output', help='write to a file instead of stdout')
    _add_store_argument(export_parser)
    return parser


def _write_output(text, output_path=None):
    if output_path:
        output_path = os.path.abspath(output_path)
        _ensure_dir(os.path.dirname(output_path))
        with io.open(output_path, 'w', encoding='utf-8', newline='') as handle:
            handle.write(text)
            if not text.endswith('\n'):
                handle.write('\n')
    else:
        sys.stdout.write(text)
        if not text.endswith('\n'):
            sys.stdout.write('\n')


def _review_summary(result):
    type_observation = result['type_inference']
    container = result['container']
    lines = [
        'Reviewed %s' % result['identity']['name'],
        '  digest: %s' % _digest_label(result['digest']),
        '  review: %s' % result['review_id'],
        '  type_inference: %s [%s], container %s' % (
            type_observation.get('format_name'),
            type_observation.get('detected_filetype'),
            type_observation.get('container')),
        '  container: %s; encrypted=%s; vba=%s' % (
            container.get('container'),
            _yes_no(container.get('encrypted')),
            _yes_no(container.get('has_vba'))),
    ]
    return '\n'.join(lines)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, 'command', None):
        parser.print_help()
        return 0

    try:
        store = ReviewStore(args.store)
        if args.command == 'review':
            results = []
            failures = 0
            for path in args.files:
                try:
                    result = store.add_review(path, reviewer=args.reviewer,
                                              note=args.note, reference=args.reference)
                    results.append(result)
                    if not args.json:
                        print(_review_summary(result))
                        print('')
                except (ReviewError, IOError, OSError) as exc:
                    failures += 1
                    print('olereview: %s: %s' % (path, exc), file=sys.stderr)
            if args.json:
                print(json.dumps({'reviews': results}, indent=2,
                                 sort_keys=True, ensure_ascii=False))
            return 1 if failures else 0

        if args.command == 'decide':
            decision = store.add_decision(
                args.target, args.verdict, args.risk, args.reviewer,
                rationale=args.rationale, review_id=args.review_id,
                reference=args.reference, supersedes=args.supersedes)
            if args.json:
                print(json.dumps(decision, indent=2, sort_keys=True, ensure_ascii=False))
            else:
                print('Recorded manual decision %s' % decision['decision_id'])
                print('  digest: %s' % _digest_label(decision['digest']))
                print('  verdict: %s' % decision['verdict'])
                print('  risk: %s' % decision['risk'])
                print('  reviewer: %s' % decision['reviewer'])
            return 0

        if args.command == 'show':
            record = store.get_file(args.target)
            if args.json:
                print(json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False))
            else:
                print(format_record(record))
            return 0

        if args.command == 'list':
            files = store.list_files(name=args.name)
            if args.json:
                print(json.dumps({'schema': SCHEMA, 'files': files}, indent=2,
                                 sort_keys=True, ensure_ascii=False))
            else:
                print(format_list(files))
            return 0

        if args.command == 'export':
            if args.format == 'csv':
                records = [store.get_file(digest) for digest in store._digests()]
                text = format_csv(records)
            else:
                text = json.dumps(store.export(), indent=2, sort_keys=True,
                                  ensure_ascii=False) + '\n'
            _write_output(text, args.output)
            return 0

        parser.error('unknown command: %s' % args.command)
        return 2
    except (ReviewError, IOError, OSError) as exc:
        print('olereview: error: %s' % exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

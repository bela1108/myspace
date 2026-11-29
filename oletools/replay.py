#!/usr/bin/env python
"""
replay.py

Replay an oletools static review from a sealed sign-off summary and whatever
member bytes are still readable today.

The tool is intentionally conservative:

* A conclusion signed off in the past remains a historical fact when its
  required material cannot be read now.
* Such a conclusion is never reported as a current pass.
* Every conclusion carries a replay level describing the strongest material
  that was actually available to the current run.

Supported claim kinds are deliberately small and map to existing oletools
checks: member digests/presence, OOXML external relationships, VBA macros,
encryption, file type, and selected oleid indicators.

replay.py is part of the python-oletools package:
http://www.decalage.info/python/oletools
"""

from __future__ import print_function

import argparse
import hashlib
import io
import json
import os
import sys
import tempfile
import zipfile
from collections import OrderedDict

import olefile

# IMPORTANT: it should be possible to run oletools directly as scripts
# in any directory without installing them with pip and setup.py.
_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

from oletools import crypto, ftguess, oleid, oleobj, olevba, ooxml


# === CONSTANTS ===============================================================

SCHEMA_RECORD = 'oletools-replay-sealed/1'
SCHEMA_REPORT = 'oletools-replay-report/1'


class ReplayLevel(object):
    """Ordered material levels used in every conclusion."""
    NONE = 'L0-assertion'
    SEALED = 'L1-sealed-summary'
    MEMBER = 'L2-member-bytes'
    CONTAINER = 'L3-container-bytes'

    ALL = (NONE, SEALED, MEMBER, CONTAINER)
    ORDER = {NONE: 0, SEALED: 1, MEMBER: 2, CONTAINER: 3}


class ReplayStatus(object):
    """Outcome of comparing the sealed review with today's material."""
    REPLAYED_PASS = 'replayed-pass'
    REPLAYED_FAIL = 'replayed-fail'
    MATERIAL_CHANGED = 'material-changed'
    HISTORICAL_ONLY = 'historical-only'
    PARTIAL_MATERIAL = 'partial-material'
    NOT_COVERED = 'not-covered'
    INCONCLUSIVE = 'inconclusive'

    ALL = (REPLAYED_PASS, REPLAYED_FAIL, MATERIAL_CHANGED, HISTORICAL_ONLY,
           PARTIAL_MATERIAL, NOT_COVERED, INCONCLUSIVE)


SUPPORTED_KINDS = (
    'member_digest',
    'member_present',
    'external_relationships',
    'vba_macros',
    'macro_presence',
    'encryption',
    'file_type',
    'oleid_indicator',
)


# === HELPERS =================================================================

def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(filename):
    digest = hashlib.sha256()
    with open(filename, 'rb') as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _norm_digest(value):
    if value is None:
        return None
    return str(value).strip().lower()


def _text(value):
    """Stringify bytes/unicode safely on Python 2 and 3."""
    if isinstance(value, bytes):
        return value.decode('utf-8', 'replace')
    try:
        return str(value)
    except UnicodeEncodeError:
        return value.encode('utf-8', 'replace').decode('utf-8', 'replace')


def _short(value, limit=120):
    """Render a value for a Markdown table without losing small values."""
    if value is None:
        return '-'
    if isinstance(value, bool):
        return 'true' if value else 'false'
    text = _text(value)
    if len(text) > limit:
        return text[:limit - 1] + u'\u2026'
    return text


def _json_safe(value):
    """Turn tuples/ordered dicts into ordinary JSON-compatible values."""
    if isinstance(value, OrderedDict):
        return OrderedDict((key, _json_safe(item)) for key, item in value.items())
    if isinstance(value, dict):
        return OrderedDict((key, _json_safe(item)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


# === SEALED SUMMARY ==========================================================

class SealedMember(object):
    """One member recorded in the sealed sign-off summary."""

    def __init__(self, name, sha256=None, size=None, checked=None):
        self.name = name
        self.sha256 = _norm_digest(sha256)
        self.size = size
        self.checked = checked
        self.required_by = []
        self.in_summary = True


class SealedClaim(object):
    """One conclusion recorded at sign-off, plus the material it needs."""

    def __init__(self, claim_id, statement, kind, requires, expected=None,
                 signoff_result=None, notes=None):
        if kind not in SUPPORTED_KINDS:
            raise ValueError('unsupported claim kind %r for claim %s' %
                             (kind, claim_id))
        self.id = str(claim_id)
        self.statement = statement or ''
        self.kind = kind
        self.requires = _as_list(requires)
        if not self.requires:
            raise ValueError('claim %s has no required material' % self.id)
        self.expected = expected
        self.signoff_result = signoff_result
        self.notes = _as_list(notes)

    @property
    def member_requires(self):
        return [name for name in self.requires if name != '@container']

    @property
    def needs_container(self):
        return '@container' in self.requires


class SealedRecord(object):
    """Parsed sealed summary (the only thing left from the original file)."""

    def __init__(self):
        self.schema = SCHEMA_RECORD
        self.name = None
        self.signoff = OrderedDict()
        self.archive = OrderedDict()
        self.members = OrderedDict()
        self.claims = []
        self.container_checked = True

    @property
    def archive_sha256(self):
        return _norm_digest(self.archive.get('sha256'))

    @classmethod
    def load(cls, filename):
        with io.open(filename, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data):
        record = cls()
        record.schema = data.get('schema', SCHEMA_RECORD)
        record.name = data.get('name')
        record.signoff = OrderedDict(data.get('signoff') or {})
        record.archive = OrderedDict(data.get('archive') or {})
        if 'archive_sha256' in data and 'sha256' not in record.archive:
            record.archive['sha256'] = data['archive_sha256']
        record.container_checked = bool(record.signoff.get('container_checked', True))

        raw_members = data.get('members') or {}
        if isinstance(raw_members, list):
            member_items = []
            for item in raw_members:
                item = dict(item)
                name = item.pop('name')
                member_items.append((name, item))
        elif isinstance(raw_members, dict):
            member_items = list(raw_members.items())
        else:
            raise ValueError('members must be an object or a list')

        for name, value in member_items:
            if isinstance(value, dict):
                member = SealedMember(
                    name,
                    sha256=value.get('sha256'),
                    size=value.get('size'),
                    checked=value.get('checked', None),
                )
            else:
                member = SealedMember(name, sha256=value)
            record.members[name] = member

        for item in data.get('claims') or []:
            claim = SealedClaim(
                claim_id=item.get('id'),
                statement=item.get('statement'),
                kind=item.get('kind'),
                requires=item.get('requires') or item.get('material') or [],
                expected=item.get('expected'),
                signoff_result=item.get('signoff_result'),
                notes=item.get('notes'),
            )
            record.claims.append(claim)

        record._infer_membership()
        return record

    def _infer_membership(self):
        """Build the checked/required map and make absent requirements explicit."""
        for claim in self.claims:
            for name in claim.member_requires:
                if name not in self.members:
                    member = SealedMember(name)
                    member.in_summary = False
                    member.checked = False
                    self.members[name] = member
                self.members[name].required_by.append(claim.id)

        for member in self.members.values():
            if member.checked is None:
                member.checked = bool(member.required_by)


# === TODAY'S MATERIAL ========================================================

class MaterialView(object):
    """Member bytes readable today, from an artifact and/or recovered members."""

    def __init__(self, artifact=None, members_dir=None):
        self.artifact = artifact
        self.artifact_path = os.path.abspath(artifact) if artifact else None
        self.artifact_sha256 = None
        self.artifact_bytes_readable = False
        self.container_available = False
        self.member_enumeration = None
        self.artifact_error = None
        self.members_dir = members_dir
        self.members_dir_error = None
        self.members = OrderedDict()

        if self.artifact_path:
            self._load_artifact()
        if members_dir:
            self._load_members_dir()

    def _add_member(self, name, data, source):
        if name in self.members:
            return
        self.members[name] = {
            'name': name,
            'data': data,
            'sha256': _sha256_bytes(data),
            'size': len(data),
            'source': source,
        }

    def _clean_error(self, exc):
        text = _text(exc)
        if self.artifact_path:
            text = text.replace(self.artifact_path,
                                os.path.basename(self.artifact_path))
        if self.members_dir:
            text = text.replace(self.members_dir,
                                os.path.basename(self.members_dir))
        return text

    def _load_artifact(self):
        if not os.path.exists(self.artifact_path):
            self.artifact_error = 'artifact not found'
            return
        try:
            self.artifact_sha256 = _sha256_file(self.artifact_path)
            self.artifact_bytes_readable = True
            # Full bytes are available to oletools even if member enumeration
            # later fails (e.g. truncated central directory).
            self.container_available = True
        except Exception as exc:
            self.artifact_error = 'cannot read artifact: %s' % self._clean_error(exc)
            return

        try:
            parser = ooxml.XmlParser(self.artifact_path)
            for name, handle in parser.iter_files():
                data = handle.read()
                if name is None:
                    name = os.path.basename(self.artifact_path)
                self._add_member(name, data, 'artifact')
            self.member_enumeration = 'ooxml'
            return
        except Exception as exc:
            ooxml_error = exc

        try:
            if olefile.isOleFile(self.artifact_path):
                ole = olefile.OleFileIO(self.artifact_path)
                try:
                    for entry in ole.listdir():
                        name = '/'.join(entry)
                        self._add_member(name, ole.openstream(entry).read(), 'artifact')
                finally:
                    ole.close()
                self.member_enumeration = 'ole'
                return
        except Exception as exc:
            self.artifact_error = 'cannot enumerate members: %s; OLE: %s' % (
                self._clean_error(ooxml_error), self._clean_error(exc))
            return

        self.artifact_error = 'cannot enumerate members: %s' % self._clean_error(ooxml_error)
        self.member_enumeration = 'none'

    def _load_members_dir(self):
        if not os.path.isdir(self.members_dir):
            self.members_dir_error = 'members directory not found'
            return
        for root, dirs, files in os.walk(self.members_dir):
            dirs.sort()
            files.sort()
            for filename in files:
                full = os.path.join(root, filename)
                rel = os.path.relpath(full, self.members_dir)
                name = rel.replace(os.sep, '/')
                try:
                    with open(full, 'rb') as handle:
                        data = handle.read()
                except Exception as exc:
                    self.members_dir_error = 'cannot read recovered member %s: %s' % (
                        name, self._clean_error(exc))
                    continue
                if name not in self.members:
                    self._add_member(name, data, 'recovered')

    def has_member(self, name):
        return name in self.members

    def member(self, name):
        return self.members.get(name)


# === OLETOOLS STATIC OBSERVATIONS ===========================================

def _detect_vba_macros(filename):
    parser = olevba.VBA_Parser(filename=filename)
    try:
        return bool(parser.detect_vba_macros())
    finally:
        parser.close()


def _detect_encryption(filename):
    if not olefile.isOleFile(filename):
        # Non-OLE containers cannot be encrypted in the Office OLE sense.
        return False
    # If this *is* an OLE file, let a parse error surface as an inconclusive
    # check instead of silently turning it into "not encrypted".
    ole = olefile.OleFileIO(filename)
    try:
        return bool(crypto.is_encrypted(ole))
    finally:
        ole.close()


def _detect_file_type(filename):
    guesser = ftguess.FileTypeGuesser(filepath=filename)
    try:
        return guesser.ftype.longname
    finally:
        guesser.close()


def _read_oleid_indicators(filename, indicator_ids):
    ole_id = oleid.OleID(filename=filename)
    indicators = ole_id.check()
    values = OrderedDict((ind.id, ind.value) for ind in indicators)
    return OrderedDict((name, values.get(name)) for name in indicator_ids)


def _count_external_relationships_container(filename):
    parser = ooxml.XmlParser(filename)
    return sum(1 for _ in oleobj.find_external_relationships(parser))


def _count_external_relationships_members(view, names):
    """Run the same oletools relationship check on recovered member bytes."""
    handle, temp_name = tempfile.mkstemp(suffix='.zip')
    os.close(handle)
    try:
        with zipfile.ZipFile(temp_name, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name in names:
                archive.writestr(name, view.members[name]['data'])
        parser = ooxml.XmlParser(temp_name)
        return sum(1 for _ in oleobj.find_external_relationships(parser))
    finally:
        try:
            os.unlink(temp_name)
        except OSError:
            pass


# === REPLAY ENGINE ===========================================================

class ReplayEngine(object):
    """Compare a sealed review with material readable today."""

    def __init__(self, record, view):
        self.record = record
        self.view = view

    def run(self):
        names = set(self.record.members.keys()) | set(self.view.members.keys())
        members = [self._member_row(name) for name in sorted(names)]

        conclusions = [self._review(claim) for claim in self.record.claims]
        summary = self._summary(conclusions)
        report = ReplayReport(self.record, self.view, members, conclusions, summary)
        report.to_dict()  # force validation before returning
        return report

    def _member_row(self, name):
        member = self.record.members.get(name)
        current = self.view.member(name)
        sealed_sha = member.sha256 if member else None
        today_sha = current['sha256'] if current else None
        if sealed_sha and today_sha:
            digest_match = sealed_sha == today_sha
        else:
            digest_match = None
        return OrderedDict([
            ('name', name),
            ('checked_at_signoff', bool(member.checked) if member else False),
            ('readable_today', bool(current)),
            ('source', current['source'] if current else None),
            ('required_by', sorted(member.required_by) if member else []),
            ('in_sealed_summary', bool(member.in_summary) if member else False),
            ('sealed_sha256', sealed_sha),
            ('today_sha256', today_sha),
            ('digest_match', digest_match),
            ('sealed_size', member.size if member else None),
            ('today_size', current['size'] if current else None),
        ])

    def _required_material(self, claim):
        result = []
        for name in claim.requires:
            if name == '@container':
                result.append(OrderedDict([
                    ('name', '@container'),
                    ('readable_today', self.view.container_available),
                    ('source', 'artifact' if self.view.container_available else None),
                    ('sealed_sha256', self.record.archive_sha256),
                    ('today_sha256', self.view.artifact_sha256),
                    ('digest_match', self._archive_digest_match()),
                ]))
                continue
            current = self.view.member(name)
            sealed = self.record.members.get(name)
            result.append(OrderedDict([
                ('name', name),
                ('readable_today', bool(current)),
                ('source', current['source'] if current else None),
                ('sealed_sha256', sealed.sha256 if sealed else None),
                ('today_sha256', current['sha256'] if current else None),
                ('digest_match', self._member_digest_match(name)),
            ]))
        return result

    def _archive_digest_match(self):
        sealed = self.record.archive_sha256
        today = self.view.artifact_sha256
        if sealed and today:
            return sealed == today
        return None

    def _member_digest_match(self, name):
        current = self.view.member(name)
        sealed = self.record.members.get(name)
        if current and sealed and sealed.sha256:
            return current['sha256'] == sealed.sha256
        return None

    def _identity(self, claim):
        """Whether today's bytes are anchored to the signed material."""
        if claim.needs_container:
            if not self.view.container_available:
                return 'missing'
            if not self.record.archive_sha256:
                return 'unanchored'
            return 'match' if self._archive_digest_match() else 'changed'

        names = claim.member_requires
        if not all(self.view.has_member(name) for name in names):
            return 'missing'

        # If every required member came from the original artifact and the
        # archive digest is sealed, the container digest anchors the members.
        from_artifact = all(
            self.view.member(name)['source'] == 'artifact' for name in names)
        if from_artifact and self.record.archive_sha256:
            return 'match' if self._archive_digest_match() else 'changed'

        sealed_digests = [self.record.members[name].sha256 for name in names]
        if all(sealed_digests):
            if all(self._member_digest_match(name) for name in names):
                return 'match'
            return 'changed'
        return 'unanchored'

    def _level(self, claim):
        if claim.needs_container:
            if self.view.container_available:
                return ReplayLevel.CONTAINER
            if self.record.archive_sha256 or self.record.container_checked:
                return ReplayLevel.SEALED
            return ReplayLevel.NONE

        if all(self.view.has_member(name) for name in claim.member_requires):
            return ReplayLevel.MEMBER
        if any(self.view.has_member(name) for name in claim.member_requires):
            return ReplayLevel.SEALED
        if any(self.record.members[name].sha256 or self.record.members[name].checked
               for name in claim.member_requires):
            return ReplayLevel.SEALED
        return ReplayLevel.NONE

    def _checked_at_signoff(self, claim):
        if claim.needs_container:
            return bool(self.record.container_checked)
        return all(self.record.members[name].checked
                   for name in claim.member_requires)

    def _expected(self, claim):
        if claim.expected is not None:
            return claim.expected
        if claim.kind == 'member_digest':
            return OrderedDict(
                (name, self.record.members[name].sha256)
                for name in claim.member_requires)
        return None

    def _observe(self, claim):
        kind = claim.kind
        if kind == 'member_digest':
            return OrderedDict(
                (name, self.view.member(name)['sha256'])
                for name in claim.member_requires)
        if kind == 'member_present':
            return OrderedDict(
                (name, self.view.has_member(name))
                for name in claim.member_requires)
        if kind == 'external_relationships':
            if claim.needs_container:
                return _count_external_relationships_container(
                    self.view.artifact_path)
            return _count_external_relationships_members(
                self.view, claim.member_requires)
        if kind in ('vba_macros', 'macro_presence'):
            return _detect_vba_macros(self.view.artifact_path)
        if kind == 'encryption':
            return _detect_encryption(self.view.artifact_path)
        if kind == 'file_type':
            return _detect_file_type(self.view.artifact_path)
        if kind == 'oleid_indicator':
            expected = self._expected(claim) or {}
            return _read_oleid_indicators(self.view.artifact_path, expected.keys())
        raise ValueError('unsupported claim kind %r' % kind)

    def _matches(self, claim, observed, expected):
        if expected is None:
            raise ValueError('claim %s has no expected value' % claim.id)

        kind = claim.kind
        if kind == 'member_digest':
            expected_map = self._digest_map(claim, expected)
            for name, digest in expected_map.items():
                if _norm_digest(observed.get(name)) != _norm_digest(digest):
                    return False
            return True

        if kind == 'member_present':
            if isinstance(expected, bool):
                values = list(observed.values())
                return all(values) if expected else not any(values)
            for name, wanted in expected.items():
                if bool(observed.get(name)) != bool(wanted):
                    return False
            return True

        if kind == 'external_relationships':
            return int(observed) == int(expected)

        if kind in ('vba_macros', 'macro_presence', 'encryption'):
            return bool(observed) == bool(expected)

        if kind == 'file_type':
            return str(observed) == str(expected)

        if kind == 'oleid_indicator':
            if not isinstance(expected, dict):
                raise ValueError('oleid_indicator claim %s needs a mapping' % claim.id)
            for name, wanted in expected.items():
                if observed.get(name) != wanted:
                    return False
            return True

        raise ValueError('unsupported claim kind %r' % kind)

    def _digest_map(self, claim, expected):
        names = claim.member_requires
        if isinstance(expected, dict):
            if 'sha256' in expected and len(names) == 1:
                return {names[0]: expected['sha256']}
            result = {}
            for name in names:
                value = expected.get(name)
                if isinstance(value, dict):
                    value = value.get('sha256')
                if value is None:
                    raise ValueError('missing digest for %s in claim %s' %
                                     (name, claim.id))
                result[name] = value
            return result
        if len(names) != 1:
            raise ValueError('claim %s needs one digest per member' % claim.id)
        return {names[0]: expected}

    def _review(self, claim):
        notes = list(claim.notes)
        required = self._required_material(claim)
        level = self._level(claim)
        checked = self._checked_at_signoff(claim)
        identity = self._identity(claim)
        expected = self._expected(claim)

        member_names = claim.member_requires
        present = [name for name in member_names if self.view.has_member(name)]
        missing = [name for name in member_names if not self.view.has_member(name)]
        scope_available = (self.view.container_available if claim.needs_container
                           else not missing)

        historical_fact = 'unknown'
        if not checked:
            notes.append('required material was not recorded as checked at sign-off')
        elif claim.signoff_result is not None and expected is not None:
            try:
                if self._matches(claim, claim.signoff_result, expected):
                    historical_fact = 'pass'
                else:
                    historical_fact = 'fail'
                    notes.append('sealed sign-off result contradicts its own criterion')
            except Exception as exc:
                notes.append('cannot compare sign-off result: %s' % exc)
        else:
            historical_fact = 'pass'

        if missing:
            notes.append('missing required member(s): %s' % ', '.join(missing))
        if member_names and present and missing:
            notes.append('only %d of %d required members readable' %
                         (len(present), len(member_names)))
        if claim.needs_container and not self.view.container_available:
            notes.append('full container bytes are not readable today')
        if identity == 'changed':
            notes.append('today\'s material differs from the sealed material')
        if identity == 'unanchored':
            notes.append('material identity is not anchored by a sealed digest')

        observed = None
        status = ReplayStatus.INCONCLUSIVE

        if not checked:
            status = ReplayStatus.NOT_COVERED
        elif not scope_available:
            status = (ReplayStatus.PARTIAL_MATERIAL if present
                      else ReplayStatus.HISTORICAL_ONLY)
        else:
            try:
                observed = self._observe(claim)
            except Exception as exc:
                notes.append('static check failed: %s' % exc)
                status = (ReplayStatus.MATERIAL_CHANGED
                          if identity == 'changed'
                          else ReplayStatus.INCONCLUSIVE)
            else:
                if identity == 'changed':
                    status = ReplayStatus.MATERIAL_CHANGED
                    notes.append('observed value is informational only; it is not a replay')
                elif identity == 'unanchored':
                    status = ReplayStatus.INCONCLUSIVE
                elif expected is None:
                    status = ReplayStatus.INCONCLUSIVE
                    notes.append('claim has no expected value or sealed digest')
                elif self._matches(claim, observed, expected):
                    status = ReplayStatus.REPLAYED_PASS
                else:
                    status = ReplayStatus.REPLAYED_FAIL

        current = 'unknown'
        if status == ReplayStatus.REPLAYED_PASS:
            current = 'pass'
        elif status == ReplayStatus.REPLAYED_FAIL:
            current = 'fail'

        return OrderedDict([
            ('id', claim.id),
            ('statement', claim.statement),
            ('kind', claim.kind),
            ('required_materials', required),
            ('expected', _json_safe(expected)),
            ('signoff_result', _json_safe(claim.signoff_result)),
            ('observed_result', _json_safe(observed)),
            ('historical_fact', historical_fact),
            ('historical_basis', 'sealed-summary' if checked else None),
            ('current_verification', current),
            ('replay_level', level),
            ('identity', identity),
            ('status', status),
            ('notes', notes),
        ])

    def _summary(self, conclusions):
        status_counts = OrderedDict((status, 0) for status in ReplayStatus.ALL)
        level_counts = OrderedDict((level, 0) for level in ReplayLevel.ALL)
        historical = 0
        current = 0
        for conclusion in conclusions:
            status_counts[conclusion['status']] += 1
            level_counts[conclusion['replay_level']] += 1
            if conclusion['historical_fact'] != 'unknown':
                historical += 1
            if conclusion['current_verification'] == 'pass':
                current += 1
        return OrderedDict([
            ('claims_total', len(conclusions)),
            ('status_counts', status_counts),
            ('level_counts', level_counts),
            ('historical_facts_recorded', historical),
            ('currently_verified', current),
            ('not_currently_verified', len(conclusions) - current),
        ])


# === REPORT ==================================================================

class ReplayReport(object):
    """Stable JSON/Markdown rendering of a replay run."""

    def __init__(self, record, view, members, conclusions, summary):
        self.record = record
        self.view = view
        self.members = members
        self.conclusions = conclusions
        self.summary = summary

    def to_dict(self):
        archive_identity = None
        if self.record.archive_sha256 and self.view.artifact_sha256:
            archive_identity = (self.record.archive_sha256 ==
                                self.view.artifact_sha256)

        report = OrderedDict([
            ('schema', SCHEMA_REPORT),
            ('sealed', OrderedDict([
                ('name', self.record.name),
                ('schema', self.record.schema),
                ('signoff', _json_safe(self.record.signoff)),
                ('archive_sha256', self.record.archive_sha256),
                ('container_checked', bool(self.record.container_checked)),
            ])),
            ('artifact', OrderedDict([
                ('path', os.path.basename(self.view.artifact_path)
                 if self.view.artifact_path else None),
                ('sha256', self.view.artifact_sha256),
                ('bytes_readable', self.view.artifact_bytes_readable),
                ('container_available', self.view.container_available),
                ('member_enumeration', self.view.member_enumeration),
                ('archive_identity_match', archive_identity),
                ('error', self.view.artifact_error),
            ])),
            ('recovered_members_dir', os.path.basename(self.view.members_dir)
             if self.view.members_dir else None),
            ('recovered_members_dir_error', self.view.members_dir_error),
            ('members', self.members),
            ('conclusions', self.conclusions),
            ('summary', self.summary),
        ])
        self._validate(report)
        return report

    def _validate(self, report):
        """Hard guarantee: history cannot silently become a current pass."""
        for conclusion in report['conclusions']:
            status = conclusion['status']
            level = conclusion['replay_level']
            current = conclusion['current_verification']
            identity = conclusion['identity']
            if status == ReplayStatus.REPLAYED_PASS:
                if current != 'pass':
                    raise AssertionError('replayed-pass must be a current pass')
                if level not in (ReplayLevel.MEMBER, ReplayLevel.CONTAINER):
                    raise AssertionError('current pass without member/container bytes')
                if identity != 'match':
                    raise AssertionError('current pass without anchored material')
            elif status == ReplayStatus.REPLAYED_FAIL:
                if current != 'fail':
                    raise AssertionError('replayed-fail must be a current failure')
                if level not in (ReplayLevel.MEMBER, ReplayLevel.CONTAINER):
                    raise AssertionError('current failure without member/container bytes')
                if identity != 'match':
                    raise AssertionError('current failure without anchored material')
            elif current == 'pass':
                raise AssertionError('non-replayed conclusion cannot be a current pass')
            if level in (ReplayLevel.NONE, ReplayLevel.SEALED) and current != 'unknown':
                raise AssertionError('sealed-only conclusion has a current result')
        return True

    def to_json(self):
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_markdown(self):
        report = self.to_dict()
        lines = []
        lines.append(u'# Oletools evidence replay report')
        lines.append(u'')
        lines.append(u'- Report schema: `%s`' % report['schema'])
        lines.append(u'- Sealed summary: `%s`' % (report['sealed']['name'] or '-'))
        lines.append(u'- Signed off: `%s`' % (
            report['sealed']['signoff'].get('date', '-') or '-'))
        lines.append(u'- Artifact: `%s`' % (report['artifact']['path'] or '-'))
        lines.append(u'- Archive SHA-256: `%s`' % (
            report['artifact']['sha256'] or '-'))
        lines.append(u'- Archive identity match: `%s`' % _short(
            report['artifact']['archive_identity_match']))
        lines.append(u'- Historical facts recorded: %d' %
                     report['summary']['historical_facts_recorded'])
        lines.append(u'- Currently verified: %d' %
                     report['summary']['currently_verified'])
        lines.append(u'')

        lines.append(u'## Member correspondence')
        lines.append(u'')
        lines.append(u'| Member | Checked at sign-off | Readable today | Source | '
                     u'Required by | Sealed SHA-256 | Today SHA-256 | Digest |')
        lines.append(u'|---|---:|---:|---|---|---|---|---|')
        for member in report['members']:
            lines.append(u'| `%s` | %s | %s | %s | %s | `%s` | `%s` | %s |' % (
                member['name'],
                _short(member['checked_at_signoff']),
                _short(member['readable_today']),
                member['source'] or '-',
                ', '.join(member['required_by']) or '-',
                member['sealed_sha256'] or '-',
                member['today_sha256'] or '-',
                _short(member['digest_match']),
            ))
        lines.append(u'')

        lines.append(u'## Conclusion replay')
        lines.append(u'')
        lines.append(u'| ID | Conclusion | Material required | Sign-off | Replay level | '
                     u'Historical fact | Current verification | Status |')
        lines.append(u'|---|---|---|---|---|---|---|---|')
        for conclusion in report['conclusions']:
            material = []
            for item in conclusion['required_materials']:
                material.append(u'%s [%s/%s/%s]' % (
                    item['name'],
                    'readable' if item['readable_today'] else 'missing',
                    item['source'] or '-',
                    _short(item['digest_match']),
                ))
            lines.append(u'| %s | %s | %s | %s | `%s` | %s | %s | `%s` |' % (
                conclusion['id'],
                conclusion['statement'].replace(u'|', u'\\|'),
                u'; '.join(material).replace(u'|', u'\\|'),
                _short(conclusion['signoff_result']
                       if conclusion['signoff_result'] is not None
                       else (conclusion['historical_fact']
                             if conclusion['historical_fact'] != 'unknown'
                             else 'not checked')),
                conclusion['replay_level'],
                conclusion['historical_fact'],
                conclusion['current_verification'],
                conclusion['status'],
            ))
        lines.append(u'')

        notes = [(conclusion['id'], conclusion['notes'])
                 for conclusion in report['conclusions'] if conclusion['notes']]
        if notes:
            lines.append(u'## Notes')
            lines.append(u'')
            for claim_id, claim_notes in notes:
                for note in claim_notes:
                    lines.append(u'- `%s`: %s' % (claim_id, note))
            lines.append(u'')

        lines.append(u'## Replay levels')
        lines.append(u'')
        lines.append(u'- `L3-container-bytes`: the full original container is readable; '
                     u'container-level oletools checks can be rerun.')
        lines.append(u'- `L2-member-bytes`: every required member is readable; only '
                     u'member-scoped checks can be rerun.')
        lines.append(u'- `L1-sealed-summary`: only the sealed summary remains; the '
                     u'conclusion is historical, not current.')
        lines.append(u'- `L0-assertion`: neither member bytes nor an attested sealed '
                     u'digest is available.')
        lines.append(u'')
        return u'\n'.join(lines)


# === CLI =====================================================================

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='olereplay',
        description='Replay oletools static conclusions from a sealed summary.')
    parser.add_argument('--sealed', required=True,
                        help='sealed sign-off summary (JSON)')
    parser.add_argument('--artifact',
                        help='original Office artifact, if still readable')
    parser.add_argument('--members-dir',
                        help='directory of recovered members named by their archive path')
    parser.add_argument('--format', choices=('markdown', 'json'), default='markdown',
                        dest='output_format')
    parser.add_argument('--output', help='write the report to this file')
    parser.add_argument('--fail-on-unverified', action='store_true',
                        help='exit 1 unless every conclusion is replayed now')
    parser.add_argument('--fail-on-replay-failure', action='store_true',
                        help='exit 1 on replayed-fail or material-changed')
    args = parser.parse_args(argv)

    try:
        record = SealedRecord.load(args.sealed)
        view = MaterialView(artifact=args.artifact, members_dir=args.members_dir)
        report = ReplayEngine(record, view).run()
        if args.output_format == 'json':
            output = report.to_json()
        else:
            output = report.to_markdown()
    except Exception as exc:
        print('olereplay: error: %s' % exc, file=sys.stderr)
        return 2

    if args.output:
        with io.open(args.output, 'w', encoding='utf-8') as handle:
            handle.write(output)
    else:
        print(output)

    summary = report.summary
    if args.fail_on_unverified and summary['not_currently_verified']:
        return 1
    if args.fail_on_replay_failure:
        if (summary['status_counts'][ReplayStatus.REPLAYED_FAIL] or
                summary['status_counts'][ReplayStatus.MATERIAL_CHANGED]):
            return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

# -*- coding: utf-8 -*-

from __future__ import absolute_import

from .match import match
from .types import TYPES, Type
from .utils import get_bytes

# Expose supported matchers types
types = TYPES

# Audit statuses: evidence basis for a published format assertion
AUDIT_MATCHED = 'matched'
AUDIT_MANUAL_ONLY = 'manual_only'
AUDIT_INSUFFICIENT_MATERIAL = 'insufficient_material'


def guess(obj):
    """
    Infers the type of the given input.

    Function is overloaded to accept multiple types in input
    and perform the needed type inference based on it.

    Args:
        obj: path to file, bytes or bytearray.

    Returns:
        The matched type instance. Otherwise None.

    Raises:
        TypeError: if obj is not a supported type.
    """
    return match(obj) if obj else None


def guess_mime(obj):
    """
    Infers the file type of the given input
    and returns its MIME type.

    Args:
        obj: path to file, bytes or bytearray.

    Returns:
        The matched MIME type as string. Otherwise None.

    Raises:
        TypeError: if obj is not a supported type.
    """
    kind = guess(obj)
    return kind.mime if kind else kind


def guess_extension(obj):
    """
    Infers the file type of the given input
    and returns its RFC file extension.

    Args:
        obj: path to file, bytes or bytearray.

    Returns:
        The matched file extension as string. Otherwise None.

    Raises:
        TypeError: if obj is not a supported type.
    """
    kind = guess(obj)
    return kind.extension if kind else kind


def get_type(mime=None, ext=None):
    """
    Returns the file type instance searching by
    MIME type or file extension.

    Args:
        ext: file extension string. E.g: jpg, png, mp4, mp3
        mime: MIME string. E.g: image/jpeg, video/mpeg

    Returns:
        The matched file type instance. Otherwise None.
    """
    for kind in types:
        if kind.extension == ext or kind.mime == mime:
            return kind
    return None


def add_type(instance):
    """
    Adds a new type matcher instance to the supported types.

    Args:
        instance: Type inherited instance.

    Returns:
        None
    """
    if not isinstance(instance, Type):
        raise TypeError('instance must inherit from filetype.types.Type')

    types.insert(0, instance)


def audit(records, matchers=TYPES):
    """
    Audits published format assertions offline.

    Each record pairs a published claim (the value shown in the
    shared format column) with the object the claim refers to.
    The audit explicitly obtains the signature bytes and runs the
    matchers, then classifies every record by its evidence basis:

    - AUDIT_MATCHED: the matchers explicitly returned a type.
    - AUDIT_MANUAL_ONLY: bytes were read but no matcher fired, so
      the claim rests on the manual label alone.
    - AUDIT_INSUFFICIENT_MATERIAL: the bytes could not be obtained
      (unreadable, missing or unsupported input).

    Args:
        records: iterable of dicts with 'obj' and optional 'id' and
            'claim' keys, or (claim, obj) tuples.
        matchers: matcher instances to audit against. Defaults to TYPES.

    Returns:
        A report dict with per-record entries, a status summary and
        'recollect', the optional minimal list of record ids whose
        material must be re-collected before any audit is possible.
    """
    entries = []
    summary = {
        'total': 0,
        AUDIT_MATCHED: 0,
        AUDIT_MANUAL_ONLY: 0,
        AUDIT_INSUFFICIENT_MATERIAL: 0,
    }

    for index, record in enumerate(records):
        entry = _audit_record(record, index, matchers)
        entries.append(entry)
        summary['total'] += 1
        summary[entry['status']] += 1

    return {
        'entries': entries,
        'summary': summary,
        'recollect': [entry['id'] for entry in entries
                      if entry['status'] == AUDIT_INSUFFICIENT_MATERIAL],
    }


def _audit_record(record, index, matchers):
    if isinstance(record, dict):
        record_id = record.get('id', index)
        claim = record.get('claim')
        obj = record.get('obj')
    else:
        record_id = index
        claim, obj = record

    entry = {
        'id': record_id,
        'claim': claim,
        'status': None,
        'extension': None,
        'mime': None,
        'consistent': None,
        'error': None,
    }

    try:
        buf = get_bytes(obj)
    except Exception as exc:
        entry['status'] = AUDIT_INSUFFICIENT_MATERIAL
        entry['error'] = '%s: %s' % (type(exc).__name__, exc)
        return entry

    kind = match(buf, matchers)
    if kind is None:
        entry['status'] = AUDIT_MANUAL_ONLY
        return entry

    entry['status'] = AUDIT_MATCHED
    entry['extension'] = kind.extension
    entry['mime'] = kind.mime
    if claim is not None:
        normalized = str(claim).lower().lstrip('.')
        entry['consistent'] = normalized in (kind.extension, kind.mime)

    return entry

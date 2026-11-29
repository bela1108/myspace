# -*- coding: utf-8 -*-

from __future__ import absolute_import

from collections import namedtuple

from .match import match
from .types import TYPES, Type
from .utils import get_bytes

# Expose supported matchers types
types = TYPES


ProcessorConfig = namedtuple('ProcessorConfig', ['version', 'matchers'])
OfflinePlan = namedtuple('OfflinePlan', [
    'redispatch', 'consumed_to_trace', 'unaffected'
])
PlanItem = namedtuple('PlanItem', [
    'artifact_id',
    'previous_version',
    'current_version',
    'previous_type',
    'current_type',
    'receipt_version',
    'receipt_type',
    'reason',
    'review_required'
])


class MatcherReadRangeExceeded(Exception):
    """Raised when a matcher reads beyond the available signature bytes."""


def _matcher_identity(kind):
    if kind is None:
        return None
    return kind.mime + ':' + kind.extension


def _match_with_read_limit(obj, matchers):
    buf = get_bytes(obj)
    available_bytes = len(buf)

    for matcher in matchers:
        try:
            matched = matcher.match(buf)
        except IndexError:
            raise MatcherReadRangeExceeded(
                'matcher %s:%s required more than %s available bytes' % (
                    matcher.mime, matcher.extension, available_bytes
                )
            )
        if matched:
            return matcher

    return None


def _fixed_match_configs():
    docx_matcher = next(
        matcher for matcher in TYPES
        if matcher.mime == (
            'application/vnd.openxmlformats-officedocument.'
            'wordprocessingml.document'
        )
    )
    zip_matcher = next(
        matcher for matcher in TYPES
        if matcher.mime == 'application/zip'
    )
    previous_matchers = tuple(
        matcher for matcher in TYPES
        if matcher not in (docx_matcher, zip_matcher)
    )
    docx_index = TYPES.index(docx_matcher)
    previous_matchers = (
        previous_matchers[:docx_index] +
        (zip_matcher, docx_matcher) +
        previous_matchers[docx_index:]
    )
    return (
        ProcessorConfig('1.1.0', previous_matchers),
        ProcessorConfig('1.2.0', tuple(TYPES))
    )


PROCESSOR_CONFIGS = _fixed_match_configs()
PREVIOUS_PROCESSOR_CONFIG = PROCESSOR_CONFIGS[0]
CURRENT_PROCESSOR_CONFIG = PROCESSOR_CONFIGS[1]


def _normalize_queue(queue):
    items = []
    for index, item in enumerate(queue):
        if isinstance(item, dict):
            artifact_id = item.get('artifact_id', item.get('id', index))
            payload = item.get('payload', item.get('data', item.get('buffer')))
        else:
            artifact_id, payload = item
        if payload is None:
            raise ValueError('artifact %s has no payload' % artifact_id)
        items.append((artifact_id, payload))
    return items


def _normalize_receipts(receipts):
    normalized = {}
    for artifact_id, receipt in (receipts or {}).items():
        if isinstance(receipt, dict):
            version = receipt.get('processor_version', receipt.get('version'))
            kind = receipt.get('type', receipt.get('kind'))
            mime = receipt.get('mime')
            extension = receipt.get('extension')
            if kind is None and (mime is not None or extension is not None):
                kind = get_type(mime=mime, ext=extension)
        else:
            version, kind = receipt
        normalized[artifact_id] = (version, _matcher_identity(kind))
    return normalized


def _plan_item(artifact_id, previous_kind, current_kind, receipt,
               reason, review_required, previous_config, current_config):
    receipt_version, receipt_type = receipt if receipt is not None else (
        None, None
    )
    return PlanItem(
        artifact_id=artifact_id,
        previous_version=previous_config.version,
        current_version=current_config.version,
        previous_type=_matcher_identity(previous_kind),
        current_type=_matcher_identity(current_kind),
        receipt_version=receipt_version,
        receipt_type=receipt_type,
        reason=reason,
        review_required=review_required
    )


def build_offline_plan(queue, receipts, processor_configs=None):
    """
    Compares a batch against the previous and current processor configs.

    Args:
        queue: iterable of (artifact_id, bytes-like) tuples or dictionaries
            with artifact_id/id and payload/data/buffer keys.
        receipts: mapping of artifact_id to (processor_version, Type) or a
            dictionary containing processor_version/version and type details.
        processor_configs: optional pair of previous and current configs.

    Returns:
        OfflinePlan with redispatch, consumed_to_trace and unaffected groups.
    """
    redispatch = []
    consumed_to_trace = []
    unaffected = []
    configs = processor_configs or PROCESSOR_CONFIGS
    previous_config, current_config = configs
    normalized_receipts = _normalize_receipts(receipts)

    for artifact_id, payload in _normalize_queue(queue):
        review_required = False
        try:
            previous_kind = _match_with_read_limit(
                payload, previous_config.matchers
            )
            current_kind = _match_with_read_limit(
                payload, current_config.matchers
            )
        except MatcherReadRangeExceeded as exc:
            item = _plan_item(
                artifact_id, None, None,
                normalized_receipts.get(artifact_id), str(exc), True,
                previous_config, current_config
            )
            redispatch.append(item)
            continue

        previous_type = _matcher_identity(previous_kind)
        current_type = _matcher_identity(current_kind)
        receipt = normalized_receipts.get(artifact_id)
        receipt_version = receipt[0] if receipt is not None else None
        receipt_type = receipt[1] if receipt is not None else None

        if previous_type == current_type:
            reason = 'type unchanged across processor versions'
            group = unaffected
        elif receipt is None or receipt_version != \
                previous_config.version:
            reason = (
                'type changed and no previous-processor receipt was consumed'
            )
            group = redispatch
        elif receipt_type != previous_type:
            reason = 'receipt does not match the previous processor result'
            group = consumed_to_trace
        else:
            reason = (
                'consumed receipt %s from processor %s is invalid; '
                'current result is %s'
            ) % (receipt_type, receipt_version, current_type)
            group = consumed_to_trace

        group.append(_plan_item(
            artifact_id, previous_kind, current_kind, receipt,
            reason, review_required, previous_config, current_config
        ))

    return OfflinePlan(
        redispatch=redispatch,
        consumed_to_trace=consumed_to_trace,
        unaffected=unaffected
    )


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

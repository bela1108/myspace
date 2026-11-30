# -*- coding: utf-8 -*-

"""
Read-only evidence collection and merging for type inference.

This module never mutates the inputs handed over for inspection. Every
read is recorded together with the byte interval that was actually read,
the structured matching conclusion derived from that interval and any
external source proof that can be folded into the same original.

Two resolution paths are kept explicitly separate:

* ``resolved``  - the type was inferred again by running the matchers on
  the recorded read interval ("redo type resolution").
* ``inherited`` - the conclusion was copied directly from another read of
  the same attachment prefix without re-running the matchers ("direct
  inheritance").
"""

from __future__ import absolute_import

from collections import namedtuple

from .types import TYPES
from .utils import get_bytes, signature

#: Re-run the matchers against the recorded read interval.
RESOLUTION_RESOLVED = 'resolved'

#: Reuse the conclusion of a previous read with the same attachment prefix.
RESOLUTION_INHERITED = 'inherited'

#: The conclusion is waiting for a later, more authoritative read.
STATUS_TENTATIVE = 'tentative'

#: The conclusion was produced by running the matchers itself.
STATUS_CONFIRMED = 'confirmed'


# Byte interval that was read from an input.
Range = namedtuple('Range', ('start', 'end'))

# A single structured matcher evaluation.
MatchResult = namedtuple(
    'MatchResult', ('mime', 'extension', 'matched', 'index')
)

# External proof that a read belongs to the same original document.
ExternalProof = namedtuple(
    'ExternalProof', ('source', 'reference', 'detail')
)


def _default_prefix(obj):
    if isinstance(obj, str):
        return obj
    return 'buffer@%d' % id(obj)


def _read_interval(obj):
    """Return (recorded bytes, read interval) without mutating the input."""
    if isinstance(obj, (bytes, bytearray)):
        buf = signature(bytearray(obj))
        return buf, Range(0, len(buf))

    if isinstance(obj, memoryview):
        buf = bytearray(signature(obj).tolist())
        return buf, Range(0, len(buf))

    # Paths, pathlib paths and file-like objects: get_bytes already opens
    # them read-only and restores the cursor position for file objects.
    buf = get_bytes(obj)
    return buf, Range(0, len(buf))


def _evaluate_matchers(buf, matchers):
    """Run every matcher and keep the full structured conclusion trail."""
    results = []
    winner = None
    for index, matcher in enumerate(matchers):
        matched = bool(matcher.match(buf))
        results.append(
            MatchResult(
                mime=matcher.mime,
                extension=matcher.extension,
                matched=matched,
                index=index,
            )
        )
        if matched and winner is None:
            winner = matcher
    return winner, results


class Evidence(object):
    """
    Immutable, read-only record of a single evidence read.

    Attributes:
        sequence: position of the read inside the handover batch.
        source_prefix: attachment prefix grouping reads of one original.
        read_range: byte interval actually read from the input.
        verdict: (mime, extension) tuple inferred for the read, or None.
        resolution: RESOLUTION_RESOLVED or RESOLUTION_INHERITED.
        status: STATUS_CONFIRMED or STATUS_TENTATIVE.
        match_results: every matcher evaluation, kept for audit purposes.
        external_proofs: external source proofs foldable into the original.
    """

    def __init__(self, sequence, source_prefix, read_range, verdict,
                 resolution, status, match_results=None,
                 external_proofs=None, inherited_from=None):
        self.sequence = sequence
        self.source_prefix = source_prefix
        self.read_range = read_range
        self.verdict = verdict
        self.resolution = resolution
        self.status = status
        self.match_results = tuple(match_results or ())
        self.external_proofs = tuple(external_proofs or ())
        self.inherited_from = inherited_from

    @property
    def mime(self):
        return self.verdict[0] if self.verdict else None

    @property
    def extension(self):
        return self.verdict[1] if self.verdict else None

    @property
    def is_tentative(self):
        return self.status == STATUS_TENTATIVE

    def add_external_proof(self, proof):
        """Return a new read-only record carrying the additional proof."""
        return Evidence(
            self.sequence,
            self.source_prefix,
            self.read_range,
            self.verdict,
            self.resolution,
            self.status,
            self.match_results,
            self.external_proofs + (proof,),
            self.inherited_from,
        )

    def to_dict(self):
        """Export-friendly, order-stable structured representation."""
        return {
            'sequence': self.sequence,
            'source_prefix': self.source_prefix,
            'read_range': {'start': self.read_range.start,
                           'end': self.read_range.end},
            'conclusion': {
                'mime': self.mime,
                'extension': self.extension,
                'resolution': self.resolution,
                'status': self.status,
                'tentative': self.is_tentative,
                'inherited_from': self.inherited_from,
            },
            'match_results': [
                {'mime': result.mime,
                 'extension': result.extension,
                 'matched': result.matched,
                 'index': result.index}
                for result in self.match_results
            ],
            'external_proofs': [
                {'source': proof.source,
                 'reference': proof.reference,
                 'detail': proof.detail}
                for proof in self.external_proofs
            ],
        }


def read_evidence(obj, source_prefix=None, external_proofs=None,
                  matchers=None, sequence=0):
    """
    Read an input read-only and record a fully resolved evidence record.

    The matchers are always re-run against the recorded read interval,
    therefore the resulting record uses the ``resolved`` resolution mode
    and never starts life as a tentative conclusion.

    Args:
        obj: path to file, bytes, bytearray, memoryview or file-like.
        source_prefix: attachment prefix identifying the original. When
            omitted, file paths use themselves and buffers get a stable id.
        external_proofs: optional iterable of ExternalProof records.
        matchers: optional custom matcher collection (defaults to TYPES).
        sequence: handover position of this read.

    Returns:
        Evidence instance whose source bytes are owned privately.
    """
    prefix = source_prefix or _default_prefix(obj)
    buf, read_range = _read_interval(obj)
    active_matchers = matchers if matchers is not None else TYPES
    winner, results = _evaluate_matchers(buf, active_matchers)
    verdict = (winner.mime, winner.extension) if winner else None

    return Evidence(
        sequence=sequence,
        source_prefix=prefix,
        read_range=read_range,
        verdict=verdict,
        resolution=RESOLUTION_RESOLVED,
        status=STATUS_CONFIRMED,
        match_results=results,
        external_proofs=tuple(external_proofs or ()),
    )


def _group_by_prefix(records):
    groups = {}
    order = []
    for record in records:
        if record.source_prefix not in groups:
            groups[record.source_prefix] = []
            order.append(record.source_prefix)
        groups[record.source_prefix].append(record)
    return groups, order


def _latest_key(entry):
    record, verdict = entry
    # Conclusions of the same resolution class are equally authoritative;
    # the later handover (the completed version) wins, deterministically.
    return record.sequence


def _inherit_verdict(record, source_record):
    """Return a copied record carrying the inherited, tentative verdict."""
    status = (
        STATUS_TENTATIVE if source_record.verdict else STATUS_CONFIRMED
    )
    return Evidence(
        sequence=record.sequence,
        source_prefix=record.source_prefix,
        read_range=record.read_range,
        verdict=source_record.verdict,
        resolution=RESOLUTION_INHERITED,
        status=status,
        match_results=record.match_results,
        external_proofs=record.external_proofs,
        inherited_from=source_record.sequence,
    )


def inherit_read(obj, source_record, source_prefix=None,
                 external_proofs=None, sequence=None):
    """
    Read an input read-only and inherit its conclusion directly.

    The read interval and the external proofs are still recorded, but the
    matchers are not re-run: the verdict of ``source_record`` (another read
    of the same attachment prefix) is copied and marked tentative until a
    resolved read confirms it.

    Args:
        obj: path to file, bytes, bytearray, memoryview or file-like.
        source_record: Evidence record to inherit the conclusion from.
        source_prefix: attachment prefix; defaults to the source record's.
        external_proofs: optional iterable of ExternalProof records.
        sequence: handover position; defaults to source position + 1.

    Returns:
        Evidence instance using the inherited resolution mode.
    """
    prefix = source_prefix or source_record.source_prefix
    _, read_range = _read_interval(obj)
    placeholder = Evidence(
        sequence=(source_record.sequence + 1
                  if sequence is None else sequence),
        source_prefix=prefix,
        read_range=read_range,
        verdict=None,
        resolution=RESOLUTION_INHERITED,
        status=STATUS_TENTATIVE,
        match_results=(),
        external_proofs=tuple(external_proofs or ()),
    )
    return _inherit_verdict(placeholder, source_record)


def _combined_range(group):
    starts = [record.read_range.start for record in group]
    ends = [record.read_range.end for record in group]
    return {'start': min(starts), 'end': max(ends)}


def _dedupe_proofs(proofs):
    unique = []
    seen = set()
    for proof in proofs:
        key = (proof.source, proof.reference, proof.detail)
        if key in seen:
            continue
        seen.add(key)
        unique.append(proof)
    return unique


def _tentative_timeline(group):
    timeline = []
    for record in group:
        if not record.is_tentative or record.verdict is None:
            continue
        timeline.append({
            'sequence': record.sequence,
            'mime': record.verdict[0],
            'extension': record.verdict[1],
            'resolution': record.resolution,
        })
    return timeline


def merge_evidence(records):
    """
    Merge read-only evidence records that belong to the same original.

    Records sharing the same attachment prefix are folded into one
    original. Conclusions produced by re-running the matchers always
    outrank directly inherited ones; among equal candidates the choice is
    deterministic, so swapping the merge order never changes the final
    verdict while the per-read timeline still exposes which conclusion was
    only tentative at the time.

    Args:
        records: iterable of Evidence instances.

    Returns:
        List of merged-origin dictionaries, one per attachment prefix.
    """
    records = tuple(records)
    groups, prefix_order = _group_by_prefix(records)

    merged = []
    for prefix in prefix_order:
        group = groups[prefix]
        reads = []
        proofs = []
        resolved_choices = []
        inherited_choices = []
        was_tentative = False

        for record in group:
            reads.append(record.to_dict())
            proofs.extend(record.external_proofs)
            if record.is_tentative:
                was_tentative = True
            if record.verdict is None:
                continue
            entry = (record, record.verdict)
            if record.resolution == RESOLUTION_RESOLVED:
                resolved_choices.append(entry)
            else:
                inherited_choices.append(entry)

        if resolved_choices:
            winner_record, verdict = max(
                resolved_choices, key=_latest_key
            )
            final_resolution = RESOLUTION_RESOLVED
            final_status = STATUS_CONFIRMED
        elif inherited_choices:
            winner_record, verdict = max(
                inherited_choices, key=_latest_key
            )
            final_resolution = RESOLUTION_INHERITED
            final_status = (
                STATUS_TENTATIVE if was_tentative else STATUS_CONFIRMED
            )
        else:
            winner_record = None
            verdict = None
            final_resolution = None
            final_status = STATUS_CONFIRMED

        merged.append({
            'source_prefix': prefix,
            'verdict': {
                'mime': verdict[0] if verdict else None,
                'extension': verdict[1] if verdict else None,
                'resolution': final_resolution,
                'status': final_status,
                'tentative': final_status == STATUS_TENTATIVE,
                'decided_by': (
                    winner_record.sequence
                    if winner_record is not None else None
                ),
            },
            'read_range': _combined_range(group),
            'reads': reads,
            'tentative_verdicts': _tentative_timeline(group),
            'external_proofs': [
                {'source': proof.source,
                 'reference': proof.reference,
                 'detail': proof.detail}
                for proof in _dedupe_proofs(proofs)
            ],
        })

    return merged


def export_evidence(records):
    """
    Export merged evidence in a stable, JSON-serialisable shape.

    The export is order-independent for the final verdicts: merging the
    same reads in reverse yields identical verdicts, while the read
    timeline and ``tentative_verdicts`` section keep the history showing
    which judgement used to be merely tentative.
    """
    return merge_evidence(records)

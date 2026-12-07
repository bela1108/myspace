"""Three-way merging for labelled secret baselines.

A label can only move to another occurrence when the three snapshots provide a
single explainable source. A rename inside one directory is therefore distinct
from adding the same digest in another directory.
"""

import os
from collections import defaultdict
from typing import Dict
from typing import List
from typing import NamedTuple
from typing import Optional
from typing import Tuple

from .potential_secret import PotentialSecret
from .secrets_collection import SecretsCollection


class MergeDecision(NamedTuple):
    reason: str
    path: str
    secret_type: str
    hashed_secret: str
    source_path: Optional[str] = None


class BaselineMergeReport(NamedTuple):
    approved_migrations: List[MergeDecision]
    unapproved_additions: List[MergeDecision]
    requiring_resignature: List[MergeDecision]


class BaselineMergeResult(NamedTuple):
    collection: SecretsCollection
    report: BaselineMergeReport


class _Trace(NamedTuple):
    branch: str
    source: PotentialSecret
    target_filename: str
    target_existed: bool


OccurrenceKey = Tuple[str, str, str]
ValueKey = Tuple[str, str]


def merge_baselines(
    base: SecretsCollection,
    left: SecretsCollection,
    right: SecretsCollection,
) -> BaselineMergeResult:
    """Merge two branch baselines while preserving each occurrence's scope."""
    base_occurrences = _index_occurrences(base)
    left_occurrences = _index_occurrences(left)
    right_occurrences = _index_occurrences(right)
    merged = SecretsCollection()
    decisions: Dict[OccurrenceKey, MergeDecision] = {}

    all_keys = set(base_occurrences) | set(left_occurrences) | set(right_occurrences)
    for key in sorted(all_keys):
        secret = _merge_exact_occurrence(
            key,
            base_occurrences,
            left_occurrences,
            right_occurrences,
            decisions,
        )
        if secret is not None:
            merged[secret.filename].add(secret)

    traces = _build_traces(base, left, right)
    _apply_traces(
        base_occurrences,
        left_occurrences,
        right_occurrences,
        traces,
        merged,
        decisions,
    )

    return BaselineMergeResult(merged, _build_report(merged, decisions))


def _index_occurrences(
    collection: SecretsCollection,
) -> Dict[OccurrenceKey, PotentialSecret]:
    return {
        _occurrence_key(secret): secret
        for _, secret in collection
    }


def _occurrence_key(secret: PotentialSecret) -> OccurrenceKey:
    return secret.filename, secret.type, secret.secret_hash


def _value_key(secret: PotentialSecret) -> ValueKey:
    return secret.type, secret.secret_hash


def _copy_secret(secret: PotentialSecret) -> PotentialSecret:
    return PotentialSecret.load_secret_from_dict({
        'filename': secret.filename,
        **secret.json(),
    })


def _merge_exact_occurrence(
    key: OccurrenceKey,
    base_occurrences: Dict[OccurrenceKey, PotentialSecret],
    left_occurrences: Dict[OccurrenceKey, PotentialSecret],
    right_occurrences: Dict[OccurrenceKey, PotentialSecret],
    decisions: Dict[OccurrenceKey, MergeDecision],
) -> Optional[PotentialSecret]:
    base_secret = base_occurrences.get(key)
    left_secret = left_occurrences.get(key)
    right_secret = right_occurrences.get(key)

    if base_secret is None:
        source_secret = left_secret if left_secret is not None else right_secret
        if source_secret is None:
            raise RuntimeError('Cannot merge an occurrence absent from all baselines')
        output = _copy_secret(source_secret)
        output.is_verified = _merge_verification(left_secret, right_secret)
        if left_secret is not None and right_secret is not None:
            output.is_secret = _merge_added_labels(
                left_secret,
                right_secret,
                decisions,
                output,
            )
        if _occurrence_key(output) not in decisions:
            _add_decision(decisions, output, 'added')
        return output

    if left_secret is None and right_secret is None:
        return None

    if left_secret is None or right_secret is None:
        survivor = left_secret if left_secret is not None else right_secret
        output = _copy_secret(survivor)
        if survivor.is_secret != base_secret.is_secret:
            output.is_secret = None
            _add_decision(decisions, output, 'conflicting-decisions')
        return output

    output = _copy_secret(left_secret)
    output.is_verified = left_secret.is_verified or right_secret.is_verified
    output.is_secret = _merge_changed_labels(
        base_secret,
        left_secret,
        right_secret,
        decisions,
        output,
    )
    return output


def _merge_verification(
    left_secret: Optional[PotentialSecret],
    right_secret: Optional[PotentialSecret],
) -> bool:
    return (
        left_secret is not None and left_secret.is_verified
    ) or (
        right_secret is not None and right_secret.is_verified
    )


def _merge_added_labels(
    left_secret: PotentialSecret,
    right_secret: PotentialSecret,
    decisions: Dict[OccurrenceKey, MergeDecision],
    output: PotentialSecret,
) -> Optional[bool]:
    if left_secret.is_secret != right_secret.is_secret:
        _add_decision(decisions, output, 'conflicting-decisions')
        return None
    return left_secret.is_secret


def _merge_changed_labels(
    base_secret: PotentialSecret,
    left_secret: PotentialSecret,
    right_secret: PotentialSecret,
    decisions: Dict[OccurrenceKey, MergeDecision],
    output: PotentialSecret,
) -> Optional[bool]:
    if left_secret.is_secret == right_secret.is_secret:
        return left_secret.is_secret
    if left_secret.is_secret == base_secret.is_secret:
        return right_secret.is_secret
    if right_secret.is_secret == base_secret.is_secret:
        return left_secret.is_secret
    if left_secret.is_secret is None:
        return right_secret.is_secret
    if right_secret.is_secret is None:
        return left_secret.is_secret
    _add_decision(decisions, output, 'conflicting-decisions')
    return None


def _build_traces(
    base: SecretsCollection,
    left: SecretsCollection,
    right: SecretsCollection,
) -> Dict[OccurrenceKey, Dict[str, List[_Trace]]]:
    base_occurrences = _index_occurrences(base)
    base_files = set(base.files)
    candidates: Dict[ValueKey, List[PotentialSecret]] = defaultdict(list)
    for secret in base_occurrences.values():
        candidates[_value_key(secret)].append(secret)

    traces: Dict[OccurrenceKey, Dict[str, List[_Trace]]] = defaultdict(
        lambda: defaultdict(list),
    )
    for branch_name, branch in (('left', left), ('right', right)):
        for key, target in _index_occurrences(branch).items():
            target_existed = target.filename in base_files
            for source in candidates.get(_value_key(target), []):
                if key in base_occurrences and key != _occurrence_key(source):
                    continue
                if key == _occurrence_key(source) and not target_existed:
                    continue
                traces[key][branch_name].append(_Trace(
                    branch_name,
                    source,
                    target.filename,
                    target_existed,
                ))

    return traces


def _apply_traces(
    base_occurrences: Dict[OccurrenceKey, PotentialSecret],
    left_occurrences: Dict[OccurrenceKey, PotentialSecret],
    right_occurrences: Dict[OccurrenceKey, PotentialSecret],
    traces: Dict[OccurrenceKey, Dict[str, List[_Trace]]],
    merged: SecretsCollection,
    decisions: Dict[OccurrenceKey, MergeDecision],
) -> None:
    selected_traces = {
        key: _select_trace(key, branch_traces, left_occurrences, right_occurrences)
        for key, branch_traces in traces.items()
    }
    source_usage: Dict[OccurrenceKey, int] = defaultdict(int)
    for key, trace in selected_traces.items():
        if trace is None or trace.target_existed:
            continue
        if os.path.dirname(trace.source.filename) != os.path.dirname(key[0]):
            continue
        source_usage[_occurrence_key(trace.source)] += 1

    for key, branch_traces in traces.items():
        if key in base_occurrences and not _is_exact_trace(key, branch_traces):
            continue
        if (
            key in base_occurrences
            and key in left_occurrences
            and key in right_occurrences
        ):
            continue

        secret = _find_secret(merged, key)
        if secret is None:
            continue

        trace = selected_traces[key]
        if trace is not None and source_usage[_occurrence_key(trace.source)] > 1:
            trace = None
        reason = _classify_trace(key, trace, left_occurrences, right_occurrences)
        if reason in {
            'ambiguous-source',
            'deleted-and-readded',
        }:
            secret.is_secret = None
        elif reason == 'same-directory-migration':
            if trace is not None:
                secret.is_secret = trace.source.is_secret

        if trace is not None:
            secret.is_verified = secret.is_verified or trace.source.is_verified
        _add_decision(
            decisions,
            secret,
            reason,
            trace.source.filename if trace is not None else None,
        )


def _is_exact_trace(
    key: OccurrenceKey,
    branch_traces: Dict[str, List[_Trace]],
) -> bool:
    return any(
        _occurrence_key(trace.source) == key
        for traces in branch_traces.values()
        for trace in traces
    )


def _select_trace(
    key: OccurrenceKey,
    branch_traces: Dict[str, List[_Trace]],
    left_occurrences: Dict[OccurrenceKey, PotentialSecret],
    right_occurrences: Dict[OccurrenceKey, PotentialSecret],
) -> Optional[_Trace]:
    exact = [
        trace
        for traces in branch_traces.values()
        for trace in traces
        if _occurrence_key(trace.source) == key
    ]
    if len(exact) == 1:
        return exact[0]

    selected: List[_Trace] = []
    for traces in branch_traces.values():
        candidate = _select_branch_trace(
            traces,
            left_occurrences,
            right_occurrences,
        )
        if candidate is not None:
            selected.append(candidate)
    return selected[0] if len(selected) == 1 else None


def _select_branch_trace(
    traces: List[_Trace],
    left_occurrences: Dict[OccurrenceKey, PotentialSecret],
    right_occurrences: Dict[OccurrenceKey, PotentialSecret],
) -> Optional[_Trace]:
    deleted = [
        trace
        for trace in traces
        if _occurrence_key(trace.source) not in left_occurrences
        and _occurrence_key(trace.source) not in right_occurrences
    ]
    same_directory = [
        trace
        for trace in deleted
        if (
            os.path.dirname(trace.source.filename)
            == os.path.dirname(trace.target_filename)
        )
    ]
    new_file_same_directory = [
        trace for trace in same_directory if not trace.target_existed
    ]
    if len(new_file_same_directory) == 1:
        return new_file_same_directory[0]
    if len(same_directory) == 1:
        return same_directory[0]
    if len(deleted) == 1:
        return deleted[0]
    return None


def _classify_trace(
    key: OccurrenceKey,
    trace: Optional[_Trace],
    left_occurrences: Dict[OccurrenceKey, PotentialSecret],
    right_occurrences: Dict[OccurrenceKey, PotentialSecret],
) -> str:
    if trace is None:
        return 'ambiguous-source'
    if trace.target_existed or _occurrence_key(trace.source) == key:
        return 'deleted-and-readded'
    if key in left_occurrences and key in right_occurrences:
        return 'ambiguous-source'
    source_key = _occurrence_key(trace.source)
    if source_key in left_occurrences or source_key in right_occurrences:
        return 'ambiguous-source'
    if os.path.dirname(trace.source.filename) == os.path.dirname(key[0]):
        return 'same-directory-migration'
    return 'cross-directory-addition'


def _find_secret(
    collection: SecretsCollection,
    key: OccurrenceKey,
) -> Optional[PotentialSecret]:
    for secret in collection[key[0]]:
        if _occurrence_key(secret) == key:
            return secret
    return None


def _add_decision(
    decisions: Dict[OccurrenceKey, MergeDecision],
    secret: PotentialSecret,
    reason: str,
    source_path: Optional[str] = None,
) -> None:
    decisions[_occurrence_key(secret)] = MergeDecision(
        reason,
        secret.filename,
        secret.type,
        secret.secret_hash,
        source_path,
    )


def _build_report(
    collection: SecretsCollection,
    decisions: Dict[OccurrenceKey, MergeDecision],
) -> BaselineMergeReport:
    approved_migrations: List[MergeDecision] = []
    unapproved_additions: List[MergeDecision] = []
    requiring_resignature: List[MergeDecision] = []

    for _, secret in collection:
        decision = decisions.get(_occurrence_key(secret))
        if decision is None:
            continue
        if decision.reason == 'same-directory-migration' and secret.is_secret is False:
            approved_migrations.append(decision)
        elif secret.is_secret is None and decision.reason in {
            'added',
            'cross-directory-addition',
            'same-directory-migration',
        }:
            unapproved_additions.append(decision)
        elif decision.reason in {
            'ambiguous-source',
            'conflicting-decisions',
            'deleted-and-readded',
        }:
            requiring_resignature.append(decision)

    return BaselineMergeReport(
        sorted(approved_migrations),
        sorted(unapproved_additions),
        sorted(requiring_resignature),
    )

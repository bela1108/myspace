# -*- coding: utf-8 -*-

from __future__ import absolute_import

from collections import namedtuple

from .utils import get_bytes


__all__ = [
    'GENESIS_GENERATION',
    'REASON_ADDED', 'REASON_RETAINED', 'REASON_RELOADED',
    'REASON_RECLASSIFIED', 'REASON_REVOKED',
    'REQUEST_PENDING', 'REQUEST_IN_FLIGHT',
    'DECISION_MATCHED', 'DECISION_UNCLASSIFIED',
    'DECISION_RETAINED_POLICY', 'DECISION_RELOADED',
    'DECISION_RECLASSIFIED', 'DECISION_RULE_REVOKED',
    'DECISION_NO_SNAPSHOT',
    'RuleEntry', 'Classification', 'MigrationRecord',
    'ComplianceDecision', 'MatchingSnapshot', 'MatcherRegistry',
]

GENESIS_GENERATION = 0

REASON_ADDED = 'added'
REASON_RETAINED = 'retained'
REASON_RELOADED = 'reloaded'
REASON_RECLASSIFIED = 'reclassified'
REASON_REVOKED = 'revoked'

REQUEST_PENDING = 'pending'
REQUEST_IN_FLIGHT = 'in_flight'

DECISION_MATCHED = 'matched'
DECISION_UNCLASSIFIED = 'unclassified'
DECISION_RETAINED_POLICY = 'retained_policy'
DECISION_RELOADED = 'reloaded'
DECISION_RECLASSIFIED = 'reclassified'
DECISION_RULE_REVOKED = 'rule_revoked'
DECISION_NO_SNAPSHOT = 'snapshot_not_found'


RuleEntry = namedtuple('RuleEntry', [
    'rule_id', 'version', 'mime', 'extension', 'matcher'
])
Classification = namedtuple('Classification', [
    'generation', 'rule_id', 'version', 'mime', 'extension', 'matched'
])
MigrationRecord = namedtuple('MigrationRecord', [
    'generation', 'reason', 'rule_id', 'previous', 'current'
])
ComplianceDecision = namedtuple('ComplianceDecision', [
    'request_state', 'generation', 'rule_id', 'version', 'mime',
    'extension', 'matched', 'reason'
])
for immutable_type in (
    RuleEntry, Classification, MigrationRecord, ComplianceDecision
):
    immutable_type.__slots__ = ()


def _rule_identity(matcher, rule_id=None, version=None):
    if rule_id is None:
        rule_id = getattr(matcher, 'rule_id', None)
    if rule_id is None:
        rule_id = '%s.%s' % (type(matcher).__module__, type(matcher).__name__)

    if version is None:
        version = getattr(matcher, 'version', 1)

    return rule_id, version


def _make_entry(matcher, rule_id=None, version=None):
    matcher_rule_id, matcher_version = _rule_identity(
        matcher, rule_id, version
    )
    frozen_matcher = _FrozenMatcher(matcher)
    return RuleEntry(
        rule_id=matcher_rule_id,
        version=matcher_version,
        mime=frozen_matcher.mime,
        extension=frozen_matcher.extension,
        matcher=frozen_matcher,
    )


class _FrozenMatcher(object):
    __slots__ = ('rule_id', 'version', 'mime', 'extension', '_matcher')

    def __init__(self, matcher):
        rule_id, version = _rule_identity(matcher)
        object.__setattr__(self, 'rule_id', rule_id)
        object.__setattr__(self, 'version', version)
        object.__setattr__(self, 'mime', matcher.mime)
        object.__setattr__(self, 'extension', matcher.extension)
        object.__setattr__(self, '_matcher', matcher)

    def __setattr__(self, name, value):
        raise AttributeError('frozen matcher attributes cannot be changed')

    def __delattr__(self, name):
        raise AttributeError('frozen matcher attributes cannot be deleted')

    def match(self, buf):
        return self._matcher.match(buf)


class MatchingSnapshot(object):
    """Immutable, ordered set of approved matcher rules."""

    __slots__ = ('_generation', '_entries', '_by_rule')

    def __init__(self, generation, matchers, approved=True):
        if not approved:
            raise ValueError('only approved matchers can be snapshotted')

        entries = tuple(_make_entry(matcher) for matcher in tuple(matchers))
        identities = {}
        for entry in entries:
            identity = (entry.rule_id, entry.mime, entry.extension)
            if identity in identities:
                raise ValueError('duplicate matcher rule: %s' % entry.rule_id)
            identities[identity] = entry

        by_rule = {}
        for entry in entries:
            if entry.rule_id in by_rule:
                existing = by_rule[entry.rule_id]
                raise ValueError(
                    'conflicting matcher rule %s: %s/%s conflicts with %s/%s'
                    % (entry.rule_id, entry.mime, entry.extension,
                       existing.mime, existing.extension)
                )
            by_rule[entry.rule_id] = entry

        object.__setattr__(self, '_generation', generation)
        object.__setattr__(self, '_entries', entries)
        object.__setattr__(self, '_by_rule', by_rule)

    def __setattr__(self, name, value):
        raise AttributeError('matching snapshot is immutable')

    def __delattr__(self, name):
        raise AttributeError('matching snapshot is immutable')

    @property
    def generation(self):
        return self._generation

    @property
    def rules(self):
        return self._entries

    @property
    def rule_ids(self):
        return tuple(entry.rule_id for entry in self._entries)

    def get_rule(self, rule_id):
        return self._by_rule.get(rule_id)

    def contains_rule(self, rule_id):
        return rule_id in self._by_rule

    def match(self, obj):
        buf = get_bytes(obj)
        for entry in self._entries:
            if entry.matcher.match(buf):
                return self._classification(entry, True)
        return self._classification(None, False)

    def _classification(self, entry, matched):
        if entry is None:
            return Classification(
                generation=self._generation, rule_id=None, version=None,
                mime=None, extension=None, matched=False
            )
        return Classification(
            generation=self._generation, rule_id=entry.rule_id,
            version=entry.version, mime=entry.mime,
            extension=entry.extension, matched=matched
        )


class MatcherRegistry(object):
    """Append-only matcher generations with migration audit records."""

    def __init__(self):
        self._snapshots = {}
        self._generations = ()
        self._current_generation = None
        self._migrations = {}

    @property
    def current_generation(self):
        return self._current_generation

    @property
    def generations(self):
        return self._generations

    def get_snapshot(self, generation):
        return self._snapshots.get(generation)

    def migration_records(self, generation):
        return self._migrations.get(generation, ())

    def load_snapshot(self, matchers, generation=None, approved=True):
        if generation is None:
            generation = self._next_generation()
        if generation in self._snapshots:
            raise ValueError(
                'snapshot generation already exists: %s' % generation
            )

        snapshot = MatchingSnapshot(generation, matchers, approved=approved)
        previous = self._snapshots.get(self._current_generation)
        records = self._build_migration(generation, previous, snapshot)

        self._snapshots[generation] = snapshot
        self._migrations[generation] = records
        self._generations = self._generations + (generation,)
        self._current_generation = generation
        return snapshot, records

    def classify(self, obj, generation=None):
        snapshot = self._snapshot_for(generation)
        if snapshot is None:
            return None
        return snapshot.match(obj)

    def resolve_request(self, obj, request_state, selected_generation=None):
        if request_state == REQUEST_IN_FLIGHT:
            if selected_generation is None:
                raise ValueError(
                    'in-flight requests require a selected generation'
                )
            return self.resolve_in_flight(obj, selected_generation)
        if request_state == REQUEST_PENDING:
            return self.resolve_pending(obj, selected_generation)
        raise ValueError('unsupported request state: %s' % request_state)

    def resolve_in_flight(self, obj, selected_generation):
        classification = self.classify(obj, selected_generation)
        if classification is None:
            return self._missing_snapshot_decision(
                REQUEST_IN_FLIGHT, selected_generation
            )
        if not classification.matched:
            return self._decision(
                classification, DECISION_UNCLASSIFIED, REQUEST_IN_FLIGHT
            )
        return self._decision(
            classification, DECISION_RETAINED_POLICY, REQUEST_IN_FLIGHT
        )

    def resolve_pending(self, obj, observed_generation=None):
        current = self._snapshots.get(self._current_generation)
        if current is None:
            return self._missing_snapshot_decision(
                REQUEST_PENDING, self._current_generation
            )

        classification = current.match(obj)
        previous = None
        if observed_generation is not None:
            previous = self.classify(obj, observed_generation)
            if previous is None:
                return self._missing_snapshot_decision(
                    REQUEST_PENDING, observed_generation
                )

        if not classification.matched:
            if previous is not None and previous.matched:
                return self._decision(
                    classification, DECISION_RULE_REVOKED, REQUEST_PENDING
                )
            return self._decision(
                classification, DECISION_UNCLASSIFIED, REQUEST_PENDING
            )

        if observed_generation is None \
                or observed_generation == current.generation:
            return self._decision(
                classification, DECISION_MATCHED, REQUEST_PENDING
            )
        if not previous.matched:
            return self._decision(
                classification, DECISION_MATCHED, REQUEST_PENDING
            )
        if not current.contains_rule(previous.rule_id):
            return self._decision(
                classification, DECISION_RULE_REVOKED, REQUEST_PENDING
            )
        if previous.rule_id != classification.rule_id \
                or previous.mime != classification.mime \
                or previous.extension != classification.extension:
            return self._decision(
                classification, DECISION_RECLASSIFIED, REQUEST_PENDING
            )
        return self._decision(
            classification, DECISION_RELOADED, REQUEST_PENDING
        )

    def _next_generation(self):
        if not self._generations:
            return GENESIS_GENERATION + 1
        return max(self._generations) + 1

    def _snapshot_for(self, generation):
        if generation is None:
            return self._snapshots.get(self._current_generation)
        return self._snapshots.get(generation)

    def _build_migration(self, generation, previous, current):
        if previous is None:
            return tuple(
                MigrationRecord(
                    generation=generation, reason=REASON_ADDED,
                    rule_id=entry.rule_id, previous=None, current=entry
                )
                for entry in current.rules
            )

        records = []
        for entry in current.rules:
            old_entry = previous.get_rule(entry.rule_id)
            if old_entry is None:
                reason = REASON_ADDED
            elif old_entry.mime == entry.mime \
                    and old_entry.extension == entry.extension \
                    and old_entry.version == entry.version:
                reason = REASON_RETAINED
            elif old_entry.mime == entry.mime \
                    and old_entry.extension == entry.extension:
                reason = REASON_RELOADED
            else:
                reason = REASON_RECLASSIFIED
            records.append(MigrationRecord(
                generation=generation,
                reason=reason,
                rule_id=entry.rule_id,
                previous=old_entry,
                current=entry,
            ))

        for entry in previous.rules:
            if not current.contains_rule(entry.rule_id):
                records.append(MigrationRecord(
                    generation=generation,
                    reason=REASON_REVOKED,
                    rule_id=entry.rule_id,
                    previous=entry,
                    current=None,
                ))

        return tuple(records)

    def _missing_snapshot_decision(self, request_state, generation):
        return ComplianceDecision(
            request_state=request_state, generation=generation, rule_id=None,
            version=None, mime=None, extension=None, matched=False,
            reason=DECISION_NO_SNAPSHOT
        )

    def _decision(self, classification, reason, request_state=REQUEST_PENDING):
        return ComplianceDecision(
            request_state=request_state,
            generation=classification.generation,
            rule_id=classification.rule_id,
            version=classification.version,
            mime=classification.mime,
            extension=classification.extension,
            matched=classification.matched,
            reason=reason,
        )

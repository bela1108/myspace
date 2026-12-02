"""Tests for explainable silence arbitration on correlation matches.

The scenarios use fixed timestamps so that the silence half-open boundary,
mid-window handover end and concurrent departments are deterministic.
"""

from datetime import datetime, timedelta, timezone

import pytest

from sigma.collection import SigmaCollection
from sigma.matching import (
    CorrelationVerdict,
    Event,
    EventLogSource,
    NotificationDecision,
    NotificationGate,
    SigmaMatcher,
    SilencePolicy,
    SilenceWindow,
)

UTC = timezone.utc

# Fixed time records: a work handover silence runs from 09:00 up to 09:15.
T0 = datetime(2026, 12, 3, 9, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 3, 9, 5, tzinfo=UTC)
T2 = datetime(2026, 12, 3, 9, 10, tzinfo=UTC)
T3 = datetime(2026, 12, 3, 9, 15, tzinfo=UTC)
T4 = datetime(2026, 12, 3, 9, 20, tzinfo=UTC)

CORRELATION_YAML = """
title: Signal A
name: signal_a
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "a"
    condition: selection
---
title: Signal B
name: signal_b
status: test
logsource:
    category: test
    product: test
detection:
    selection:
        event: "b"
    condition: selection
---
title: Two Signal Correlation
name: two_signal_corr
status: test
correlation:
    type: temporal
    rules:
        - signal_a
        - signal_b
    group-by:
        - user
    timespan: 10m
"""


@pytest.fixture
def collection():
    return SigmaCollection.from_yaml(CORRELATION_YAML)


@pytest.fixture
def correlation_rule(collection):
    return next(rule for rule in collection.rules if rule.name == "two_signal_corr")


@pytest.fixture
def logsource():
    return EventLogSource(category="test", product="test")


def _correlation_match(
    matcher: SigmaMatcher, logsource: EventLogSource, user, department, first, second
):
    """Feed the two signals and return the correlation rule hit."""
    matcher.match(
        Event(
            timestamp=first,
            logsource=logsource,
            data={"event": "a", "user": user, "department": department},
        )
    )
    matches = matcher.match(
        Event(
            timestamp=second,
            logsource=logsource,
            data={"event": "b", "user": user, "department": department},
        )
    )
    correlation_matches = [match for match in matches if match.rule.name == "two_signal_corr"]
    assert len(correlation_matches) == 1
    return correlation_matches[0]


def test_silence_window_is_half_open():
    window = SilenceWindow(department="sec", start=T0, end=T3)
    assert window.contains(T0)
    assert window.contains(T1)
    assert not window.contains(T3)
    assert not window.contains(T4)


def test_invalid_silence_window_is_rejected():
    with pytest.raises(ValueError):
        SilenceWindow(department="sec", start=T3, end=T0)


def test_invalid_policy_generation_is_rejected():
    with pytest.raises(ValueError):
        SilencePolicy(generation=0)


def test_missing_department_defaults_to_notify(collection, correlation_rule, logsource):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)])
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        matcher.match(
            Event(timestamp=T0, logsource=logsource, data={"event": "a", "user": "alice"})
        )
        matches = matcher.match(
            Event(timestamp=T1, logsource=logsource, data={"event": "b", "user": "alice"})
        )
    match = next(match for match in matches if match.rule.name == "two_signal_corr")
    verdict = gate.process(match)

    assert verdict.department is None
    assert verdict.decision is NotificationDecision.NOTIFY
    assert "no department field present" in verdict.reasons[1]


def test_detection_hit_is_retained_even_when_silenced(collection, correlation_rule, logsource):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=1)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)

    # The pySigma detection condition still produces the real correlation hit.
    verdict = gate.process(match)
    assert verdict.match is match
    assert verdict.decision is NotificationDecision.SILENCED
    assert verdict.notify is False
    assert verdict.silenced_by is not None
    assert verdict.silenced_by.department == "sec"


def test_silence_ending_midway_allows_later_notification(collection, correlation_rule, logsource):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=1)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        # Pair completed at 09:05: still inside the handover silence.
        silenced_match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)
        # Pair completed exactly at the 09:15 silence end boundary.
        boundary_match = _correlation_match(matcher, logsource, "alice", "sec", T2, T3)
        # Pair completed at 09:20, after the silence window ended.
        later_match = _correlation_match(matcher, logsource, "alice", "sec", T3, T4)

    silenced = gate.process(silenced_match)
    boundary = gate.process(boundary_match)
    later = gate.process(later_match)

    assert silenced.decision is NotificationDecision.SILENCED
    assert boundary.decision is NotificationDecision.NOTIFY
    assert later.decision is NotificationDecision.NOTIFY
    # Every alert, including the silenced one, stays in the offline audit trail.
    assert [verdict.match for verdict in gate.audit_log()] == [
        silenced_match,
        boundary_match,
        later_match,
    ]
    assert [verdict.notify for verdict in gate.notifications()] == [True, True]


def test_other_departments_remain_notifiable_during_silence(
    collection, correlation_rule, logsource
):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=1)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        sec_match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)
        netops_match = _correlation_match(matcher, logsource, "carol", "netops", T0, T1)

    sec_verdict = gate.process(sec_match)
    netops_verdict = gate.process(netops_match)

    assert sec_verdict.decision is NotificationDecision.SILENCED
    assert netops_verdict.decision is NotificationDecision.NOTIFY
    assert netops_verdict.department == "netops"
    assert netops_verdict.silenced_by is None


def test_repeated_consumption_is_idempotent(collection, correlation_rule, logsource):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=1)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)

    first = gate.process(match)
    replayed = gate.process(match)

    assert replayed is first
    assert len(gate.audit_log()) == 1
    assert len(gate.notifications()) == 0

    # An independently reconstructed but identical event stream has the same identity.
    with SigmaMatcher(collection) as replay_matcher:
        rebuilt = _correlation_match(replay_matcher, logsource, "alice", "sec", T0, T1)
    assert gate.build_correlation_key(rebuilt) == first.correlation_key
    assert gate.process(rebuilt) is first
    assert len(gate.audit_log()) == 1


def test_original_verdict_state_can_be_traced_after_policy_change(
    collection, correlation_rule, logsource
):
    gen_one = SilencePolicy.create(
        [SilenceWindow(department="sec", start=T0, end=T3)], generation=1
    )
    gate = NotificationGate([correlation_rule], gen_one)

    with SigmaMatcher(collection) as matcher:
        early_match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)
    early_verdict = gate.process(early_match)
    early_key = early_verdict.correlation_key

    # A new configuration generation removes the silence; old verdicts must stay intact.
    gate.update_policy(SilencePolicy.create(windows=[], generation=2))
    with SigmaMatcher(collection) as matcher:
        later_match = _correlation_match(matcher, logsource, "alice", "sec", T3, T4)
    later_verdict = gate.process(later_match)

    traced = gate.get_verdict(early_key)
    assert traced is early_verdict
    assert traced.decision is NotificationDecision.SILENCED
    assert traced.policy_generation == 1
    assert later_verdict.decision is NotificationDecision.NOTIFY
    assert later_verdict.policy_generation == 2


def test_verdict_reports_window_and_configuration_generation(
    collection, correlation_rule, logsource
):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=7)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        match = _correlation_match(matcher, logsource, "alice", "sec", T0, T1)
    verdict = gate.process(match)

    assert verdict.window_info.rule_name == "two_signal_corr"
    assert verdict.window_info.timespan_spec == "10m"
    assert verdict.window_info.window_seconds == 600
    assert verdict.window_info.event_count == 2
    assert verdict.window_info.group_values == {"user": "alice"}
    assert verdict.window_info.window_start == T0
    assert verdict.window_info.window_end == T1
    assert verdict.window_info.match_timestamp == T1
    assert verdict.policy_generation == 7

    serialized = verdict.to_dict()
    assert serialized["window"]["timespan"] == "10m"
    assert serialized["window"]["window_seconds"] == 600
    assert serialized["policy_generation"] == 7
    assert serialized["decision"] == "silenced"
    assert serialized["silenced_by"]["start"] == T0.isoformat()
    assert serialized["silenced_by"]["end"] == T3.isoformat()


def test_multi_department_alert_is_not_silenced_by_a_single_department_window(
    collection, correlation_rule, logsource
):
    policy = SilencePolicy.create([SilenceWindow(department="sec", start=T0, end=T3)], generation=1)
    gate = NotificationGate([correlation_rule], policy)

    with SigmaMatcher(collection) as matcher:
        matcher.match(
            Event(
                timestamp=T0,
                logsource=logsource,
                data={"event": "a", "user": "alice", "department": "sec"},
            )
        )
        matches = matcher.match(
            Event(
                timestamp=T1,
                logsource=logsource,
                data={"event": "b", "user": "alice", "department": "netops"},
            )
        )
    match = next(match for match in matches if match.rule.name == "two_signal_corr")
    verdict = gate.process(match)

    assert isinstance(verdict, CorrelationVerdict)
    assert verdict.decision is NotificationDecision.NOTIFY
    assert set(verdict.department.split(",")) == {"netops", "sec"}

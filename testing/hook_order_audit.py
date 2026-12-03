"""
Release-check helper: compare hook call order before and after a new plugin.

The module runs ordinary *synthetic* hooks only.  Every implementation gets an
opaque synthetic label (impl-a ...) so neither plugin objects, file names,
function reprs nor any user data can leak into the archives.

It answers one release question: after inserting a new plugin, did the
pre-existing security approval outcome move because of tryfirst, trylast or
wrapper ordering?  Three concerns are archived separately:

1. the ordered call sequence (including wrapper entry/exit points),
2. the final hook result and the derived approval verdict,
3. the set of implementations explicitly marked as order-commutable.

A difference that only permutes explicitly commutable implementations, and
leaves the verdict untouched, is reported as a no-impact change.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
import difflib
import json
from pathlib import Path
from typing import Any
from typing import Final
from typing import Literal
from typing import TypeAlias

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager


PROJECT_NAME: Final = "hook-order-audit"
hookspec: Final = HookspecMarker(PROJECT_NAME)
hookimpl: Final = HookimplMarker(PROJECT_NAME)

#: Synthetic approval tokens.  They deliberately carry no user data.
ALLOW: Final = "allow"
DENY: Final = "deny"
ABSTAIN: Final = "abstain"

EventKind: TypeAlias = Literal[
    "wrapper_enter",
    "wrapper_exit",
    "impl_enter",
    "impl_exit",
    "result",
]
Phase: TypeAlias = Literal["setup", "teardown"]
Kind: TypeAlias = Literal["plain", "wrapper", "old_wrapper"]
Verdict: TypeAlias = Literal["allow", "deny", "abstain"]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One entry in the synthetic call sequence."""

    kind: EventKind
    label: str
    phase: Phase
    token: str | None = None

    def as_dict(self) -> dict[str, str]:
        data: dict[str, str] = {
            "kind": self.kind,
            "label": self.label,
            "phase": self.phase,
        }
        if self.token is not None:
            data["token"] = self.token
        return data


@dataclass(slots=True)
class SequenceRecorder:
    """Records the synthetic call sequence without touching plugin objects."""

    events: list[AuditEvent] = field(default_factory=list)

    def record(
        self,
        kind: EventKind,
        label: str,
        phase: Phase,
        token: str | None = None,
    ) -> None:
        self.events.append(AuditEvent(kind, label, phase, token))


@dataclass(frozen=True, slots=True)
class ImplSpec:
    """Declarative description of one synthetic hook implementation.

    ``label`` is the only identity that ever reaches a report, so it must be
    an opaque synthetic name rather than anything derived from real code.
    """

    label: str
    kind: Kind = "plain"
    tryfirst: bool = False
    trylast: bool = False
    token: str | None = None
    commutable: bool = False


@dataclass(frozen=True, slots=True)
class Scenario:
    """A before/after pair of synthetic plugin configurations."""

    name: str
    baseline: Sequence[ImplSpec]
    candidate: Sequence[ImplSpec]
    firstresult: bool = True


@dataclass(frozen=True, slots=True)
class Trace:
    """Everything observed while running one synthetic configuration."""

    sequence: list[AuditEvent]
    result: object
    verdict: Verdict
    commutable: frozenset[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "sequence": [event.as_dict() for event in self.sequence],
            "ordered_labels": [
                event.label
                for event in self.sequence
                if event.kind in ("wrapper_enter", "impl_enter")
            ],
            "result": self.result,
            "verdict": self.verdict,
            "commutable_implementations": sorted(self.commutable),
        }


@dataclass(frozen=True, slots=True)
class SequenceDiff:
    """A minimal unified diff over the ordered implementation labels."""

    lines: tuple[str, ...]
    changed_labels: frozenset[str]
    commutable_only: bool


@dataclass(frozen=True, slots=True)
class AuditReport:
    """The release verdict for one scenario."""

    scenario: str
    baseline: Trace
    candidate: Trace
    sequence_diff: SequenceDiff
    result_changed: bool
    verdict_changed: bool
    approval_drift: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "approval_drift": self.approval_drift,
            "verdict_changed": self.verdict_changed,
            "result_changed": self.result_changed,
            "sequence_change_is_commutable_only": (
                self.sequence_diff.commutable_only
            ),
            "minimal_sequence_diff": list(self.sequence_diff.lines),
            "changed_labels": sorted(self.sequence_diff.changed_labels),
            "baseline": self.baseline.as_dict(),
            "candidate": self.candidate.as_dict(),
        }


def _make_plugin(spec: ImplSpec, recorder: SequenceRecorder) -> object:
    """Build an anonymous plugin holding one synthetic implementation."""

    label = spec.label
    token = spec.token

    if spec.kind == "plain":

        def implementation(self: object) -> str | None:
            recorder.record("impl_enter", label, "setup")
            if token is not None:
                recorder.record("result", label, "setup", token)
            recorder.record("impl_exit", label, "setup")
            return token

        decorated = hookimpl(
            tryfirst=spec.tryfirst, trylast=spec.trylast
        )(implementation)
        namespace = {"approve": decorated}

    elif spec.kind == "wrapper":

        def implementation(self: object) -> object:
            recorder.record("wrapper_enter", label, "setup")
            outcome = yield
            recorder.record("wrapper_exit", label, "teardown", outcome)
            return outcome

        decorated = hookimpl(
            wrapper=True, tryfirst=spec.tryfirst, trylast=spec.trylast
        )(implementation)
        namespace = {"approve": decorated}

    else:

        def implementation(self: object) -> object:
            recorder.record("wrapper_enter", label, "setup")
            outcome = yield
            recorder.record(
                "wrapper_exit", label, "teardown", outcome.get_result()
            )

        decorated = hookimpl(
            hookwrapper=True, tryfirst=spec.tryfirst, trylast=spec.trylast
        )(implementation)
        namespace = {"approve": decorated}

    return type(f"SyntheticPlugin_{label}", (), namespace)()


class _ApprovalSpec:
    @hookspec(firstresult=True)
    def approve(self) -> str | None:
        """Synthetic security approval decision hook."""


class _NonFirstApprovalSpec:
    @hookspec
    def approve(self) -> str | None:
        """Synthetic security approval decision hook."""


def _verdict_from_events(events: Sequence[AuditEvent]) -> Verdict:
    tokens = [event.token for event in events if event.kind == "result"]
    if DENY in tokens:
        return "deny"
    if ALLOW in tokens:
        return "allow"
    return "abstain"


def run_trace(
    specs: Sequence[ImplSpec], *, firstresult: bool = True
) -> Trace:
    """Run one synthetic configuration and capture sequence and result."""

    recorder = SequenceRecorder()
    manager = PluginManager(PROJECT_NAME)
    manager.add_hookspecs(
        _ApprovalSpec if firstresult else _NonFirstApprovalSpec
    )
    for index, spec in enumerate(specs):
        manager.register(
            _make_plugin(spec, recorder), name=f"synthetic-{index}"
        )

    result = manager.hook.approve()
    verdict = _verdict_from_events(recorder.events)
    commutable = frozenset(spec.label for spec in specs if spec.commutable)
    return Trace(
        sequence=list(recorder.events),
        result=result,
        verdict=verdict,
        commutable=commutable,
    )


def _sequence_diff(baseline: Trace, candidate: Trace) -> SequenceDiff:
    before = baseline.as_dict()["ordered_labels"]
    after = candidate.as_dict()["ordered_labels"]
    lines = tuple(
        difflib.unified_diff(
            before,
            after,
            fromfile="baseline/ordered_labels",
            tofile="candidate/ordered_labels",
            lineterm="",
            n=1,
        )
    )
    changed = {
        line[1:]
        for line in lines
        if line[:1] in ("+", "-") and not line.startswith(("+++", "---"))
    }
    known = baseline.commutable | candidate.commutable
    commutable_only = bool(changed) and changed.issubset(known)
    return SequenceDiff(
        lines=lines,
        changed_labels=frozenset(changed),
        commutable_only=commutable_only,
    )


def compare_scenario(scenario: Scenario) -> AuditReport:
    """Run both configurations and decide whether approval drifted."""

    baseline = run_trace(scenario.baseline, firstresult=scenario.firstresult)
    candidate = run_trace(scenario.candidate, firstresult=scenario.firstresult)
    diff = _sequence_diff(baseline, candidate)
    result_changed = baseline.result != candidate.result
    verdict_changed = baseline.verdict != candidate.verdict
    return AuditReport(
        scenario=scenario.name,
        baseline=baseline,
        candidate=candidate,
        sequence_diff=diff,
        result_changed=result_changed,
        verdict_changed=verdict_changed,
        approval_drift=verdict_changed,
    )


def no_impact_scenario() -> Scenario:
    """A new commutable impl joins the chain but keeps the verdict."""

    baseline = (
        ImplSpec("impl-a", token=ABSTAIN, commutable=True),
        ImplSpec("impl-allow", token=ALLOW, commutable=True),
    )
    candidate = (
        ImplSpec(
            "impl-new",
            token=ABSTAIN,
            commutable=True,
        ),
        ImplSpec("impl-a", token=ABSTAIN, commutable=True),
        ImplSpec("impl-allow", token=ALLOW, commutable=True),
    )
    return Scenario(
        "no_impact_commutable_reorder",
        baseline,
        candidate,
        firstresult=False,
    )


def wrapper_order_scenario() -> Scenario:
    """Wrapper insertion changes wrapper nesting but not the verdict.

    The new wrapper is explicitly marked commutable, so the added wrapper
    entry/exit is a commutable-only sequence change.
    """

    baseline = (
        ImplSpec("impl-allow", token=ALLOW, commutable=True),
        ImplSpec("wrap-outer", kind="old_wrapper", commutable=True),
    )
    candidate = (
        ImplSpec("impl-allow", token=ALLOW, commutable=True),
        ImplSpec("wrap-outer", kind="old_wrapper", commutable=True),
        ImplSpec("wrap-new", kind="wrapper", commutable=True),
    )
    return Scenario(
        "no_impact_wrapper_order",
        baseline,
        candidate,
    )


def approval_drift_scenario() -> Scenario:
    """A new tryfirst veto wins firstresult and flips approval."""

    baseline = (
        ImplSpec("impl-b", token=ABSTAIN),
        ImplSpec("impl-allow", token=ALLOW),
    )
    candidate = (
        ImplSpec("impl-b", token=ABSTAIN),
        ImplSpec("impl-allow", token=ALLOW),
        ImplSpec("impl-new-veto", tryfirst=True, token=DENY),
    )
    return Scenario(
        "real_approval_drift_tryfirst_veto",
        baseline,
        candidate,
    )


def default_scenarios() -> tuple[Scenario, ...]:
    """Acceptance scenarios: no-impact cases and one real drift."""

    return (
        no_impact_scenario(),
        wrapper_order_scenario(),
        approval_drift_scenario(),
    )


def render_report(report: AuditReport) -> str:
    """Render a compact report pointing at the minimal sequence diff."""

    status = "APPROVAL DRIFT" if report.approval_drift else "NO IMPACT"
    lines = [
        f"scenario: {report.scenario}",
        f"status: {status}",
        f"verdict: {report.baseline.verdict} -> {report.candidate.verdict}",
        f"result: {report.baseline.result!r} -> {report.candidate.result!r}",
        (
            "sequence change: commutable implementations only"
            if report.sequence_diff.commutable_only
            else "sequence change: touches non-commutable implementations"
        ),
        "minimal sequence diff:",
    ]
    if report.sequence_diff.lines:
        lines.extend(
            f"  {line}" for line in report.sequence_diff.lines
        )
    else:
        lines.append("  (no sequence difference)")
    lines.append(
        "commutable implementations: "
        + ", ".join(sorted(report.candidate.commutable))
    )
    return "\n".join(lines)


def write_archive(
    reports: Sequence[AuditReport], output_dir: Path
) -> dict[str, Path]:
    """Write the call sequence, result and commutable archives separately.

    Each concern gets its own JSON file so a consumer that only wants the
    call order never has to read the approval results.
    """

    output_dir.mkdir(parents=True, exist_ok=True)
    sequences = {
            report.scenario: {
                "baseline": report.baseline.as_dict()["ordered_labels"],
                "candidate": report.candidate.as_dict()["ordered_labels"],
                "events": {
                    "baseline": [
                        event.as_dict() for event in report.baseline.sequence
                    ],
                    "candidate": [
                        event.as_dict()
                        for event in report.candidate.sequence
                    ],
                },
                "minimal_diff": list(report.sequence_diff.lines),
            }
            for report in reports
        }
    results = {
            report.scenario: {
                "baseline": {
                    "result": report.baseline.result,
                    "verdict": report.baseline.verdict,
                },
                "candidate": {
                    "result": report.candidate.result,
                    "verdict": report.candidate.verdict,
                },
                "result_changed": report.result_changed,
                "verdict_changed": report.verdict_changed,
                "approval_drift": report.approval_drift,
            }
            for report in reports
        }
    commutable = {
            report.scenario: {
                "baseline": sorted(report.baseline.commutable),
                "candidate": sorted(report.candidate.commutable),
                "change_is_commutable_only": (
                    report.sequence_diff.commutable_only
                ),
            }
            for report in reports
        }
    payloads = {
        "sequences": sequences,
        "results": results,
        "commutable": commutable,
    }
    paths: dict[str, Path] = {}
    for name, payload in payloads.items():
        archive_path = output_dir / f"{name}.json"
        archive_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        paths[name] = archive_path
    return paths

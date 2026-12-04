"""Opt-in parameter-commitment tracing for Pluggy hook chains.

The commitment layer lets a reviewer inspect the named approval parameters
that hook implementations actually received and how those parameters moved
between stages.  It is opt-in: attach a ParameterCommitmentAuditor to a
PluginManager and each tracked hook call produces a CommitmentReport with the
pre-call view, the declared allowed transformations and the post-call view,
plus a per-parameter stage timeline.

Plain mappings and ordinary objects keep working without the auditor; the
default Pluggy execution path is not modified.  The auditor instruments the
execution seam that PluginManager.add_hookcall_monitoring uses and drives the
real pluggy._execution._multicall engine, so ordinary implementations, new
style wrappers, old style hookwrappers and tryfirst/trylast ordering are all
preserved.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
import copy
from dataclasses import dataclass
from dataclasses import field
import functools
from typing import Any
from typing import Final
from typing import Protocol
from typing import runtime_checkable
from typing import TYPE_CHECKING

from ._impl import HookImpl
from ._result import Result


if TYPE_CHECKING:
    from ._manager import PluginManager

__all__ = [
    "CommitmentReport",
    "CommitmentTarget",
    "CommitmentView",
    "CommittedParameters",
    "ParameterChange",
    "ParameterCommitment",
    "ParameterCommitmentAuditor",
    "ParameterTrace",
    "ParameterView",
    "StageRecord",
    "TransformDeclaration",
    "TransformDeclarationSet",
    "TransformKind",
    "infer_transform_kind",
]

#: Sentinel for a parameter key that is absent from a snapshot mapping.
_MISSING: Final[Any] = object()


class TransformKind:
    """Coarse labels for the kind of value change observed at a stage."""

    SET: Final[str] = "set"
    NORMALIZE: Final[str] = "normalize"
    COERCE: Final[str] = "coerce"
    ROUND: Final[str] = "round"
    REDACT: Final[str] = "redact"
    ADD: Final[str] = "add"
    DELETE: Final[str] = "delete"


VERDICT_ALLOWED: Final[str] = "allowed"
VERDICT_DENIED: Final[str] = "denied"
VERDICT_UNDECLARED: Final[str] = "undeclared"

PHASE_BEFORE: Final[str] = "before_call"
PHASE_IMPL: Final[str] = "impl"
PHASE_WRAPPER_SETUP: Final[str] = "wrapper_setup"
PHASE_WRAPPER_TEARDOWN: Final[str] = "wrapper_teardown"
PHASE_AFTER: Final[str] = "after_call"


def _values_differ(old: Any, new: Any) -> bool:
    if old is _MISSING or new is _MISSING:
        return old is not new
    try:
        return bool(old != new)
    except Exception:  # noqa: BLE001 - arbitrary parameter values may raise
        return old is not new


def _looks_redacted(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    return "*" in value or value.strip().lower() in {
        "",
        "[redacted]",
        "redacted",
        "***",
    }


def _is_rounding(old: float, new: float) -> bool:
    for digits in range(0, 7):
        try:
            if round(old, digits) == new:
                return True
        except (TypeError, ValueError):
            return False
    return False


def infer_transform_kind(old: Any, new: Any) -> str:
    """Infer a coarse transformation kind from two successive values."""
    if old is _MISSING and new is not _MISSING:
        return TransformKind.ADD
    if new is _MISSING and old is not _MISSING:
        return TransformKind.DELETE
    if type(old) is not type(new):
        return TransformKind.COERCE
    if isinstance(old, str) and isinstance(new, str):
        old_collapsed = "".join(old.split())
        new_collapsed = "".join(new.split())
        if (
            new == old.strip()
            or new == old.strip().upper()
            or new == old.strip().lower()
            or new == old.upper()
            or new == old.lower()
            or new_collapsed == old_collapsed
            or new_collapsed.lower() == old_collapsed.lower()
        ):
            return TransformKind.NORMALIZE
        if _looks_redacted(new):
            return TransformKind.REDACT
    if (
        isinstance(old, (int, float))
        and isinstance(new, (int, float))
        and not isinstance(old, bool)
        and not isinstance(new, bool)
        and _is_rounding(old, new)
    ):
        return TransformKind.ROUND
    if _looks_redacted(new):
        return TransformKind.REDACT
    return TransformKind.SET


def _jsonable(value: Any) -> Any:
    """Convert report values into JSON-serializable data."""
    if value is _MISSING or value is None:
        return None
    if isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [_jsonable(item) for item in value]
    return repr(value)


@dataclass(frozen=True, slots=True)
class ParameterView:
    """An independent snapshot of the committed parameters at one stage."""

    stage: str
    phase: str
    sequence: int
    values: dict[str, Any]

    def get(self, key: str, default: Any = _MISSING) -> Any:
        """Return the captured value for key or default."""
        return self.values.get(key, default)

    def as_dict(self) -> dict[str, Any]:
        """Return a shallow copy of the captured values."""
        return dict(self.values)


#: Read-only alias for ParameterView.
CommitmentView = ParameterView


@dataclass(frozen=True, slots=True)
class StageRecord:
    """One boundary in the hook chain where parameters were observed."""

    sequence: int
    stage: str
    phase: str
    view: ParameterView
    changed_keys: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TransformDeclaration:
    """The transformations the commitment owner allows for one parameter."""

    key: str
    kinds: frozenset[str] = field(
        default_factory=lambda: frozenset({TransformKind.SET})
    )
    rule: str = ""
    check: Callable[[Any, Any], bool] | None = None

    def permits(self, old: Any, new: Any, kind: str) -> bool:
        """Return whether a change of kind is declared for this key."""
        if kind not in self.kinds:
            return False
        if self.check is not None and not self.check(old, new):
            return False
        return True


def _declarations_from_mapping(
    value: Mapping[str, Any],
) -> list[TransformDeclaration]:
    """Build declarations from a key to declaration or kind(s) mapping."""
    declarations: list[TransformDeclaration] = []
    for key, item in value.items():
        if isinstance(item, TransformDeclaration):
            declarations.append(item)
        elif isinstance(item, str):
            declarations.append(
                TransformDeclaration(key=str(key), kinds=frozenset({item}))
            )
        elif isinstance(item, (frozenset, set, tuple, list)):
            declarations.append(
                TransformDeclaration(
                    key=str(key),
                    kinds=frozenset(str(kind) for kind in item),
                )
            )
        else:
            raise TypeError(
                "declaration mapping values must be TransformDeclaration, "
                "a transform kind string, or an iterable of kind strings"
            )
    return declarations


class TransformDeclarationSet:
    """Declared allowed transformations for a set of parameters."""

    def __init__(
        self,
        declarations: Sequence[TransformDeclaration] | Mapping[str, Any] = (),
    ) -> None:
        if isinstance(declarations, Mapping):
            items = _declarations_from_mapping(declarations)
        else:
            items = list(declarations)
        self._by_key: dict[str, TransformDeclaration] = {
            declaration.key: declaration for declaration in items
        }

    def add(self, declaration: TransformDeclaration) -> None:
        """Add or replace the declaration for the given key."""
        self._by_key[declaration.key] = declaration

    def get(self, key: str) -> TransformDeclaration | None:
        """Return the declaration for key, or None."""
        return self._by_key.get(key)

    def keys(self) -> tuple[str, ...]:
        """Return the declared parameter keys in insertion order."""
        return tuple(self._by_key)

    def evaluate(
        self, key: str, old: Any, new: Any, kind: str
    ) -> tuple[bool | None, str]:
        """Classify a change as allowed, denied or undeclared."""
        declaration = self._by_key.get(key)
        if declaration is None:
            return None, "no transformation declaration covers this parameter"
        if declaration.permits(old, new, kind):
            reason = declaration.rule or f"transform {kind!r} is declared"
            return True, reason
        allowed_kinds = ", ".join(sorted(declaration.kinds))
        reason = (
            declaration.rule
            or f"transform {kind!r} is not among declared kinds ({allowed_kinds})"
        )
        return False, reason

    def as_dict(self) -> dict[str, dict[str, Any]]:
        """Serialize the declarations for JSON reports."""
        return {
            key: {
                "kinds": sorted(declaration.kinds),
                "rule": declaration.rule,
            }
            for key, declaration in self._by_key.items()
        }


def _coerce_declaration_set(value: Any) -> TransformDeclarationSet | None:
    """Normalize the several accepted declaration input shapes."""
    if value is None or isinstance(value, TransformDeclarationSet):
        return value
    if isinstance(value, TransformDeclaration):
        return TransformDeclarationSet((value,))
    if isinstance(value, Mapping):
        return TransformDeclarationSet(value)
    if isinstance(value, Sequence):
        return TransformDeclarationSet(value)
    raise TypeError(f"unsupported transformation declaration: {value!r}")


@runtime_checkable
class ParameterCommitment(Protocol):
    """Optional interface for a business object carrying committed parameters.

    A supplier-review business object implements this protocol to hand the
    auditor the live parameter mapping that hook implementations borrow, the
    names of the approved parameters under commitment, and the transformations
    the owner declares implementations may perform.
    """

    def commitment_parameters(self) -> Mapping[str, Any]:
        """Return the live mapping (typically a dict) shared by hook impls."""
        ...

    def commitment_parameter_names(self) -> Sequence[str]:
        """Return the committed parameter names, e.g. the four approvals."""
        ...

    def commitment_allowed_transforms(self) -> TransformDeclarationSet | None:
        """Return the declared allowed transformations, if any."""
        ...


@dataclass(frozen=True, slots=True)
class CommitmentTarget:
    """The resolved parameter mapping and commitment for one hook call."""

    mapping: Mapping[str, Any]
    keys: tuple[str, ...]
    declaration: TransformDeclarationSet | None = None
    label: str = ""


class CommittedParameters(dict):
    """A plain dict that additionally carries a parameter commitment.

    Instances are ordinary mappings: hook implementations receive and mutate
    the same dictionary they would with any plain dict.  The extra commitment
    attributes let the auditor discover the tracked parameter names and the
    declared allowed transformations without an adapter.
    """

    def __init__(
        self,
        *args: Any,
        names: Sequence[str] | None = None,
        allowed_transforms: Any = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.commitment_names: tuple[str, ...] = (
            tuple(names)
            if names is not None
            else tuple(str(key) for key in self.keys())
        )
        self.commitment_declaration: TransformDeclarationSet | None = (
            _coerce_declaration_set(allowed_transforms)
        )

    def commitment_parameters(self) -> Mapping[str, Any]:
        """Return self as the live shared parameter mapping."""
        return self

    def commitment_parameter_names(self) -> Sequence[str]:
        """Return the committed parameter names."""
        return self.commitment_names

    def commitment_allowed_transforms(self) -> TransformDeclarationSet | None:
        """Return the declared allowed transformations."""
        return self.commitment_declaration


@dataclass(frozen=True, slots=True)
class ParameterChange:
    """One observed change of a single parameter at a specific stage."""

    key: str
    sequence: int
    stage: str
    phase: str
    old_value: Any
    new_value: Any
    transform: str
    verdict: str
    allowed: bool | None
    reason: str = ""


@dataclass(frozen=True, slots=True)
class ParameterTrace:
    """The full stage timeline of one approved parameter."""

    key: str
    initial: Any
    final: Any
    events: tuple[ParameterChange, ...]

    @property
    def changed(self) -> bool:
        """Whether the parameter changed at any stage."""
        return bool(self.events)

    def stages(self) -> tuple[str, ...]:
        """Return the stages where this parameter changed, in order."""
        seen: list[str] = []
        for event in self.events:
            if event.stage not in seen:
                seen.append(event.stage)
        return tuple(seen)


def _view_to_dict(view: ParameterView) -> dict[str, Any]:
    return {
        "stage": view.stage,
        "phase": view.phase,
        "sequence": view.sequence,
        "values": {key: _jsonable(value) for key, value in view.values.items()},
    }


@dataclass(frozen=True, slots=True)
class CommitmentReport:
    """The review record for one instrumented hook call.

    The report keeps the three distinguished views apart: pre_call is the view
    before the chain, declaration is the transformations the owner declared,
    and post_call is the view after the whole chain including wrapper
    teardown.  traces maps each committed parameter to its ordered events.
    """

    hook_name: str
    parameters: tuple[str, ...]
    pre_call: ParameterView
    post_call: ParameterView
    stages: tuple[StageRecord, ...]
    traces: Mapping[str, ParameterTrace]
    declaration: TransformDeclarationSet | None = None
    error: str | None = None

    @property
    def before_view(self) -> ParameterView:
        """The pre-call view captured before the hook chain ran."""
        return self.pre_call

    @property
    def after_view(self) -> ParameterView:
        """The post-call view captured after the whole chain, wrappers included."""
        return self.post_call

    @property
    def allowed_transforms(self) -> TransformDeclarationSet | None:
        """The transformations the commitment owner declared as allowed."""
        return self.declaration

    def all_changes(self) -> tuple[ParameterChange, ...]:
        """Return every parameter change in chronological order."""
        return tuple(event for trace in self.traces.values() for event in trace.events)

    def violations(self) -> tuple[ParameterChange, ...]:
        """Return changes that contradict the declared transformations."""
        return tuple(
            change for change in self.all_changes() if change.verdict == VERDICT_DENIED
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report to a JSON-friendly dictionary."""
        return {
            "hook_name": self.hook_name,
            "parameters": list(self.parameters),
            "error": self.error,
            "declaration": (
                None if self.declaration is None else self.declaration.as_dict()
            ),
            "pre_call": _view_to_dict(self.pre_call),
            "post_call": _view_to_dict(self.post_call),
            "stages": [
                {
                    "sequence": stage.sequence,
                    "stage": stage.stage,
                    "phase": stage.phase,
                    "changed_keys": list(stage.changed_keys),
                    "view": _view_to_dict(stage.view),
                }
                for stage in self.stages
            ],
            "traces": {
                key: {
                    "initial": _jsonable(trace.initial),
                    "final": _jsonable(trace.final),
                    "changed": trace.changed,
                    "stages": list(trace.stages()),
                    "events": [
                        {
                            "sequence": event.sequence,
                            "stage": event.stage,
                            "phase": event.phase,
                            "old": _jsonable(event.old_value),
                            "new": _jsonable(event.new_value),
                            "transform": event.transform,
                            "verdict": event.verdict,
                            "allowed": event.allowed,
                            "reason": event.reason,
                        }
                        for event in trace.events
                    ],
                }
                for key, trace in self.traces.items()
            },
            "violations": [
                {
                    "key": change.key,
                    "stage": change.stage,
                    "old": _jsonable(change.old_value),
                    "new": _jsonable(change.new_value),
                    "reason": change.reason,
                }
                for change in self.violations()
            ],
        }

    def render_text(self) -> str:
        """Render a compact English human-readable report."""
        lines: list[str] = []
        lines.append(f"Parameter commitment report for hook {self.hook_name!r}")
        lines.append(f"Parameters: {', '.join(self.parameters)}")
        if self.error is not None:
            lines.append(f"Hook raised: {self.error}")
        lines.append("")
        lines.append(f"Pre-call view (stage #{self.pre_call.sequence}):")
        for key in self.parameters:
            lines.append(f"  {key} = {_jsonable(self.pre_call.get(key))!r}")
        lines.append("")
        lines.append("Declared allowed transformations:")
        if self.declaration is None:
            lines.append("  (none declared)")
        else:
            for key in self.parameters:
                declaration = self.declaration.get(key)
                if declaration is None:
                    lines.append(f"  {key}: (no declaration)")
                else:
                    kinds = ", ".join(sorted(declaration.kinds))
                    rule = f" -- {declaration.rule}" if declaration.rule else ""
                    lines.append(f"  {key}: {kinds}{rule}")
        lines.append("")
        lines.append("Stage timeline:")
        for stage in self.stages:
            changed = ", ".join(stage.changed_keys) or "no parameter change"
            lines.append(
                f"  #{stage.sequence} [{stage.phase}] {stage.stage}: {changed}"
            )
        lines.append("")
        lines.append("Per-parameter traces:")
        for key in self.parameters:
            trace = self.traces[key]
            lines.append(
                f"  {key}: {_jsonable(trace.initial)!r} -> {_jsonable(trace.final)!r}"
            )
            for event in trace.events:
                lines.append(
                    f"    #{event.sequence} [{event.stage}] "
                    f"{_jsonable(event.old_value)!r} => "
                    f"{_jsonable(event.new_value)!r} "
                    f"({event.transform}, {event.verdict})"
                )
        lines.append("")
        changes = self.all_changes()
        denied = self.violations()
        undeclared = [c for c in changes if c.verdict == VERDICT_UNDECLARED]
        lines.append(
            f"Conclusion: {len(changes)} change(s), {len(denied)} denied, "
            f"{len(undeclared)} undeclared."
        )
        return "\n".join(lines)


class _StageGenerator:
    """Generator proxy that records parameter stages around wrapper driving."""

    __slots__ = ("_generator", "_session", "_setup_stage", "_teardown_stage")

    def __init__(
        self,
        generator: Any,
        session: _CommitmentSession,
        setup_stage: str,
        teardown_stage: str,
    ) -> None:
        self._generator = generator
        self._session = session
        self._setup_stage = setup_stage
        self._teardown_stage = teardown_stage

    def __next__(self) -> Any:
        try:
            value = next(self._generator)
        except BaseException:
            self._session.record(self._setup_stage, PHASE_WRAPPER_SETUP)
            raise
        self._session.record(self._setup_stage, PHASE_WRAPPER_SETUP)
        return value

    def send(self, value: Any) -> Any:
        try:
            result = self._generator.send(value)
        except BaseException:
            self._session.record(self._teardown_stage, PHASE_WRAPPER_TEARDOWN)
            raise
        self._session.record(self._teardown_stage, PHASE_WRAPPER_TEARDOWN)
        return result

    def throw(self, *exc: Any) -> Any:
        try:
            result = self._generator.throw(*exc)
        except BaseException:
            self._session.record(self._teardown_stage, PHASE_WRAPPER_TEARDOWN)
            raise
        self._session.record(self._teardown_stage, PHASE_WRAPPER_TEARDOWN)
        return result

    def close(self) -> None:
        self._generator.close()

    @property
    def gi_code(self) -> Any:
        return self._generator.gi_code

    def __getattr__(self, name: str) -> Any:
        return getattr(self._generator, name)


class _CommitmentSession:
    """Accumulates stage snapshots and change events for one hook call."""

    def __init__(
        self,
        hook_name: str,
        target: CommitmentTarget,
        declaration: TransformDeclarationSet | None,
    ) -> None:
        self.hook_name = hook_name
        self.target = target
        self.declaration = declaration
        self.parameters = target.keys
        self._sequence = 0
        self.stages: list[StageRecord] = []
        self.changes: list[ParameterChange] = []
        self._previous: dict[str, Any] | None = None

    def _next_sequence(self) -> int:
        self._sequence += 1
        return self._sequence

    def _snapshot(self, stage: str, phase: str) -> ParameterView:
        values: dict[str, Any] = {}
        for key in self.parameters:
            raw = self.target.mapping.get(key, _MISSING)
            values[key] = _MISSING if raw is _MISSING else copy.deepcopy(raw)
        return ParameterView(
            stage=stage, phase=phase, sequence=self._next_sequence(), values=values
        )

    def record(self, stage: str, phase: str) -> ParameterView:
        """Snapshot the mapping and diff it against the previous stage."""
        view = self._snapshot(stage, phase)
        changed_keys: list[str] = []
        if self._previous is not None:
            for key in self.parameters:
                old = self._previous.get(key, _MISSING)
                new = view.values.get(key, _MISSING)
                if not _values_differ(old, new):
                    continue
                kind = infer_transform_kind(old, new)
                allowed: bool | None = None
                reason = "no transformation declaration covers this parameter"
                if self.declaration is not None:
                    allowed, reason = self.declaration.evaluate(key, old, new, kind)
                if allowed is True:
                    verdict = VERDICT_ALLOWED
                elif allowed is False:
                    verdict = VERDICT_DENIED
                else:
                    verdict = VERDICT_UNDECLARED
                self.changes.append(
                    ParameterChange(
                        key=key,
                        sequence=view.sequence,
                        stage=stage,
                        phase=phase,
                        old_value=old,
                        new_value=new,
                        transform=kind,
                        verdict=verdict,
                        allowed=allowed,
                        reason=reason,
                    )
                )
                changed_keys.append(key)
        self.stages.append(
            StageRecord(view.sequence, stage, phase, view, tuple(changed_keys))
        )
        self._previous = dict(view.values)
        return view

    def start(self) -> ParameterView:
        """Record the pre-call view."""
        return self.record("before_call", PHASE_BEFORE)

    def finish(self, error: str | None = None) -> CommitmentReport:
        """Record the post-call view and build the report."""
        post_call = self.record("after_call", PHASE_AFTER)
        pre_call = self.stages[0].view
        traces: dict[str, ParameterTrace] = {}
        for key in self.parameters:
            events = tuple(change for change in self.changes if change.key == key)
            traces[key] = ParameterTrace(
                key=key,
                initial=pre_call.values.get(key, _MISSING),
                final=post_call.values.get(key, _MISSING),
                events=events,
            )
        return CommitmentReport(
            hook_name=self.hook_name,
            parameters=self.parameters,
            pre_call=pre_call,
            post_call=post_call,
            stages=tuple(self.stages),
            traces=traces,
            declaration=self.declaration,
            error=error,
        )


def _as_commitment_provider(value: Any) -> ParameterCommitment | None:
    if all(
        callable(getattr(value, name, None))
        for name in (
            "commitment_parameters",
            "commitment_parameter_names",
            "commitment_allowed_transforms",
        )
    ):
        return value
    return None


def _target_from_provider(
    value: Any,
    fallback_keys: tuple[str, ...] | None,
    fallback_declaration: TransformDeclarationSet | None,
) -> CommitmentTarget | None:
    provider = _as_commitment_provider(value)
    if provider is None:
        return None
    mapping = provider.commitment_parameters()
    if not isinstance(mapping, Mapping):
        raise TypeError(
            "ParameterCommitment.commitment_parameters() must return a Mapping"
        )
    try:
        names = tuple(str(name) for name in provider.commitment_parameter_names())
    except Exception:  # noqa: BLE001 - a bad provider should not hide the call
        names = ()
    keys = names or fallback_keys or tuple(str(key) for key in mapping)
    raw_declaration: Any = provider.commitment_allowed_transforms()
    if raw_declaration is None:
        declaration = fallback_declaration
    elif isinstance(raw_declaration, TransformDeclarationSet):
        declaration = raw_declaration
    else:
        declaration = _coerce_declaration_set(raw_declaration)
    return CommitmentTarget(mapping=mapping, keys=keys, declaration=declaration)


_PARAMETER_ATTRIBUTES: Final[tuple[str, ...]] = (
    "approval_params",
    "approval_parameters",
    "parameters",
    "params",
    "approval",
)


def _parameters_attribute(
    value: Any, keys: tuple[str, ...] | None
) -> Mapping[str, Any] | None:
    for attribute in _PARAMETER_ATTRIBUTES:
        try:
            candidate = getattr(value, attribute, None)
        except Exception:  # noqa: BLE001 - arbitrary attributes may raise
            continue
        if not isinstance(candidate, Mapping):
            continue
        if keys is None or all(key in candidate for key in keys):
            return candidate
    return None


class ParameterCommitmentAuditor:
    """Install stage tracing for parameter commitments on a PluginManager.

    The auditor wraps the manager _inner_hookexec seam (the same seam used by
    PluginManager.add_hookcall_monitoring) and replaces the per-implementation
    HookImpl functions with observation wrappers.  The real Pluggy multicall
    engine still executes the chain, so hook and wrapper semantics are
    unchanged.

    :param parameters: Names of the committed parameters.  When omitted the
        auditor discovers them from a ParameterCommitment object or from the
        keys of a mapping passed to the hook.
    :param allowed_transforms: Optional declaration applied when a call does
        not carry its own commitment.
    :param target_resolver: Optional callable mapping hook keyword arguments
        to a CommitmentTarget; it runs before automatic discovery.
    :param on_report: Optional callback invoked with each completed report.
    """

    def __init__(
        self,
        parameters: Sequence[str] | None = None,
        *,
        allowed_transforms: Any = None,
        target_resolver: Callable[[Mapping[str, Any]], CommitmentTarget | None]
        | None = None,
        on_report: Callable[[CommitmentReport], None] | None = None,
    ) -> None:
        self._parameters: tuple[str, ...] | None = (
            tuple(str(name) for name in parameters) if parameters is not None else None
        )
        self._declaration = _coerce_declaration_set(allowed_transforms)
        self._target_resolver = target_resolver
        self._on_report = on_report
        #: Reports for all instrumented calls, in call order.
        self.reports: list[CommitmentReport] = []
        self._undo: Callable[[], None] | None = None

    @property
    def last_report(self) -> CommitmentReport | None:
        """The most recent report, or None before the first instrumented call."""
        return self.reports[-1] if self.reports else None

    def clear_reports(self) -> None:
        """Drop all collected reports."""
        self.reports.clear()

    def attach(self, pm: PluginManager) -> Callable[[], None]:
        """Install the auditor on pm and return an undo function."""
        previous = pm._inner_hookexec
        auditor = self

        def hooked_exec(
            hook_name: str,
            hook_impls: Sequence[HookImpl],
            caller_kwargs: Mapping[str, object],
            firstresult: bool,
        ) -> object | list[object]:
            return auditor._run(
                hook_name, hook_impls, caller_kwargs, firstresult, previous
            )

        pm._inner_hookexec = hooked_exec

        def undo() -> None:
            pm._inner_hookexec = previous
            if auditor._undo is undo:
                auditor._undo = None

        self._undo = undo
        return undo

    def detach(self) -> None:
        """Undo the most recent attach."""
        if self._undo is not None:
            self._undo()

    def _resolve_target(
        self, caller_kwargs: Mapping[str, object]
    ) -> CommitmentTarget | None:
        if self._target_resolver is not None:
            target = self._target_resolver(caller_kwargs)
            if target is not None:
                return target
        for value in caller_kwargs.values():
            target = _target_from_provider(value, self._parameters, self._declaration)
            if target is not None:
                return target
        keys = self._parameters
        for value in caller_kwargs.values():
            if isinstance(value, Mapping):
                if keys is None or all(key in value for key in keys):
                    resolved = keys or tuple(str(key) for key in value.keys())
                    return CommitmentTarget(
                        mapping=value,
                        keys=resolved,
                        declaration=self._declaration,
                        label="mapping",
                    )
        for value in caller_kwargs.values():
            mapping = _parameters_attribute(value, keys)
            if mapping is not None:
                resolved = keys or tuple(str(key) for key in mapping.keys())
                return CommitmentTarget(
                    mapping=mapping,
                    keys=resolved,
                    declaration=self._declaration,
                    label="object-attribute",
                )
        return None

    def _instrument_impl(self, impl: HookImpl, session: _CommitmentSession) -> HookImpl:
        original = impl.function
        func_name = getattr(original, "__name__", "hook")
        base = f"{impl.plugin_name or 'plugin'}:{func_name}"

        if impl.wrapper or impl.hookwrapper:
            setup_stage = f"wrapper-setup:{base}"
            teardown_stage = f"wrapper-teardown:{base}"

            @functools.wraps(original)
            def instrumented_wrapper(*args: Any, **kwargs: Any) -> Any:
                generated = original(*args, **kwargs)
                return _StageGenerator(generated, session, setup_stage, teardown_stage)

            return HookImpl(
                impl.plugin,
                impl.plugin_name,
                instrumented_wrapper,
                impl.opts,
            )

        stage = f"impl:{base}"

        @functools.wraps(original)
        def instrumented_impl(*args: Any, **kwargs: Any) -> Any:
            try:
                result = original(*args, **kwargs)
            except BaseException:
                session.record(stage, PHASE_IMPL)
                raise
            session.record(stage, PHASE_IMPL)
            return result

        return HookImpl(
            impl.plugin,
            impl.plugin_name,
            instrumented_impl,
            impl.opts,
        )

    def _run(
        self,
        hook_name: str,
        hook_impls: Sequence[HookImpl],
        caller_kwargs: Mapping[str, object],
        firstresult: bool,
        base_exec: Callable[
            [str, Sequence[HookImpl], Mapping[str, object], bool],
            object | list[object],
        ],
    ) -> object | list[object]:
        target = self._resolve_target(caller_kwargs)
        if target is None:
            return base_exec(hook_name, hook_impls, caller_kwargs, firstresult)
        declaration = (
            target.declaration if target.declaration is not None else self._declaration
        )
        session = _CommitmentSession(hook_name, target, declaration)
        session.start()
        instrumented_impls = [
            self._instrument_impl(impl, session) for impl in hook_impls
        ]
        outcome = Result.from_call(
            lambda: base_exec(hook_name, instrumented_impls, caller_kwargs, firstresult)
        )
        error: str | None = None
        if outcome.exception is not None:
            error = f"{type(outcome.exception).__name__}: {outcome.exception}"
        report = session.finish(error)
        self.reports.append(report)
        if self._on_report is not None:
            self._on_report(report)
        return outcome.get_result()


#: Descriptive alias for the auditor/recorder entry point.
CommitmentRecorder = ParameterCommitmentAuditor

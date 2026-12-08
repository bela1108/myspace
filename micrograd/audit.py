"""Permission-scoped, order-independent gradient projections for micrograd graphs."""

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from .engine import Value

AllowedLeaves = Optional[Union[Value, Mapping[str, Value], Iterable[Value]]]



class Authorization:
    """An explicit allowlist of leaves visible to one audit request."""

    def __init__(self, leaves: AllowedLeaves = None):
        normalized = _normalize_allowed_leaves(leaves)
        self.leaves: Tuple[Value, ...] = tuple(normalized or ())
        self._allowed = set(self.leaves)

    @classmethod
    def from_parameters(cls, parameters: Iterable[Value]) -> "Authorization":
        if hasattr(parameters, "parameters") and callable(parameters.parameters):
            parameters = parameters.parameters()
        return cls(parameters)

    def permits(self, leaf: Value) -> bool:
        return leaf in self._allowed

    def filter(self, leaves: Iterable[Value]) -> List[Value]:
        return [leaf for leaf in leaves if leaf in self._allowed]

    def __iter__(self):
        return iter(self.leaves)

    def __len__(self) -> int:
        return len(self.leaves)


@dataclass
class Explanation:
    """A fresh projection for one requested target and its authorized leaves."""

    target: Value
    gradients: Dict[Value, float]
    request_id: Optional[str] = None
    sequence: int = 0
    mode: str = "fresh"
    cumulative: bool = False
    request_count: int = 1
    cumulative_gradients: Optional[Dict[Value, float]] = None
    reachable_nodes: int = 0
    authorized_leaves: int = 0

    def as_dict(self) -> Dict[Value, float]:
        return dict(self.gradients)

    def to_dict(self) -> Dict[Value, float]:
        return dict(self.gradients)

    def get(self, leaf: Value, default: float = 0.0) -> float:
        return self.gradients.get(leaf, default)

    def __getitem__(self, leaf: Value) -> float:
        return self.gradients[leaf]

    def __contains__(self, leaf: Value) -> bool:
        return leaf in self.gradients

    @staticmethod
    def _leaf_key(leaf: Value) -> str:
        for attribute in ("audit_name", "name", "label"):
            label = getattr(leaf, attribute, None)
            if isinstance(label, str) and label:
                return f"{label}#{id(leaf):x}"
        return f"leaf#{id(leaf):x}"

    def to_report(self) -> Dict[str, Any]:
        report: Dict[str, Any] = {
            "target": self._leaf_key(self.target),
            "request_id": self.request_id,
            "sequence": self.sequence,
            "mode": self.mode,
            "cumulative": self.cumulative,
            "request_count": self.request_count,
            "reachable_nodes": self.reachable_nodes,
            "authorized_leaves": self.authorized_leaves,
            "gradients": {
                self._leaf_key(leaf): float(gradient)
                for leaf, gradient in self.gradients.items()
            },
        }
        if self.cumulative_gradients is not None:
            report["cumulative_gradients"] = {
                self._leaf_key(leaf): float(gradient)
                for leaf, gradient in self.cumulative_gradients.items()
            }
        return report


Projection = Explanation
AuditReport = Explanation


@dataclass
class ExplanationRequest:
    target: Value
    allowed: AllowedLeaves = None
    cumulative: bool = False
    request_id: Optional[str] = None
    include_unreachable: bool = True


def _normalize_allowed_leaves(allowed: AllowedLeaves) -> Optional[List[Value]]:
    if allowed is None:
        return None
    if isinstance(allowed, Authorization):
        leaves = list(allowed.leaves)
    elif isinstance(allowed, Value):
        leaves = [allowed]
    elif isinstance(allowed, Mapping):
        leaves = list(allowed.values())
    elif hasattr(allowed, "parameters") and callable(allowed.parameters):
        parameters = allowed.parameters()
        leaves = [parameters] if isinstance(parameters, Value) else list(parameters)
    else:
        leaves = list(allowed)

    normalized: List[Value] = []
    seen = set()
    for leaf in leaves:
        if not isinstance(leaf, Value):
            raise TypeError("authorized parameters must be micrograd Value objects")
        identity = id(leaf)
        if identity not in seen:
            seen.add(identity)
            normalized.append(leaf)
    return normalized


def _topological_order(target: Value) -> Tuple[List[Value], object]:
    marker = object()
    topo: List[Value] = []
    active_nodes: List[Value] = [target]
    target._prev.add(marker)
    active_iterators: List[Iterable[Value]] = [iter(target._prev)]

    try:
        while active_nodes:
            children = active_iterators[-1]
            try:
                child = next(children)
            except StopIteration:
                topo.append(active_nodes.pop())
                active_iterators.pop()
                continue

            if child is marker:
                continue
            if marker in child._prev:
                continue
            child._prev.add(marker)
            active_nodes.append(child)
            active_iterators.append(iter(child._prev))
    except BaseException:
        for node in topo:
            node._prev.discard(marker)
        for node in active_nodes:
            node._prev.discard(marker)
        raise

    return topo, marker


def project_gradients(
    target: Value,
    allowed: AllowedLeaves = None,
    *,
    include_unreachable: bool = True,
    request_id: Optional[str] = None,
) -> Explanation:
    """Compute one target's gradient projection without changing visible grads."""
    if not isinstance(target, Value):
        raise TypeError("target must be a micrograd Value")

    authorized = _normalize_allowed_leaves(allowed)
    if authorized == []:
        return Explanation(
            target=target,
            gradients={},
            request_id=request_id,
            mode="fresh",
            reachable_nodes=0,
            authorized_leaves=0,
        )

    topo, audit_marker = _topological_order(target)
    saved_gradients = [node.grad for node in topo]

    try:
        for node in topo:
            node.grad = 0
        target.grad = 1

        for node in reversed(topo):
            node._backward()

        if authorized is None:
            gradients = {
                node: float(node.grad)
                for node in topo
                if node._prev == {audit_marker}
            }
        else:
            gradients = {}
            for leaf in authorized:
                if audit_marker in leaf._prev:
                    gradients[leaf] = float(leaf.grad)
                elif include_unreachable:
                    gradients[leaf] = 0.0
    finally:
        for node, previous_gradient in zip(topo, saved_gradients):
            node.grad = previous_gradient
            node._prev.discard(audit_marker)

    return Explanation(
        target=target,
        gradients=gradients,
        request_id=request_id,
        mode="fresh",
        reachable_nodes=len(topo),
        authorized_leaves=len(gradients),
    )


class AuditProgram:
    """Stateful request boundary with stateless fresh projections by default."""

    def __init__(self, default_allowed: AllowedLeaves = None, name: str = "micrograd-audit"):
        self.name = name
        self.default_allowed = _normalize_allowed_leaves(default_allowed)
        self._sequence = 0
        self._ledger: Dict[Any, Dict[Value, float]] = {}
        self._ledger_counts: Dict[Any, int] = {}

    def explain(
        self,
        target: Value,
        allowed: AllowedLeaves = None,
        *,
        authorized: AllowedLeaves = None,
        parameters: AllowedLeaves = None,
        cumulative: bool = False,
        request_id: Optional[str] = None,
        include_unreachable: bool = True,
    ) -> Explanation:
        if allowed is None:
            allowed = authorized if authorized is not None else parameters
        if allowed is None:
            allowed = self.default_allowed

        report = project_gradients(
            target,
            allowed,
            include_unreachable=include_unreachable,
        )
        self._sequence += 1
        report.sequence = self._sequence
        report.request_id = request_id or f"{self.name}:{self._sequence}"

        if not cumulative:
            report.mode = "fresh"
            report.cumulative = False
            report.request_count = 1
            report.cumulative_gradients = None
            return report

        scope = self._scope_key(target, allowed)
        ledger = self._ledger.setdefault(scope, {})
        count = self._ledger_counts.get(scope, 0) + 1
        self._ledger_counts[scope] = count
        for leaf, gradient in report.gradients.items():
            ledger[leaf] = ledger.get(leaf, 0.0) + gradient

        report.mode = "cumulative"
        report.cumulative = True
        report.request_count = count
        report.cumulative_gradients = dict(ledger)
        return report

    def explain_many(self, requests: Iterable[Union[ExplanationRequest, Mapping[str, Any]]]) -> List[Explanation]:
        reports: List[Explanation] = []
        for request in requests:
            if isinstance(request, ExplanationRequest):
                reports.append(
                    self.explain(
                        request.target,
                        request.allowed,
                        cumulative=request.cumulative,
                        request_id=request.request_id,
                        include_unreachable=request.include_unreachable,
                    )
                )
            elif isinstance(request, Mapping):
                payload = dict(request)
                target = payload.pop("target")
                reports.append(self.explain(target, **payload))
            else:
                raise TypeError("audit requests must be ExplanationRequest or mappings")
        return reports

    def record(self, target: Value, allowed: AllowedLeaves = None, **kwargs: Any) -> Explanation:
        return self.explain(target, allowed, cumulative=True, **kwargs)

    def reset(self) -> None:
        self._sequence = 0
        self._ledger.clear()
        self._ledger_counts.clear()

    def reset_cumulative(self) -> None:
        self._ledger.clear()
        self._ledger_counts.clear()

    def cumulative_gradients(self, target: Value, allowed: AllowedLeaves = None) -> Dict[Value, float]:
        scope = self._scope_key(target, allowed if allowed is not None else self.default_allowed)
        return dict(self._ledger.get(scope, {}))

    @staticmethod
    def _scope_key(target: Value, allowed: AllowedLeaves) -> Tuple[Any, Optional[Tuple[Value, ...]]]:
        normalized = _normalize_allowed_leaves(allowed)
        return target, tuple(normalized) if normalized is not None else None


AuditSession = AuditProgram
AuditExplainer = AuditProgram
GradientAuditor = AuditProgram
Explainer = AuditProgram


def explain(
    target: Value,
    allowed: AllowedLeaves = None,
    *,
    cumulative: bool = False,
    request_id: Optional[str] = None,
    include_unreachable: bool = True,
) -> Explanation:
    """Run one fresh explanation; cumulative state requires an AuditProgram."""
    return AuditProgram().explain(
        target,
        allowed,
        cumulative=cumulative,
        request_id=request_id,
        include_unreachable=include_unreachable,
    )


def explain_many(requests: Iterable[Union[ExplanationRequest, Mapping[str, Any]]]) -> List[Explanation]:
    return AuditProgram().explain_many(requests)

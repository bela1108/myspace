"""Component-level approval annotations for rfc3986.

The archive-approval workflow attaches review comments (annotations) to the
specific components of a URL reference -- scheme, authority (and its
userinfo/host/port sub-components), path segments, query parameters and the
fragment.  When a downstream pipeline transforms a reference with
URIReference.copy_with or URIMixin.resolve_with, the annotation layer
propagates the annotations whose bound component value is still applicable
and emits an explicit revocation decision for every annotation that no
longer applies.

Three concerns are wired together here:

* Component semantics -- Component and COMPONENT_SEMANTICS describe how each
  component is read and which targets a replacement affects.
* Removal authority -- AnnotationLedger and RemovalPolicy gate manual
  revocations; stale annotations produced by a transformation are revoked by
  the propagation engine as system decisions.
* Reviewable provenance -- every annotation and every keep/revoke decision
  records its source actor, role and approval record, and ReviewReport
  renders the two chain decisions for the review file.

The stock URIReference is untouched and keeps its original behaviour;
AnnotatedURIReference is a drop-in subclass.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import typing as t
from datetime import datetime
from datetime import timezone
from pathlib import Path

from . import exceptions as exc
from . import misc
from ._mixin import URIMixin
from .uri import URIReference

__all__ = (
    "Actor",
    "Annotation",
    "AnnotationDecision",
    "AnnotationError",
    "AnnotationLedger",
    "AnnotationNotFound",
    "AnnotationRevocationDenied",
    "AnnotationSource",
    "AnnotatedReference",
    "AnnotatedURIReference",
    "ChainStep",
    "Component",
    "ComponentSemantics",
    "COMPONENT_SEMANTICS",
    "DEFAULT_REMOVAL_POLICY",
    "PermissionEvent",
    "PropagationResult",
    "REMOVAL_ALLOWED",
    "REMOVAL_DENIED",
    "RemovalPolicy",
    "ReviewChain",
    "ReviewReport",
    "Revocation",
    "annotate",
    "component_semantics",
    "propagate_annotations",
    "read_target_value",
)

CONTEXT_COPY_WITH = "copy_with"
CONTEXT_RESOLVE_WITH = "resolve_with"
CONTEXT_NORMALIZE = "normalize"
CONTEXT_MANUAL = "manual"

VERDICT_RETAINED = "retained"
VERDICT_REVOKED = "revoked"

REASON_STILL_APPLICABLE = "still_applicable"
REASON_COMPONENT_CHANGED = "component_value_changed"
REASON_COMPONENT_REMOVED = "component_removed"
REASON_SELECTOR_MISSING = "selector_target_missing"
REASON_SELECTOR_CHANGED = "selector_value_changed"
REASON_MANUAL_REVOCATION = "manual_revocation"

SYSTEM_ACTOR = "rfc3986-annotation-propagation"
SYSTEM_ROLE = "system"

REMOVAL_ALLOWED = "allowed"
REMOVAL_DENIED = "denied"

_BACKTICK = chr(96)
_BACKSLASH = chr(92)
_NEWLINE = chr(10)


class Component(str, enum.Enum):
    """The URL components an annotation can be attached to."""

    SCHEME = "scheme"
    AUTHORITY = "authority"
    USERINFO = "userinfo"
    HOST = "host"
    PORT = "port"
    PATH = "path"
    QUERY = "query"
    FRAGMENT = "fragment"


@dataclasses.dataclass(frozen=True)
class ComponentSemantics:
    """Semantic metadata for one Component."""

    component: Component
    label: str
    top_level: bool
    parent: t.Optional[Component]
    affected_targets: t.Tuple[Component, ...]


def _authority_part(reference: URIReference, part: str) -> t.Optional[str]:
    """Read a parsed authority sub-component, tolerating invalid authority."""
    try:
        return reference.authority_info().get(part)
    except exc.InvalidAuthority:
        return None


COMPONENT_SEMANTICS: t.Mapping[Component, ComponentSemantics] = {
    Component.SCHEME: ComponentSemantics(
        Component.SCHEME,
        "scheme",
        True,
        None,
        (Component.SCHEME,),
    ),
    Component.AUTHORITY: ComponentSemantics(
        Component.AUTHORITY,
        "authority",
        True,
        None,
        (
            Component.AUTHORITY,
            Component.USERINFO,
            Component.HOST,
            Component.PORT,
        ),
    ),
    Component.USERINFO: ComponentSemantics(
        Component.USERINFO,
        "userinfo",
        False,
        Component.AUTHORITY,
        (Component.USERINFO,),
    ),
    Component.HOST: ComponentSemantics(
        Component.HOST,
        "host",
        False,
        Component.AUTHORITY,
        (Component.HOST,),
    ),
    Component.PORT: ComponentSemantics(
        Component.PORT,
        "port",
        False,
        Component.AUTHORITY,
        (Component.PORT,),
    ),
    Component.PATH: ComponentSemantics(
        Component.PATH,
        "path",
        True,
        None,
        (Component.PATH,),
    ),
    Component.QUERY: ComponentSemantics(
        Component.QUERY,
        "query",
        True,
        None,
        (Component.QUERY,),
    ),
    Component.FRAGMENT: ComponentSemantics(
        Component.FRAGMENT,
        "fragment",
        True,
        None,
        (Component.FRAGMENT,),
    ),
}


def component_semantics(component: Component) -> ComponentSemantics:
    """Return the ComponentSemantics for component."""
    return COMPONENT_SEMANTICS[Component(component)]


def _now_iso() -> str:
    """Return a timezone-aware UTC timestamp for audit records."""
    return datetime.now(timezone.utc).isoformat()


def _read_query_parameter(
    query: t.Optional[str], name: str
) -> t.Tuple[bool, t.Optional[str]]:
    """Read one raw query parameter without percent-decoding."""
    if query is None:
        return False, None
    for pair in query.split("&"):
        if not pair:
            continue
        key, separator, value = pair.partition("=")
        if key == name:
            return True, value if separator else ""
    return False, None


def read_target_value(
    reference: URIReference,
    component: Component,
    selector: t.Optional[str] = None,
) -> t.Tuple[bool, t.Optional[str]]:
    """Read the value an annotation target binds to in reference.

    A path selector is a zero-based index into path.split("/") (so an
    absolute path "/a/b" has segments ["", "a", "b"]).  A query selector
    is a raw parameter name.  Returns (present, value); present is False
    when the targeted component or selector does not exist.
    """
    component = Component(component)

    if component is Component.PATH:
        if selector is None:
            return reference.path is not None, reference.path
        parts = (reference.path or "").split("/")
        if selector.isdigit():
            index = int(selector)
            if 0 <= index < len(parts):
                return True, parts[index]
            return False, None
        if selector in parts:
            return True, selector
        return False, None

    if component is Component.QUERY:
        if selector is None:
            return reference.query is not None, reference.query
        return _read_query_parameter(reference.query, selector)

    if component is Component.USERINFO:
        value = _authority_part(reference, "userinfo")
        return value is not None, value
    if component is Component.HOST:
        value = reference.host
        return value is not None, value
    if component is Component.PORT:
        value = reference.port
        if value is None:
            return False, None
        return True, str(value)
    if component is Component.AUTHORITY:
        value = reference.authority
        return value is not None, value

    value = getattr(reference, component.value)
    return value is not None, value


class AnnotationError(exc.RFC3986Exception):
    """Base class for annotation-layer errors."""


class AnnotationNotFound(AnnotationError):
    """Raised when an annotation id is unknown to a ledger."""

    def __init__(self, annotation_id: str) -> None:
        super().__init__(f"No annotation found with id {annotation_id!r}.")
        self.annotation_id = annotation_id


class AnnotationRevocationDenied(AnnotationError):
    """Raised when an actor lacks permission to revoke an annotation."""

    def __init__(
        self,
        annotation_id: str,
        actor: str,
        role: str,
        policy_reason: str,
    ) -> None:
        super().__init__(
            f"Revocation of annotation {annotation_id!r} by {actor!r} "
            f"(role {role!r}) is denied: {policy_reason}"
        )
        self.annotation_id = annotation_id
        self.actor = actor
        self.role = role
        self.policy_reason = policy_reason


@dataclasses.dataclass(frozen=True)
class Actor:
    """A review participant and their role in the archive approval."""

    name: str
    role: str

    def to_dict(self) -> t.Dict[str, str]:
        """Serialize the actor for a review record."""
        return {"name": self.name, "role": self.role}


@dataclasses.dataclass(frozen=True)
class AnnotationSource:
    """Reviewable provenance for an annotation (who approved it and where)."""

    actor: str
    role: str
    approval_id: str
    origin: str = ""
    timestamp: str = ""

    def to_dict(self) -> t.Dict[str, str]:
        """Serialize the provenance for a review record."""
        return {
            "actor": self.actor,
            "role": self.role,
            "approval_id": self.approval_id,
            "origin": self.origin,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: t.Mapping[str, str]) -> "AnnotationSource":
        """Rebuild provenance from a mapping."""
        return cls(
            actor=data["actor"],
            role=data["role"],
            approval_id=data["approval_id"],
            origin=data.get("origin", ""),
            timestamp=data.get("timestamp", ""),
        )


@dataclasses.dataclass(frozen=True)
class Annotation:
    """A comment attached to one URL component (or a selector within it)."""

    id: str
    component: Component
    note: str
    source: AnnotationSource
    binding: t.Optional[str] = None
    selector: t.Optional[str] = None
    timestamp: str = ""
    tags: t.Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.id:
            raise ValueError("annotation id must not be empty")
        if not self.note:
            raise ValueError("annotation note must not be empty")
        object.__setattr__(self, "component", Component(self.component))
        if not self.timestamp:
            object.__setattr__(self, "timestamp", _now_iso())

    @property
    def target_key(self) -> t.Tuple[str, t.Optional[str]]:
        """The (component value, selector) identity of the target."""
        return self.component.value, self.selector

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the annotation for the review report."""
        return {
            "id": self.id,
            "component": self.component.value,
            "selector": self.selector,
            "note": self.note,
            "binding": self.binding,
            "timestamp": self.timestamp,
            "tags": list(self.tags),
            "source": self.source.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: t.Mapping[str, t.Any]) -> "Annotation":
        """Rebuild an annotation from its serialized form."""
        return cls(
            id=data["id"],
            component=Component(data["component"]),
            note=data["note"],
            source=AnnotationSource.from_dict(data["source"]),
            binding=data.get("binding"),
            selector=data.get("selector"),
            timestamp=data.get("timestamp", ""),
            tags=tuple(data.get("tags", ())),
        )


@dataclasses.dataclass(frozen=True)
class AnnotationDecision:
    """The keep/revoke verdict for one annotation after a transformation."""

    annotation_id: str
    component: str
    selector: t.Optional[str]
    verdict: str
    reason_code: str
    reason: str
    before_value: t.Optional[str]
    after_value: t.Optional[str]
    source: AnnotationSource
    context: str = CONTEXT_COPY_WITH
    decided_by: str = SYSTEM_ACTOR
    timestamp: str = ""

    @property
    def retained(self) -> bool:
        """Whether the annotation was kept."""
        return self.verdict == VERDICT_RETAINED

    @property
    def revoked(self) -> bool:
        """Whether the annotation was explicitly revoked."""
        return self.verdict == VERDICT_REVOKED

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the decision for the review report."""
        return {
            "annotation_id": self.annotation_id,
            "component": self.component,
            "selector": self.selector,
            "verdict": self.verdict,
            "reason_code": self.reason_code,
            "reason": self.reason,
            "before_value": self.before_value,
            "after_value": self.after_value,
            "context": self.context,
            "decided_by": self.decided_by,
            "timestamp": self.timestamp,
            "source": self.source.to_dict(),
        }


@dataclasses.dataclass(frozen=True)
class Revocation:
    """An explicit revocation record for an annotation."""

    annotation_id: str
    actor: str
    role: str
    reason_code: str
    reason: str
    timestamp: str
    approval_id: str = ""
    context: str = CONTEXT_MANUAL

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the revocation for the audit ledger."""
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class PermissionEvent:
    """A removal-authority check, including denied attempts."""

    annotation_id: str
    actor: str
    role: str
    allowed: bool
    policy: str
    reason: str
    timestamp: str

    @property
    def outcome(self) -> str:
        """Return allowed or denied."""
        return REMOVAL_ALLOWED if self.allowed else REMOVAL_DENIED

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the permission event for the review report."""
        data = dataclasses.asdict(self)
        data["outcome"] = self.outcome
        return data


@dataclasses.dataclass(frozen=True)
class RemovalPolicy:
    """Policy deciding who may manually revoke an annotation.

    Actors whose role is in authorized_roles may revoke any annotation.
    When allow_source_owner is true the actor that authored the annotation's
    provenance record may revoke their own annotation.
    """

    authorized_roles: t.FrozenSet[str] = frozenset({"archive-admin"})
    allow_source_owner: bool = True

    def permits(
        self, annotation: Annotation, actor: Actor
    ) -> t.Tuple[bool, str]:
        """Return (allowed, explanation) for a revocation request."""
        if actor.role in self.authorized_roles:
            return True, f"role {actor.role!r} is an authorized removal role"
        if self.allow_source_owner and actor.name == annotation.source.actor:
            return (
                True,
                f"{actor.name!r} is the source owner of annotation "
                f"{annotation.id!r}",
            )
        return (
            False,
            f"actor {actor.name!r} with role {actor.role!r} is neither an "
            "authorized removal role nor the annotation source owner",
        )


DEFAULT_REMOVAL_POLICY = RemovalPolicy()


class AnnotationLedger:
    """The approval ledger holding annotations and their revocation trail."""

    def __init__(
        self,
        annotations: t.Iterable[Annotation] = (),
        policy: t.Optional[RemovalPolicy] = None,
    ) -> None:
        self._annotations: t.Dict[str, Annotation] = {}
        self._revoked_ids: t.Set[str] = set()
        self._revocations: t.List[Revocation] = []
        self._permission_events: t.List[PermissionEvent] = []
        self.policy = policy or DEFAULT_REMOVAL_POLICY
        for annotation in annotations:
            self.add(annotation)

    def add(self, annotation: Annotation) -> Annotation:
        """Register an annotation; duplicate ids are rejected."""
        if annotation.id in self._annotations:
            raise AnnotationError(
                f"duplicate annotation id {annotation.id!r} in ledger"
            )
        self._annotations[annotation.id] = annotation
        return annotation

    def get(self, annotation_id: str) -> Annotation:
        """Return the annotation with annotation_id."""
        try:
            return self._annotations[annotation_id]
        except KeyError:
            raise AnnotationNotFound(annotation_id) from None

    @property
    def annotations(self) -> t.Tuple[Annotation, ...]:
        """All registered annotations, including revoked ones."""
        return tuple(self._annotations.values())

    def active(self) -> t.Tuple[Annotation, ...]:
        """Return annotations that have not been revoked."""
        return tuple(
            annotation
            for annotation_id, annotation in self._annotations.items()
            if annotation_id not in self._revoked_ids
        )

    @property
    def revocations(self) -> t.Tuple[Revocation, ...]:
        """All revocation records in registration order."""
        return tuple(self._revocations)

    @property
    def permission_events(self) -> t.Tuple[PermissionEvent, ...]:
        """All removal-authority checks, including denials."""
        return tuple(self._permission_events)

    def revoke(
        self,
        annotation_id: str,
        actor: Actor,
        reason: str,
        *,
        reason_code: str = REASON_MANUAL_REVOCATION,
        timestamp: t.Optional[str] = None,
        approval_id: str = "",
    ) -> Revocation:
        """Revoke an annotation after checking the ledger policy.

        Denied attempts are recorded as PermissionEvent records and raise
        AnnotationRevocationDenied without changing the ledger.  Repeated
        revocation of an already revoked annotation returns the original
        Revocation.
        """
        annotation = self.get(annotation_id)
        if annotation_id in self._revoked_ids:
            return next(
                record
                for record in self._revocations
                if record.annotation_id == annotation_id
            )

        checked_at = timestamp or _now_iso()
        allowed, policy_reason = self.policy.permits(annotation, actor)
        self._permission_events.append(
            PermissionEvent(
                annotation_id=annotation_id,
                actor=actor.name,
                role=actor.role,
                allowed=allowed,
                policy=type(self.policy).__name__,
                reason=policy_reason,
                timestamp=checked_at,
            )
        )
        if not allowed:
            raise AnnotationRevocationDenied(
                annotation_id, actor.name, actor.role, policy_reason
            )

        revocation = Revocation(
            annotation_id=annotation_id,
            actor=actor.name,
            role=actor.role,
            reason_code=reason_code,
            reason=reason,
            timestamp=checked_at,
            approval_id=approval_id or annotation.source.approval_id,
            context=CONTEXT_MANUAL,
        )
        self._revoked_ids.add(annotation_id)
        self._revocations.append(revocation)
        return revocation

    def record_system_revocations(
        self, revocations: t.Iterable[Revocation]
    ) -> None:
        """Record propagation revocations without a permission check."""
        for revocation in revocations:
            if revocation.annotation_id not in self._revoked_ids:
                self._revoked_ids.add(revocation.annotation_id)
                self._revocations.append(revocation)


@dataclasses.dataclass(frozen=True)
class PropagationResult:
    """Outcome of propagating annotations onto a transformed reference."""

    decisions: t.Tuple[AnnotationDecision, ...]
    retained: t.Tuple[Annotation, ...]
    revoked: t.Tuple[Annotation, ...]
    revocations: t.Tuple[Revocation, ...]

    @property
    def retained_ids(self) -> t.Tuple[str, ...]:
        """Ids of annotations that remain applicable."""
        return tuple(item.id for item in self.retained)

    @property
    def revoked_ids(self) -> t.Tuple[str, ...]:
        """Ids of annotations explicitly revoked by propagation."""
        return tuple(item.id for item in self.revoked)

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the propagation outcome."""
        return {
            "decisions": [item.to_dict() for item in self.decisions],
            "retained_ids": list(self.retained_ids),
            "revoked_ids": list(self.revoked_ids),
            "revocations": [item.to_dict() for item in self.revocations],
        }


def evaluate_annotation(
    annotation: Annotation,
    new_reference: URIReference,
    *,
    context: str = CONTEXT_COPY_WITH,
    timestamp: t.Optional[str] = None,
) -> AnnotationDecision:
    """Decide whether one annotation still applies to new_reference."""
    decided_at = timestamp or _now_iso()
    present, current = read_target_value(
        new_reference, annotation.component, annotation.selector
    )
    before = annotation.binding

    if not present:
        if before is None:
            verdict = VERDICT_RETAINED
            reason_code = REASON_STILL_APPLICABLE
            reason = (
                f"target {annotation.component.value!r} remains absent in "
                "the transformed reference"
            )
        else:
            verdict = VERDICT_REVOKED
            if annotation.selector is not None:
                reason_code = REASON_SELECTOR_MISSING
                reason = (
                    f"selector {annotation.selector!r} of component "
                    f"{annotation.component.value!r} is no longer present"
                )
            else:
                reason_code = REASON_COMPONENT_REMOVED
                reason = (
                    f"component {annotation.component.value!r} is absent "
                    "in the transformed reference"
                )
    elif before is None:
        verdict = VERDICT_RETAINED
        reason_code = REASON_STILL_APPLICABLE
        reason = (
            f"component {annotation.component.value!r} is present and the "
            "annotation carries no fixed binding"
        )
    elif before == current:
        verdict = VERDICT_RETAINED
        reason_code = REASON_STILL_APPLICABLE
        reason = (
            f"bound value {before!r} still matches the "
            f"{annotation.component.value} target after transformation"
        )
    else:
        verdict = VERDICT_REVOKED
        if annotation.selector is not None:
            reason_code = REASON_SELECTOR_CHANGED
            reason = (
                f"selector {annotation.selector!r} of "
                f"{annotation.component.value!r} changed from {before!r} "
                f"to {current!r}"
            )
        else:
            reason_code = REASON_COMPONENT_CHANGED
            reason = (
                f"component {annotation.component.value!r} changed from "
                f"{before!r} to {current!r}"
            )

    return AnnotationDecision(
        annotation_id=annotation.id,
        component=annotation.component.value,
        selector=annotation.selector,
        verdict=verdict,
        reason_code=reason_code,
        reason=reason,
        before_value=before,
        after_value=current,
        source=annotation.source,
        context=context,
        timestamp=decided_at,
    )


def propagate_annotations(
    old_reference: URIReference,
    new_reference: URIReference,
    annotations: t.Optional[t.Iterable[Annotation]] = None,
    *,
    context: str = CONTEXT_COPY_WITH,
    timestamp: t.Optional[str] = None,
) -> PropagationResult:
    """Propagate annotations from old_reference onto new_reference.

    Annotations whose bound target value is unchanged are retained;
    annotations whose target was replaced or removed produce an explicit
    revocation decision and a system Revocation record.
    """
    if annotations is None:
        annotations = getattr(old_reference, "annotations", ())
    annotation_tuple = tuple(annotations)
    decided_at = timestamp or _now_iso()

    decisions: t.List[AnnotationDecision] = []
    retained: t.List[Annotation] = []
    revoked: t.List[Annotation] = []
    revocations: t.List[Revocation] = []

    for annotation in annotation_tuple:
        decision = evaluate_annotation(
            annotation,
            new_reference,
            context=context,
            timestamp=decided_at,
        )
        decisions.append(decision)
        if decision.retained:
            retained.append(annotation)
        else:
            revoked.append(annotation)
            revocations.append(
                Revocation(
                    annotation_id=annotation.id,
                    actor=SYSTEM_ACTOR,
                    role=SYSTEM_ROLE,
                    reason_code=decision.reason_code,
                    reason=decision.reason,
                    timestamp=decided_at,
                    approval_id=annotation.source.approval_id,
                    context=context,
                )
            )

    return PropagationResult(
        decisions=tuple(decisions),
        retained=tuple(retained),
        revoked=tuple(revoked),
        revocations=tuple(revocations),
    )


class AnnotatedURIReference(URIReference):
    """A URIReference carrying review annotations.

    Instances remain ordinary URIReference values for parsing, equality,
    hashing and validation.  copy_with and resolve_with propagate the
    annotations through the component semantics engine, keeping still
    applicable annotations and recording explicit revocations.
    """

    annotations: t.Tuple[Annotation, ...]
    decisions: t.Tuple[AnnotationDecision, ...]
    revocations: t.Tuple[Revocation, ...]

    def __new__(
        cls,
        scheme: t.Optional[str],
        authority: t.Optional[str],
        path: t.Optional[str],
        query: t.Optional[str],
        fragment: t.Optional[str],
        encoding: str = "utf-8",
        annotations: t.Iterable[Annotation] = (),
        decisions: t.Iterable[AnnotationDecision] = (),
        revocations: t.Iterable[Revocation] = (),
    ) -> "AnnotatedURIReference":
        reference = super().__new__(
            cls, scheme, authority, path, query, fragment, encoding
        )
        reference.annotations = tuple(annotations)
        reference.decisions = tuple(decisions)
        reference.revocations = tuple(revocations)
        return reference

    @classmethod
    def from_string(
        cls,
        uri_string: t.Union[str, bytes],
        encoding: str = "utf-8",
        annotations: t.Iterable[Annotation] = (),
    ) -> "AnnotatedURIReference":
        """Parse a URI and attach annotations to the result."""
        parsed = URIReference.from_string(uri_string, encoding)
        return cls(
            parsed.scheme,
            parsed.authority,
            parsed.path,
            parsed.query,
            parsed.fragment,
            parsed.encoding,
            annotations=annotations,
        )

    @classmethod
    def from_reference(
        cls,
        reference: URIReference,
        *,
        annotations: t.Optional[t.Iterable[Annotation]] = None,
        decisions: t.Iterable[AnnotationDecision] = (),
        revocations: t.Iterable[Revocation] = (),
    ) -> "AnnotatedURIReference":
        """Wrap an existing reference, carrying its annotations by default."""
        if annotations is None:
            annotations = getattr(reference, "annotations", ())
        return cls(
            reference.scheme,
            reference.authority,
            reference.path,
            reference.query,
            reference.fragment,
            getattr(reference, "encoding", "utf-8"),
            annotations=annotations,
            decisions=decisions,
            revocations=revocations,
        )

    def copy_with(
        self,
        scheme: t.Optional[str] = misc.UseExisting,
        authority: t.Optional[str] = misc.UseExisting,
        path: t.Optional[str] = misc.UseExisting,
        query: t.Optional[str] = misc.UseExisting,
        fragment: t.Optional[str] = misc.UseExisting,
    ) -> "AnnotatedURIReference":
        """Copy components and propagate annotations by applicability."""
        successor = super().copy_with(
            scheme,
            authority,
            path,
            query,
            fragment,
        )
        result = propagate_annotations(
            self, successor, self.annotations, context=CONTEXT_COPY_WITH
        )
        successor.annotations = result.retained
        successor.decisions = result.decisions
        successor.revocations = self.revocations + result.revocations
        return successor

    def resolve_with(
        self,
        base_uri: t.Union[str, bytes, URIMixin],
        strict: bool = False,
    ) -> "AnnotatedURIReference":
        """Resolve against base_uri and propagate annotations holistically.

        The stock RFC 3986 resolution algorithm runs on a plain
        URIReference view so its internal stepwise copy_with calls cannot
        revoke annotations mid-resolution; propagation then compares the
        original annotated chain state with the final target.
        """
        plain_self = URIReference(
            self.scheme,
            self.authority,
            self.path,
            self.query,
            self.fragment,
            self.encoding,
        )
        if isinstance(base_uri, URIMixin):
            plain_base = URIReference(
                base_uri.scheme,
                base_uri.authority,
                base_uri.path,
                base_uri.query,
                base_uri.fragment,
                getattr(base_uri, "encoding", "utf-8"),
            )
        else:
            plain_base = URIReference.from_string(base_uri)
        target = URIReference.resolve_with(plain_self, plain_base, strict)
        result = propagate_annotations(
            self, target, self.annotations, context=CONTEXT_RESOLVE_WITH
        )
        return AnnotatedURIReference.from_reference(
            target,
            annotations=result.retained,
            decisions=result.decisions,
            revocations=self.revocations + result.revocations,
        )

    def normalize(self) -> "AnnotatedURIReference":
        """Normalize components and propagate annotations to the result."""
        normalized = super().normalize()
        result = propagate_annotations(
            self, normalized, self.annotations, context=CONTEXT_NORMALIZE
        )
        return AnnotatedURIReference.from_reference(
            normalized,
            annotations=result.retained,
            decisions=result.decisions,
            revocations=self.revocations + result.revocations,
        )


AnnotatedReference = AnnotatedURIReference


def annotate(
    reference: URIReference, annotations: t.Iterable[Annotation]
) -> AnnotatedURIReference:
    """Attach annotations to an existing URIReference."""
    return AnnotatedURIReference.from_reference(
        reference, annotations=tuple(annotations)
    )


@dataclasses.dataclass(frozen=True)
class ChainStep:
    """One recorded transformation step inside a review chain."""

    operation: str
    description: str
    before_url: str
    after_url: str
    decisions: t.Tuple[AnnotationDecision, ...] = ()

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the step."""
        return {
            "operation": self.operation,
            "description": self.description,
            "before_url": self.before_url,
            "after_url": self.after_url,
            "decisions": [item.to_dict() for item in self.decisions],
        }


@dataclasses.dataclass(frozen=True)
class ReviewChain:
    """One of the two review decisions leading to the demo address."""

    chain_id: str
    title: str
    decision: str
    start_url: str
    final_url: str
    steps: t.Tuple[ChainStep, ...]
    initial_annotations: t.Tuple[Annotation, ...] = ()

    @property
    def decisions(self) -> t.Tuple[AnnotationDecision, ...]:
        """All annotation decisions recorded across the chain steps."""
        return tuple(
            decision
            for step in self.steps
            for decision in step.decisions
        )

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the chain and its steps."""
        return {
            "chain_id": self.chain_id,
            "title": self.title,
            "decision": self.decision,
            "start_url": self.start_url,
            "final_url": self.final_url,
            "initial_annotations": [
                item.to_dict() for item in self.initial_annotations
            ],
            "steps": [step.to_dict() for step in self.steps],
        }


def _markdown_cell(value: t.Any) -> str:
    """Escape a value for a Markdown table cell."""
    text_value = "" if value is None else str(value)
    return (
        text_value.replace("|", _BACKSLASH + "|")
        .replace(_NEWLINE, " ")
        .strip()
    )


class ReviewReport:
    """The reviewable report preserving both chain decisions."""

    def __init__(
        self,
        *,
        title: str,
        generated_at: str,
        demo_address: str,
        chains: t.Sequence[ReviewChain],
        permission_events: t.Sequence[PermissionEvent] = (),
        revocations: t.Sequence[Revocation] = (),
        convergence_confirmed: bool = False,
        convergence_note: str = "",
    ) -> None:
        self.title = title
        self.generated_at = generated_at
        self.demo_address = demo_address
        self.chains = tuple(chains)
        self.permission_events = tuple(permission_events)
        self.revocations = tuple(revocations)
        self.convergence_confirmed = convergence_confirmed
        self.convergence_note = convergence_note

    def counts(self) -> t.Dict[str, int]:
        """Count retained/revoked decisions and permission outcomes."""
        decisions = [
            decision for chain in self.chains for decision in chain.decisions
        ]
        return {
            "chains": len(self.chains),
            "decisions": len(decisions),
            "retained": sum(1 for decision in decisions if decision.retained),
            "revoked": sum(1 for decision in decisions if decision.revoked),
            "permission_events": len(self.permission_events),
            "permission_allowed": sum(
                1 for event in self.permission_events if event.allowed
            ),
            "permission_denied": sum(
                1 for event in self.permission_events if not event.allowed
            ),
            "revocation_records": len(self.revocations),
        }

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Serialize the full report as plain data."""
        return {
            "title": self.title,
            "generated_at": self.generated_at,
            "demo_address": self.demo_address,
            "convergence_confirmed": self.convergence_confirmed,
            "convergence_note": self.convergence_note,
            "counts": self.counts(),
            "chains": [chain.to_dict() for chain in self.chains],
            "permission_events": [
                event.to_dict() for event in self.permission_events
            ],
            "revocations": [item.to_dict() for item in self.revocations],
        }

    def to_json(self, *, indent: t.Optional[int] = 2) -> str:
        """Render the report as JSON."""
        return json.dumps(
            self.to_dict(), ensure_ascii=False, indent=indent, sort_keys=False
        )

    def to_markdown(self) -> str:
        """Render the human-readable review report in Markdown."""
        convergence = (
            "✅ 两条链最终指向同一地址"
            if self.convergence_confirmed
            else "❌ 两条链地址不一致"
        )
        counts = self.counts()
        lines: t.List[str] = [
            f"# {self.title}",
            "",
            (
                "- 生成时间 / Generated at: "
                f"{_BACKTICK}{_markdown_cell(self.generated_at)}{_BACKTICK}"
            ),
            (
                "- 演示地址 / Demo address: "
                f"{_BACKTICK}{_markdown_cell(self.demo_address)}{_BACKTICK}"
            ),
            f"- 收敛核对 / Convergence: {convergence}",
        ]
        if self.convergence_note:
            lines.append(
                f"- 核对说明: {_markdown_cell(self.convergence_note)}"
            )
        lines.append(
            "- 汇总 / Summary: "
            f"链上裁决保留 {counts['retained']} 项、撤销 "
            f"{counts['revoked']} 项；显式撤销台账共 "
            f"{counts['revocation_records']} 条；权限事件 "
            f"{counts['permission_events']} 条（允许 "
            f"{counts['permission_allowed']} / 拒绝 "
            f"{counts['permission_denied']}）。"
        )
        lines.append("")

        for chain in self.chains:
            lines.extend(self._render_chain(chain))

        lines.extend(self._render_permissions())
        lines.extend(self._render_revocations())
        lines.append(
            "机器可读的完整裁决见同目录 "
            f"{_BACKTICK}review_report.json{_BACKTICK}。"
        )
        lines.append("")
        return _NEWLINE.join(lines)

    def _render_chain(self, chain: ReviewChain) -> t.List[str]:
        """Render one chain section."""
        lines = [
            f"## {chain.title}",
            "",
            f"- 决定编码 / Decision: {_BACKTICK}{chain.decision}{_BACKTICK}",
            (
                "- 起点 / Start: "
                f"{_BACKTICK}{_markdown_cell(chain.start_url)}{_BACKTICK}"
            ),
            (
                "- 终点 / Final: "
                f"{_BACKTICK}{_markdown_cell(chain.final_url)}{_BACKTICK}"
            ),
            "",
            "### 步骤 / Steps",
            "",
            "| # | 操作 | 说明 | 变更前 | 变更后 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for index, step in enumerate(chain.steps, start=1):
            lines.append(
                "| {} | {} | {} | {} | {} |".format(
                    index,
                    _BACKTICK + _markdown_cell(step.operation) + _BACKTICK,
                    _markdown_cell(step.description),
                    _BACKTICK + _markdown_cell(step.before_url) + _BACKTICK,
                    _BACKTICK + _markdown_cell(step.after_url) + _BACKTICK,
                )
            )
        lines.append("")
        lines.extend(self._render_decisions(chain.decisions))
        return lines

    @staticmethod
    def _render_decisions(
        decisions: t.Sequence[AnnotationDecision],
    ) -> t.List[str]:
        """Render the annotation decision table for a chain."""
        lines = [
            "### 组件注释裁决 / Annotation decisions",
            "",
            "| 注释 ID | 组件 | 选择器 | 裁决 | 原因码 | 说明 | 来源审批 |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
        for decision in decisions:
            verdict_label = (
                "保留 retained" if decision.retained else "撤销 revoked"
            )
            lines.append(
                "| {} | {} | {} | {} | {} | {} | {} |".format(
                    _markdown_cell(decision.annotation_id),
                    _BACKTICK + _markdown_cell(decision.component) + _BACKTICK,
                    _markdown_cell(decision.selector or "-"),
                    verdict_label,
                    _BACKTICK
                    + _markdown_cell(decision.reason_code)
                    + _BACKTICK,
                    _markdown_cell(decision.reason),
                    _BACKTICK
                    + _markdown_cell(decision.source.approval_id)
                    + _BACKTICK,
                )
            )
        lines.append("")
        return lines

    def _render_permissions(self) -> t.List[str]:
        """Render the removal-permission event table."""
        lines = [
            "## 移除权限 / Removal authority",
            "",
        ]
        if not self.permission_events:
            lines.append("本次复核没有人工移除权限检查。")
            lines.append("")
            return lines
        lines.extend(
            [
                "| 时间 | 操作人 | 角色 | 注释 | 结果 | 策略依据 |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for event in self.permission_events:
            outcome = (
                "允许 allowed" if event.allowed else "拒绝 denied"
            )
            lines.append(
                "| {} | {} | {} | {} | {} | {} |".format(
                    _markdown_cell(event.timestamp),
                    _markdown_cell(event.actor),
                    _BACKTICK + _markdown_cell(event.role) + _BACKTICK,
                    _BACKTICK
                    + _markdown_cell(event.annotation_id)
                    + _BACKTICK,
                    outcome,
                    _markdown_cell(event.reason),
                )
            )
        lines.append("")
        return lines

    def _render_revocations(self) -> t.List[str]:
        """Render the explicit revocation ledger."""
        lines = [
            "## 显式撤销台账 / Revocation ledger",
            "",
        ]
        if not self.revocations:
            lines.append("没有注释被显式撤销。")
            lines.append("")
            return lines
        lines.extend(
            [
                "| 注释 ID | 撤销者 | 角色 | 原因码 | 说明 | 审批来源 | 上下文 |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for record in self.revocations:
            lines.append(
                "| {} | {} | {} | {} | {} | {} | {} |".format(
                    _markdown_cell(record.annotation_id),
                    _markdown_cell(record.actor),
                    _BACKTICK + _markdown_cell(record.role) + _BACKTICK,
                    _BACKTICK + _markdown_cell(record.reason_code) + _BACKTICK,
                    _markdown_cell(record.reason),
                    _BACKTICK
                    + _markdown_cell(record.approval_id)
                    + _BACKTICK,
                    _BACKTICK + _markdown_cell(record.context) + _BACKTICK,
                )
            )
        lines.append("")
        return lines

    def write(
        self,
        directory: t.Union[str, Path] = ".",
        *,
        markdown_name: str = "review_report.md",
        json_name: str = "review_report.json",
    ) -> t.Tuple[Path, Path]:
        """Write the Markdown and JSON reports and return their paths."""
        target_dir = Path(directory)
        target_dir.mkdir(parents=True, exist_ok=True)
        markdown_path = target_dir / markdown_name
        json_path = target_dir / json_name
        markdown_path.write_text(self.to_markdown(), encoding="utf-8")
        json_path.write_text(self.to_json() + _NEWLINE, encoding="utf-8")
        return markdown_path, json_path

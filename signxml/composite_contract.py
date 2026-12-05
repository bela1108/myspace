"""Composition of independently verified XML contract segments."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from lxml import etree

from .exceptions import InvalidInput
from .processor import XMLSignatureProcessor
from .verifier import VerifyResult


PermissionChecker = Callable[["CompositeContractSegment", frozenset[str]], bool]


@dataclass(frozen=True)
class SegmentReleasePolicy:
    """
    Permissions and dependencies governing publication of one verified segment.
    """

    name: str
    required_permissions: frozenset[str] = frozenset()
    depends_on: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        object.__setattr__(self, "required_permissions", frozenset(self.required_permissions))
        object.__setattr__(self, "depends_on", frozenset(self.depends_on))


@dataclass(frozen=True)
class CompositeContractSegment:
    """
    A named XML segment whose contents come from a completed SignXML verification.
    """

    verify_result: VerifyResult
    policy: SegmentReleasePolicy

    @property
    def name(self) -> str:
        """Return the segment name declared by its release policy."""
        return self.policy.name

    @property
    def signed_xml(self) -> etree._Element:
        """Return the parsed XML represented by the verified signature reference."""
        if self.verify_result.signed_xml is None:
            raise InvalidInput(f"Segment {self.policy.name!r} did not verify as XML")
        return self.verify_result.signed_xml


@dataclass(frozen=True)
class SegmentReleaseFailure:
    """
    A report explaining why a verified segment could not be included in a public contract.
    """

    segment: str
    reason: str
    missing_permissions: frozenset[str] = frozenset()
    missing_dependencies: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CompositeContract:
    """
    A public XML contract composed from verified, independently releasable segments.
    """

    public_xml: etree._Element
    released_segments: tuple[CompositeContractSegment, ...]
    failures: tuple[SegmentReleaseFailure, ...]
    permissions: frozenset[str]

    @property
    def public_data(self) -> bytes:
        """Serialize the public contract tree as XML bytes."""
        return etree.tostring(self.public_xml)

    @property
    def is_complete(self) -> bool:
        """Return ``True`` when every supplied segment was released."""
        return not self.failures


@dataclass(frozen=True)
class CompositeContractBuilder:
    """
    Build public XML contracts from independently verified XML segments.

    The builder does not verify signatures and does not read source XML. Callers first verify each departmental
    signature with :class:`~signxml.XMLVerifier`, then pass the resulting :class:`~signxml.VerifyResult` objects to
    this builder. Publication decisions are based on supplied permissions and segment dependencies.
    """

    root_tag: str = "contract"
    root_attrib: Mapping[str, str] = field(default_factory=dict)
    permission_checker: PermissionChecker | None = None
    _processor: XMLSignatureProcessor = field(default_factory=XMLSignatureProcessor, compare=False, init=False)

    def build(
        self,
        segments: Sequence[CompositeContractSegment],
        permissions: Iterable[str] = frozenset(),
    ) -> CompositeContract:
        """
        Return a contract containing every independently releasable segment.

        Missing permissions do not raise. They are returned as local failures so valid independent segments can still
        be published. Invalid builder input raises :class:`~signxml.InvalidInput`.
        """
        granted_permissions = frozenset(permissions)
        self._validate_segments(segments)

        failures: dict[str, SegmentReleaseFailure] = {}
        for segment in segments:
            failure = self._check_permissions(segment, granted_permissions)
            if failure is not None:
                failures[segment.name] = failure

        policies = {segment.name: segment.policy for segment in segments}
        changed = True
        while changed:
            changed = False
            for segment in segments:
                if segment.name in failures:
                    continue
                missing_dependencies = segment.policy.depends_on.difference(policies)
                unavailable_dependencies = segment.policy.depends_on.intersection(failures)
                if missing_dependencies or unavailable_dependencies:
                    failures[segment.name] = SegmentReleaseFailure(
                        segment=segment.name,
                        reason="Required segment dependencies are not available",
                        missing_dependencies=missing_dependencies.union(unavailable_dependencies),
                    )
                    changed = True

        ordered_failures = tuple(failures[name] for name in policies if name in failures)
        released_segments = tuple(segment for segment in segments if segment.name not in failures)
        return CompositeContract(
            public_xml=self._build_public_contract(released_segments),
            released_segments=released_segments,
            failures=ordered_failures,
            permissions=granted_permissions,
        )

    def _validate_segments(self, segments: Sequence[CompositeContractSegment]) -> None:
        names: set[str] = set()
        for segment in segments:
            if not isinstance(segment, CompositeContractSegment):
                raise InvalidInput("Expected a CompositeContractSegment")
            if segment.verify_result.signed_xml is None:
                raise InvalidInput(f"Segment {segment.name!r} did not verify as XML")
            if not isinstance(segment.verify_result.signed_xml, etree._Element):
                raise InvalidInput(f"Segment {segment.name!r} did not verify as an XML element")
            if segment.name in names:
                raise InvalidInput(f"Duplicate verified segment name: {segment.name!r}")
            names.add(segment.name)

        for segment in segments:
            unknown_dependencies = segment.policy.depends_on.difference(names)
            if unknown_dependencies:
                raise InvalidInput(
                    f"Segment {segment.name!r} depends on unknown segments: {sorted(unknown_dependencies)!r}"
                )
            if segment.name in segment.policy.depends_on:
                raise InvalidInput(f"Segment {segment.name!r} cannot depend on itself")
        self._reject_dependency_cycles(segments)

    def _reject_dependency_cycles(self, segments: Sequence[CompositeContractSegment]) -> None:
        policies = {segment.name: segment.policy for segment in segments}
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(name: str) -> None:
            if name in visiting:
                raise InvalidInput("Segment dependencies contain a cycle")
            if name in visited:
                return
            visiting.add(name)
            for dependency in sorted(policies[name].depends_on):
                visit(dependency)
            visiting.remove(name)
            visited.add(name)

        for segment in segments:
            visit(segment.name)

    def _check_permissions(
        self, segment: CompositeContractSegment, granted_permissions: frozenset[str]
    ) -> SegmentReleaseFailure | None:
        missing_permissions = segment.policy.required_permissions.difference(granted_permissions)
        checker_denied = False
        if self.permission_checker is not None:
            checker_denied = not self.permission_checker(segment, granted_permissions)
        if not missing_permissions and not checker_denied:
            return None
        return SegmentReleaseFailure(
            segment=segment.name,
            reason="Required publication permissions are missing"
            if missing_permissions
            else "Publication permission check failed",
            missing_permissions=missing_permissions,
        )

    def _build_public_contract(self, segments: Iterable[CompositeContractSegment]) -> etree._Element:
        root = etree.Element(self.root_tag, dict(self.root_attrib))
        for segment in segments:
            root.append(self._processor._fromstring(segment.verify_result.signed_data))
        return root


def composite_contract_segment(
    verify_result: VerifyResult,
    name: str,
    *,
    required_permissions: Iterable[str] = frozenset(),
    depends_on: Iterable[str] = frozenset(),
) -> CompositeContractSegment:
    """Create a verified segment and its publication policy in one call."""
    policy = SegmentReleasePolicy(
        name,
        required_permissions=frozenset(required_permissions),
        depends_on=frozenset(depends_on),
    )
    return CompositeContractSegment(verify_result=verify_result, policy=policy)


def build_composite_contract(
    segments: Sequence[CompositeContractSegment],
    permissions: Iterable[str] = frozenset(),
    *,
    root_tag: str = "contract",
    root_attrib: Mapping[str, str] | None = None,
    permission_checker: PermissionChecker | None = None,
) -> CompositeContract:
    """
    Compose verified XML segments into a contract, allowing independent segment publication.
    """
    builder = CompositeContractBuilder(
        root_tag=root_tag,
        root_attrib={} if root_attrib is None else root_attrib,
        permission_checker=permission_checker,
    )
    return builder.build(segments, permissions)

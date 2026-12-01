from __future__ import annotations

import ntpath
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, NamedTuple

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NAME_DOS, FILE_NUMBER_ROOT, IO_REPARSE_TAG
from dissect.ntfs.exceptions import Error, FileNotFoundError, MftNotAvailableError, NotADirectoryError
from dissect.ntfs.util import segment_reference

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence

    from dissect.ntfs.mft import Mft, MftRecord
    from dissect.ntfs.ntfs import NTFS


class PathProofStatus(str, Enum):
    """The terminal status of a path proof."""

    RESOLVED = "resolved"
    COMPLETE = "resolved"  # noqa: PIE796
    COMPLETED = "resolved"  # noqa: PIE796
    OK = "resolved"  # noqa: PIE796

    EXTERNAL = "external"
    UNCOLLECTED = "external"  # noqa: PIE796
    OUTSIDE_EVIDENCE = "external"  # noqa: PIE796
    DECLARATION = "external"  # noqa: PIE796

    CYCLE = "cycle"
    LOOP = "cycle"  # noqa: PIE796

    MISSING = "missing"
    NOT_FOUND = "missing"  # noqa: PIE796

    GENERATION_MISMATCH = "generation_mismatch"
    STALE = "generation_mismatch"  # noqa: PIE796

    NOT_DIRECTORY = "not_directory"
    INVALID = "invalid"
    UNSUPPORTED = "unsupported"
    ERROR = "error"

    def __str__(self) -> str:
        return self.value


class RecordGeneration(NamedTuple):
    """The explicit identity of one generation of an MFT record."""

    segment: int | None
    sequence: int | None = None

    @property
    def generation(self) -> int | None:
        return self.sequence

    @property
    def record_number(self) -> int | None:
        return self.segment

    @property
    def segment_number(self) -> int | None:
        return self.segment

    @property
    def sequence_number(self) -> int | None:
        return self.sequence

    @property
    def reference(self) -> tuple[int | None, int | None]:
        return (self.segment, self.sequence)


class VolumeIdentity(NamedTuple):
    """An explicit identity for an NTFS volume.

    The volume selector (``id``) is the caller-provided name, for example ``C:`` or a volume GUID. The serial
    number and volume name are properties of the evidence itself. A proof step always carries one of these so that
    two records with the same segment number on different volumes cannot be confused.
    """

    id: str | None = None
    serial: int | None = None
    name: str | None = None

    @property
    def key(self) -> tuple[str, Any]:
        """Return a stable key for loop detection."""
        if self.serial is not None:
            return ("serial", self.serial)
        if self.id is not None:
            return ("id", _normalize_selector(self.id))
        if self.name is not None:
            return ("name", self.name.casefold())
        return ("unknown", None)

    @property
    def volume_id(self) -> str | None:
        return self.id

    @property
    def label(self) -> str | None:
        return self.name

    @property
    def serial_number(self) -> int | None:
        return self.serial


@dataclass
class TargetDeclaration:
    """A declaration for a reparse target that is not part of the collected evidence.

    No lookup, index access or data read is performed for such a target. The declaration is retained verbatim so
    that a proof stops at the last in-evidence node instead of pretending that the external target was inspected.
    """

    target: str
    volume: VolumeIdentity = field(default_factory=VolumeIdentity)
    raw_target: str | None = None
    print_name: str | None = None
    substitute_name: str | None = None
    path: str | None = None
    volume_id: str | None = None
    source: MftRecord | None = None
    source_generation: RecordGeneration | None = None
    reason: str = "volume_not_in_evidence"
    status: PathProofStatus = PathProofStatus.EXTERNAL

    @property
    def target_volume(self) -> VolumeIdentity:
        return self.volume

    @property
    def source_record(self) -> MftRecord | None:
        return self.source

    @property
    def source_volume(self) -> str | None:
        return self.volume_id

    @property
    def volume_selector(self) -> str | None:
        return self.volume_id

    @property
    def target_volume_id(self) -> str | None:
        return self.volume_id

    @property
    def declared_target(self) -> str:
        return self.target

    @property
    def full_path(self) -> str:
        return self.target

    @property
    def raw(self) -> str | None:
        return self.raw_target

    @property
    def external(self) -> bool:
        return True

    @property
    def resolved(self) -> bool:
        return False

    @property
    def record(self) -> None:
        return None


@dataclass
class PathStep:
    """One step in a path proof, bound to a volume identity and record generation."""

    kind: str
    path: str
    volume: VolumeIdentity = field(default_factory=VolumeIdentity)
    record: MftRecord | None = None
    generation: RecordGeneration | None = None
    parent: MftRecord | None = None
    name: str | None = None
    target: str | None = None
    target_volume: VolumeIdentity | None = None
    declaration: TargetDeclaration | None = None
    status: PathProofStatus = PathProofStatus.RESOLVED
    trusted: bool = True
    detail: str | None = None
    expected_generation: RecordGeneration | None = None
    index: int = -1

    @property
    def volume_id(self) -> str | None:
        return self.volume.id

    @property
    def volume_identity(self) -> VolumeIdentity:
        return self.volume

    @property
    def record_generation(self) -> RecordGeneration | None:
        return self.generation

    @property
    def segment(self) -> int | None:
        return self.generation.segment if self.generation else None

    @property
    def sequence(self) -> int | None:
        return self.generation.sequence if self.generation else None

    @property
    def segment_number(self) -> int | None:
        return self.segment

    @property
    def sequence_number(self) -> int | None:
        return self.sequence

    @property
    def source(self) -> MftRecord | None:
        return self.record

    @property
    def destination(self) -> MftRecord | None:
        return self.record

    @property
    def ok(self) -> bool:
        return self.trusted and self.status == PathProofStatus.RESOLVED

    @property
    def is_reparse(self) -> bool:
        return self.kind in ("reparse", "link")

    @property
    def is_external(self) -> bool:
        return self.kind == "declaration" or self.status == PathProofStatus.EXTERNAL

    @property
    def is_cycle(self) -> bool:
        return self.kind == "cycle" or self.status == PathProofStatus.CYCLE


class PathProof:
    """A read-only proof of how a path was resolved through an NTFS volume.

    The proof records every metadata step that was actually inspected. A reparse target on a volume that is not
    part of the evidence is represented by a :class:`TargetDeclaration` only. Reparse cycles terminate at the
    repeated link and retain the local proof that was built up to that point.

    The final trustworthy node is available as :attr:`record` (and its aliases, such as :attr:`furthest`).
    """

    def __init__(
        self,
        path: str,
        volume: VolumeIdentity | None = None,
        *,
        root: MftRecord | None = None,
    ):
        self.path = path
        self.requested_path = path
        self.volume = volume or VolumeIdentity()
        self.root = root
        self.steps: list[PathStep] = []
        self.status: PathProofStatus = PathProofStatus.RESOLVED
        self.reason: str | None = None
        self.error: BaseException | None = None
        self.declaration: TargetDeclaration | None = None
        self.requested_record: MftRecord | None = None
        self._record: MftRecord | None = None
        self._nodes: list[MftRecord] = []

    def __repr__(self) -> str:
        return (
            f"<PathProof path={self.path!r} status={self.status.value!r} "
            f"record={self._record!r} steps={len(self.steps)}>"
        )

    def __iter__(self) -> Iterator[PathStep]:
        return iter(self.steps)

    def __len__(self) -> int:
        return len(self.steps)

    def __getitem__(self, item: int | slice) -> PathStep | list[PathStep]:
        return self.steps[item]

    def __bool__(self) -> bool:
        return self._record is not None

    @property
    def proof(self) -> PathProof:
        return self

    @property
    def record(self) -> MftRecord | None:
        """Return the furthest record that was actually and consistently resolved."""
        return self._record

    @property
    def final(self) -> MftRecord | None:
        return self._record

    @property
    def furthest(self) -> MftRecord | None:
        return self._record

    @property
    def furthest_record(self) -> MftRecord | None:
        return self._record

    @property
    def furthest_trustworthy(self) -> MftRecord | None:
        return self._record

    @property
    def furthest_trusted_record(self) -> MftRecord | None:
        return self._record

    @property
    def furthest_trusted(self) -> MftRecord | None:
        return self._record

    @property
    def farthest(self) -> MftRecord | None:
        return self._record

    @property
    def trusted_node(self) -> MftRecord | None:
        return self._record

    @property
    def last_trusted(self) -> MftRecord | None:
        return self._record

    @property
    def last_record(self) -> MftRecord | None:
        return self._record

    @property
    def terminal(self) -> MftRecord | None:
        return self._record

    @property
    def target(self) -> str | None:
        if self.declaration:
            return self.declaration.target
        return None

    @property
    def nodes(self) -> list[MftRecord]:
        return list(self._nodes)

    @property
    def records(self) -> list[MftRecord]:
        return list(self._nodes)

    @property
    def last_step(self) -> PathStep | None:
        return self.steps[-1] if self.steps else None

    @property
    def links(self) -> list[PathStep]:
        return [step for step in self.steps if step.is_reparse]

    @property
    def link(self) -> PathStep | None:
        links = self.links
        return links[-1] if links else None

    @property
    def link_record(self) -> MftRecord | None:
        link = self.link
        return link.record if link else None

    @property
    def declarations(self) -> list[TargetDeclaration]:
        return [self.declaration] if self.declaration else []

    @property
    def declared(self) -> bool:
        return self.declaration is not None

    @property
    def has_declaration(self) -> bool:
        return self.declared

    @property
    def resolved(self) -> bool:
        return self.status == PathProofStatus.RESOLVED

    @property
    def is_resolved(self) -> bool:
        return self.resolved

    @property
    def success(self) -> bool:
        return self.resolved

    @property
    def complete(self) -> bool:
        return self.resolved

    @property
    def is_complete(self) -> bool:
        return self.resolved

    @property
    def ok(self) -> bool:
        return self.resolved

    @property
    def external(self) -> bool:
        return self.status == PathProofStatus.EXTERNAL

    @property
    def is_external(self) -> bool:
        return self.external

    @property
    def cycle(self) -> bool:
        return self.status == PathProofStatus.CYCLE

    @property
    def is_cycle(self) -> bool:
        return self.cycle

    @property
    def truncated(self) -> bool:
        return not self.resolved

    @property
    def is_truncated(self) -> bool:
        return self.truncated

    @property
    def local(self) -> bool:
        return self.status in (PathProofStatus.CYCLE, PathProofStatus.EXTERNAL)

    @property
    def local_proof(self) -> PathProof:
        return self

    @property
    def has_reparse(self) -> bool:
        return bool(self.links)

    @property
    def did_follow_reparse(self) -> bool:
        return bool(self.links)

    @property
    def volume_id(self) -> str | None:
        return self.volume.id

    @property
    def record_generation(self) -> RecordGeneration | None:
        return _record_generation(self._record)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status.value,
            "resolved": self.resolved,
            "external": self.external,
            "cycle": self.cycle,
            "reason": self.reason,
            "record": _describe_record(self._record),
            "declaration": (
                {
                    "target": self.declaration.target,
                    "volume": self.declaration.volume.id,
                    "reason": self.declaration.reason,
                }
                if self.declaration
                else None
            ),
            "steps": [
                {
                    "kind": step.kind,
                    "path": step.path,
                    "volume": step.volume.id,
                    "segment": step.segment,
                    "sequence": step.sequence,
                    "status": step.status.value,
                    "record": _describe_record(step.record),
                }
                for step in self.steps
            ],
        }

    def compose(self, other: PathProof) -> PathProof:
        """Compose this proof with another proof, stopping if the composition revisits a record generation."""
        composed = PathProof(f"{self.path} -> {other.path}", self.volume, root=self.root)
        composed.steps = list(self.steps)
        composed._nodes = list(self._nodes)
        composed._record = self._record
        composed.declaration = self.declaration
        composed.reason = self.reason
        composed.error = self.error
        composed.status = self.status

        if self.status != PathProofStatus.RESOLVED:
            return composed

        seen = {
            (step.volume.key, step.segment, step.sequence)
            for step in self.steps
            if step.record is not None and step.kind in ("lookup", "parent")
        }
        for step in other.steps:
            key = (step.volume.key, step.segment, step.sequence)
            composed.steps.append(step)
            if step.record is not None and step.kind in ("lookup", "parent"):
                if key in seen:
                    composed.status = PathProofStatus.CYCLE
                    composed.reason = "composition_cycle"
                    return composed
                seen.add(key)
                _push_record(composed, step.record)

        composed.status = other.status
        composed.reason = other.reason
        composed.error = other.error
        composed.declaration = other.declaration
        composed._record = other._record or composed._record
        return composed


_DRIVE_RE = re.compile(r"^[A-Za-z]:$")
_VOLUME_GUID_RE = re.compile(r"^Volume\{[0-9A-Fa-f-]+\}$", re.IGNORECASE)
_DEVICE_RE = re.compile(r"^\\Device\\[^\\]+", re.IGNORECASE)
_NAMESPACE_PREFIXES = ("\\??\\", "\\\\?\\", "\\\\.\\")


def resolve_path_proof(
    mft: Mft,
    path: str,
    root: MftRecord | None = None,
    *,
    volume_id: str | None = None,
    volume_aliases: Sequence[str] | None = None,
    volumes: Mapping[str, NTFS | Mft] | None = None,
    follow_final: bool = True,
    read_only: bool = True,
) -> PathProof:
    """Resolve ``path`` read-only and return a proof of every inspected metadata step.

    Args:
        mft: The MFT to resolve the path in.
        path: The path to resolve.
        root: Optional record to start from.
        volume_id: Explicit selector for the evidence volume, usually a drive letter such as ``C:``.
        volume_aliases: Additional selectors that identify the evidence volume.
        volumes: Optional mapping of explicit selectors to other evidence volumes. Targets not in this mapping and
            not matching the starting volume are recorded as declarations only.
        follow_final: Follow a reparse point that is the final component of the path.
        read_only: This resolver never writes, regardless of this argument. It is accepted for explicitness.

    Returns:
        A :class:`PathProof` whose :attr:`~PathProof.record` is the furthest trustworthy node.
    """
    resolver = _PathResolver(
        mft,
        volume_id=volume_id,
        volume_aliases=volume_aliases,
        volumes=volumes,
        read_only=read_only,
    )
    return resolver.resolve(path, root=root, follow_final=follow_final)


def path_proof(mft: Mft, path: str, root: MftRecord | None = None, **kwargs: Any) -> PathProof:
    """Alias for :func:`resolve_path_proof`."""
    return resolve_path_proof(mft, path, root, **kwargs)


def prove_path(mft: Mft, path: str, root: MftRecord | None = None, **kwargs: Any) -> PathProof:
    """Alias for :func:`resolve_path_proof`."""
    return resolve_path_proof(mft, path, root, **kwargs)


def attest_path(mft: Mft, path: str, root: MftRecord | None = None, **kwargs: Any) -> PathProof:
    """Alias for :func:`resolve_path_proof`."""
    return resolve_path_proof(mft, path, root, **kwargs)


def trace_path(mft: Mft, path: str, root: MftRecord | None = None, **kwargs: Any) -> PathProof:
    """Alias for :func:`resolve_path_proof`."""
    return resolve_path_proof(mft, path, root, **kwargs)


def resolve_path(mft: Mft, path: str, root: MftRecord | None = None, **kwargs: Any) -> PathProof:
    """Alias for :func:`resolve_path_proof`."""
    return resolve_path_proof(mft, path, root, **kwargs)


class _PathResolver:
    """Stateful, read-only path resolver used to build a :class:`PathProof`."""

    def __init__(
        self,
        mft: Mft,
        *,
        volume_id: str | None = None,
        volume_aliases: Sequence[str] | None = None,
        volumes: Mapping[str, NTFS | Mft] | None = None,
        read_only: bool = True,
    ):
        self.mft = mft
        self.read_only = read_only
        self.identity = _volume_identity(getattr(mft, "ntfs", None), volume_id)
        self.volumes = _normalize_volumes(volumes)
        self.aliases = _volume_aliases(
            self.identity,
            volume_id,
            volume_aliases,
            allow_default=not self.volumes,
        )
        self.visited_links: set[tuple[tuple[str, Any], int | None, int | None]] = set()
        self.proof: PathProof | None = None

    def resolve(self, path: str, *, root: MftRecord | None = None, follow_final: bool = True) -> PathProof:
        proof = PathProof(path, self.identity, root=root)
        self.proof = proof

        if self.mft is None:
            return self._finish(proof, PathProofStatus.INVALID, reason="no_mft", error=MftNotAvailableError())

        selector, target_path, _ = _split_volume_target(path)
        mft, identity = self.mft, self.identity
        if selector is not None:
            mapped = self._volume_for_selector(selector)
            if mapped is None:
                declaration = TargetDeclaration(
                    target=path,
                    raw_target=path,
                    path=target_path,
                    volume=VolumeIdentity(id=selector),
                    volume_id=selector,
                    reason="volume_not_in_evidence",
                )
                proof.declaration = declaration
                proof.steps.append(
                    PathStep(
                        kind="declaration",
                        path=path,
                        volume=declaration.volume,
                        target=path,
                        declaration=declaration,
                        status=PathProofStatus.EXTERNAL,
                        trusted=False,
                        detail="requested volume is not part of the evidence",
                    )
                )
                return self._finish(proof, PathProofStatus.EXTERNAL, reason="volume_not_in_evidence")
            mft, identity = mapped

        try:
            start = root or mft.root
        except (Error, AttributeError, EOFError, ValueError) as e:
            return self._finish(proof, PathProofStatus.INVALID, reason="root_unavailable", error=e)

        try:
            self._resolve_path(proof, mft, identity, target_path, start, follow_final=follow_final)
        except Exception as e:
            self._finish(proof, PathProofStatus.ERROR, reason="resolution_error", error=e)
        return proof

    def _resolve_path(
        self,
        proof: PathProof,
        mft: Mft,
        identity: VolumeIdentity,
        path: str,
        root: MftRecord,
        *,
        follow_final: bool = True,
    ) -> MftRecord | None:
        if not proof.steps:
            proof.root = root
            self._add_record_step(proof, "root", path or "\\", root, identity)
        else:
            self._add_record_step(proof, "target", path or "\\", root, identity)

        parts, num_parents = _normalize_components(path)
        node = root

        for _ in range(num_parents):
            node = self._parent(proof, mft, identity, node, path)
            if node is None:
                return None

        for part in parts:
            while _is_followable(node):
                node = self._follow(proof, mft, identity, node, part)
                if node is None:
                    return None

            if not node.is_dir():
                self._finish(
                    proof,
                    PathProofStatus.NOT_DIRECTORY,
                    record=node,
                    reason="not_a_directory",
                    error=NotADirectoryError(f"Record is not a directory: {node!r}"),
                )
                return None

            try:
                entry = node.index("$I30").search(part)
            except (KeyError, FileNotFoundError, NotADirectoryError, AttributeError, EOFError, ValueError) as e:
                self._finish(
                    proof,
                    PathProofStatus.MISSING,
                    record=node,
                    reason="component_not_found",
                    error=e,
                )
                return None

            expected = _entry_generation(entry)
            try:
                child = entry.dereference()
            except (Error, KeyError, AttributeError, EOFError, ValueError) as e:
                self._finish(
                    proof,
                    PathProofStatus.MISSING,
                    record=node,
                    reason="component_not_found",
                    error=e,
                )
                return None

            actual = _record_generation(child)
            if _generation_mismatch(expected, actual):
                step = self._make_step("lookup", part, child, identity, parent=node, name=part)
                step.expected_generation = expected
                step.status = PathProofStatus.GENERATION_MISMATCH
                step.trusted = False
                step.detail = "index reference generation does not match the record header"
                self._add_step(proof, step)
                self._finish(
                    proof,
                    PathProofStatus.GENERATION_MISMATCH,
                    record=node,
                    reason="record_generation_mismatch",
                )
                return None

            self._add_record_step(proof, "lookup", part, child, identity, parent=node, name=part)
            node = child

        proof.requested_record = node
        if follow_final:
            while _is_followable(node):
                node = self._follow(proof, mft, identity, node, path)
                if node is None:
                    return None

        proof._record = node
        proof.status = PathProofStatus.RESOLVED
        return node

    def _parent(
        self,
        proof: PathProof,
        mft: Mft,
        identity: VolumeIdentity,
        record: MftRecord,
        path: str,
    ) -> MftRecord | None:
        try:
            if record.segment == FILE_NUMBER_ROOT:
                parent = record
                expected = _record_generation(record)
            else:
                attrs = record.attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME]
                if not attrs:
                    parent = record
                    expected = _record_generation(record)
                else:
                    attr = next((attr for attr in attrs if attr.flags != FILE_NAME_DOS), attrs[0])
                    reference = attr.attr.ParentDirectory
                    expected = RecordGeneration(segment_reference(reference), reference.SequenceNumber)
                    parent = mft.get(expected.segment)
                    if _generation_mismatch(expected, _record_generation(parent)):
                        step = self._make_step("parent", path, parent, identity, parent=record, name="..")
                        step.expected_generation = expected
                        step.status = PathProofStatus.GENERATION_MISMATCH
                        step.trusted = False
                        step.detail = "parent reference generation does not match the record header"
                        self._add_step(proof, step)
                        self._finish(
                            proof,
                            PathProofStatus.GENERATION_MISMATCH,
                            record=record,
                            reason="record_generation_mismatch",
                        )
                        return None
        except (Error, KeyError, AttributeError, EOFError, ValueError) as e:
            parent = record
            step = self._make_step("parent", path, parent, identity, parent=record, name="..")
            step.status = PathProofStatus.INVALID
            step.trusted = False
            step.detail = str(e)
            self._add_step(proof, step)
            self._finish(proof, PathProofStatus.INVALID, record=record, reason="invalid_parent", error=e)
            return None

        self._add_record_step(proof, "parent", path, parent, identity, parent=record, name="..")
        return parent

    def _follow(
        self,
        proof: PathProof,
        mft: Mft,
        identity: VolumeIdentity,
        record: MftRecord,
        path: str,
    ) -> MftRecord | None:
        generation = _record_generation(record)
        key = (identity.key, generation.segment, generation.sequence)
        if key in self.visited_links:
            step = self._make_step("cycle", path, record, identity, target=None)
            step.status = PathProofStatus.CYCLE
            step.trusted = False
            step.detail = "reparse target returns to an already visited record generation"
            self._add_step(proof, step)
            self._finish(proof, PathProofStatus.CYCLE, reason="reparse_cycle")
            return None

        self.visited_links.add(key)

        try:
            reparse_point = record.attributes[ATTRIBUTE_TYPE_CODE.REPARSE_POINT]
            tag = reparse_point.tag
            print_name = reparse_point.print_name
            substitute_name = reparse_point.substitute_name
            relative = bool(getattr(reparse_point, "relative", False))
        except (Error, KeyError, AttributeError, EOFError, ValueError) as e:
            step = self._make_step("reparse", path, record, identity, target=None)
            step.status = PathProofStatus.INVALID
            step.trusted = False
            step.detail = str(e)
            self._add_step(proof, step)
            self._finish(proof, PathProofStatus.INVALID, reason="invalid_reparse_point", error=e)
            return None

        if tag not in (IO_REPARSE_TAG.SYMLINK, IO_REPARSE_TAG.MOUNT_POINT):
            step = self._make_step("reparse", path, record, identity, target=print_name or substitute_name)
            step.status = PathProofStatus.UNSUPPORTED
            step.trusted = True
            step.detail = f"reparse tag {tag!r} is not followed"
            self._add_step(proof, step)
            proof._record = record
            proof.status = PathProofStatus.RESOLVED
            return None

        if relative:
            target = print_name or substitute_name
            if not target:
                return self._invalid_target(proof, record, identity, path, "reparse point has no target")
            try:
                base = ntpath.dirname(record.full_path() or "")
            except (Error, AttributeError, ValueError) as e:
                return self._invalid_target(proof, record, identity, path, str(e), error=e)
            target_path = ntpath.normpath(ntpath.join(base, target))
            selector = None
        else:
            target = substitute_name or print_name
            if not target:
                return self._invalid_target(proof, record, identity, path, "reparse point has no target")
            selector, target_path, _ = _split_volume_target(target)

        step = self._make_step(
            "reparse",
            path,
            record,
            identity,
            target=target,
            target_volume=VolumeIdentity(id=selector) if selector else identity,
        )
        self._add_step(proof, step)

        target_volume = (mft, identity) if selector is None else self._volume_for_selector(selector)

        if target_volume is None:
            declaration = TargetDeclaration(
                target=target,
                raw_target=target,
                print_name=print_name,
                substitute_name=substitute_name,
                path=target_path,
                volume=VolumeIdentity(id=selector),
                volume_id=selector,
                source=record,
                source_generation=generation,
                reason="volume_not_in_evidence",
            )
            proof.declaration = declaration
            declaration_step = PathStep(
                kind="declaration",
                path=target_path,
                volume=declaration.volume,
                parent=record,
                target=target,
                declaration=declaration,
                status=PathProofStatus.EXTERNAL,
                trusted=False,
                detail="target volume is not part of the collected evidence",
            )
            self._add_step(proof, declaration_step)
            self._finish(proof, PathProofStatus.EXTERNAL, reason="volume_not_in_evidence")
            return None

        next_mft, next_identity = target_volume
        try:
            next_root = next_mft.root
        except (Error, AttributeError, EOFError, ValueError) as e:
            self._finish(proof, PathProofStatus.MISSING, reason="target_volume_unavailable", error=e)
            return None

        return self._resolve_path(
            proof,
            next_mft,
            next_identity,
            target_path,
            next_root,
            follow_final=True,
        )

    def _invalid_target(
        self,
        proof: PathProof,
        record: MftRecord,
        identity: VolumeIdentity,
        path: str,
        detail: str,
        *,
        error: BaseException | None = None,
    ) -> None:
        step = self._make_step("reparse", path, record, identity, target=None)
        step.status = PathProofStatus.INVALID
        step.trusted = False
        step.detail = detail
        self._add_step(proof, step)
        self._finish(proof, PathProofStatus.INVALID, reason="invalid_reparse_target", error=error)

    def _volume_for_selector(self, selector: str) -> tuple[Mft, VolumeIdentity] | None:
        key = _normalize_selector(selector)
        if key in self.aliases:
            return (self.mft, self.identity)

        mapped = self.volumes.get(key)
        if mapped is None:
            return None

        mapped_mft = mapped if hasattr(mapped, "root") else mapped.mft
        mapped_identity = _volume_identity(getattr(mapped_mft, "ntfs", None), selector)
        return (mapped_mft, mapped_identity)

    def _make_step(
        self,
        kind: str,
        path: str,
        record: MftRecord,
        identity: VolumeIdentity,
        *,
        parent: MftRecord | None = None,
        name: str | None = None,
        target: str | None = None,
        target_volume: VolumeIdentity | None = None,
    ) -> PathStep:
        return PathStep(
            kind=kind,
            path=path,
            volume=identity,
            record=record,
            generation=_record_generation(record),
            parent=parent,
            name=name,
            target=target,
            target_volume=target_volume,
        )

    def _add_record_step(
        self,
        proof: PathProof,
        kind: str,
        path: str,
        record: MftRecord,
        identity: VolumeIdentity,
        *,
        parent: MftRecord | None = None,
        name: str | None = None,
    ) -> PathStep:
        step = self._make_step(kind, path, record, identity, parent=parent, name=name)
        self._add_step(proof, step)
        _push_record(proof, record)
        return step

    def _add_step(self, proof: PathProof, step: PathStep) -> None:
        step.index = len(proof.steps)
        proof.steps.append(step)

    def _finish(
        self,
        proof: PathProof,
        status: PathProofStatus,
        *,
        record: MftRecord | None = None,
        reason: str | None = None,
        error: BaseException | None = None,
    ) -> PathProof:
        proof.status = status
        proof.reason = reason
        proof.error = error
        if record is not None:
            proof._record = record
        elif proof._record is None and proof._nodes:
            proof._record = proof._nodes[-1]
        return proof


class PathResolver(_PathResolver):
    """Public read-only path resolver.

    Accepts either an :class:`~dissect.ntfs.ntfs.NTFS` volume or an :class:`~dissect.ntfs.mft.Mft` instance.
    """

    def __init__(
        self,
        volume: NTFS | Mft,
        *,
        volume_id: str | None = None,
        volume_aliases: Sequence[str] | None = None,
        volumes: Mapping[str, NTFS | Mft] | None = None,
        read_only: bool = True,
    ):
        mft = volume.mft if hasattr(volume, "mft") else volume
        super().__init__(
            mft,
            volume_id=volume_id,
            volume_aliases=volume_aliases,
            volumes=volumes,
            read_only=read_only,
        )

    def resolve_path(self, path: str, root: MftRecord | None = None, **kwargs) -> PathProof:
        """Resolve ``path`` and return a read-only path proof."""
        return self.resolve(path, root=root, **kwargs)

    def path_proof(self, path: str, root: MftRecord | None = None, **kwargs) -> PathProof:
        """Alias for :meth:`resolve_path`."""
        return self.resolve(path, root=root, **kwargs)

    def proof(self, path: str, root: MftRecord | None = None, **kwargs) -> PathProof:
        """Alias for :meth:`resolve_path`."""
        return self.resolve(path, root=root, **kwargs)


def _push_record(proof: PathProof, record: MftRecord) -> None:
    generation = _record_generation(record)
    if generation.segment is not None and any(_record_generation(node) == generation for node in proof._nodes):
        return
    proof._nodes.append(record)
    proof._record = record


def _record_generation(record: MftRecord | None) -> RecordGeneration:
    if record is None:
        return RecordGeneration(None, None)

    segment = getattr(record, "segment", None)
    header = getattr(record, "header", None)
    sequence = getattr(header, "SequenceNumber", None)
    if sequence is not None:
        try:
            sequence = int(sequence)
        except (TypeError, ValueError):
            pass
    if segment is not None:
        try:
            segment = int(segment)
        except (TypeError, ValueError):
            pass
    return RecordGeneration(segment, sequence)


def _entry_generation(entry: Any) -> RecordGeneration:
    try:
        reference = entry.header.FileReference
        return RecordGeneration(segment_reference(reference), int(reference.SequenceNumber))
    except (AttributeError, TypeError, ValueError):
        return RecordGeneration(None, None)


def _generation_mismatch(expected: RecordGeneration, actual: RecordGeneration) -> bool:
    return (
        expected.segment is not None
        and expected.sequence not in (None, 0)
        and actual.sequence not in (None, 0)
        and expected.sequence != actual.sequence
    )


def _is_followable(record: MftRecord) -> bool:
    try:
        return record.is_symlink() or record.is_mount_point()
    except (Error, KeyError, AttributeError, EOFError, ValueError):
        return False


def _volume_identity(ntfs: NTFS | None, volume_id: str | None) -> VolumeIdentity:
    serial = None
    name = None
    if ntfs is not None:
        try:
            serial = ntfs.serial
        except (Error, AttributeError, EOFError, ValueError, KeyError, IndexError, TypeError):
            serial = None
        try:
            name = ntfs.volume_name
        except (Error, AttributeError, EOFError, ValueError, KeyError, IndexError, TypeError):
            name = None

    return VolumeIdentity(id=_normalize_selector(volume_id) if volume_id else None, serial=serial, name=name)


def _volume_aliases(
    identity: VolumeIdentity,
    volume_id: str | None,
    volume_aliases: Sequence[str] | None,
    *,
    allow_default: bool = True,
) -> set[str]:
    aliases = {_normalize_selector(alias) for alias in volume_aliases or () if alias}
    if volume_id:
        aliases.add(_normalize_selector(volume_id))
    if identity.id:
        aliases.add(_normalize_selector(identity.id))

    if not aliases and allow_default:
        aliases.add("C:")
    return aliases


def _normalize_volumes(volumes: Mapping[str, NTFS | Mft] | None) -> dict[str, NTFS | Mft]:
    result: dict[str, NTFS | Mft] = {}
    for alias, volume in (volumes or {}).items():
        result[_normalize_selector(alias)] = volume
    return result


def _normalize_selector(selector: str | None) -> str:
    if not selector:
        return ""

    selector = selector.strip().rstrip("\\")
    if _DRIVE_RE.match(selector):
        return selector.upper()
    if selector.startswith("\\\\"):
        return selector.casefold()
    return selector.casefold()


def _normalize_components(path: str) -> tuple[list[str], int]:
    search_path = path.replace("/", "\\")
    parts: list[str] = []
    num_parents = 0

    for part in search_path.split("\\"):
        if not part or part == ".":
            continue
        if part == "..":
            if parts:
                parts.pop()
            else:
                num_parents += 1
            continue
        parts.append(part)

    return parts, num_parents


def _split_volume_target(target: str) -> tuple[str | None, str, bool]:
    """Split a reparse target into an optional volume selector and a path on that volume."""
    raw = target
    value = target.replace("/", "\\")

    for prefix in _NAMESPACE_PREFIXES:
        if value.startswith(prefix):
            value = value[len(prefix) :]
            break

    if value.upper().startswith("UNC\\"):
        value = "\\\\" + value[4:]

    if value.startswith("\\\\"):
        parts = value[2:].split("\\", 2)
        if len(parts) >= 2 and parts[0] and parts[1]:
            selector = f"\\\\{parts[0]}\\{parts[1]}"
            return selector, parts[2] if len(parts) > 2 else "", True
        return value, "", True

    match = re.match(r"^([A-Za-z]:)(?:\\|$)", value)
    if match:
        return match.group(1), value[match.end() :].lstrip("\\"), True

    match = _DEVICE_RE.match(value)
    if match:
        return match.group(0), value[match.end() :].lstrip("\\"), True

    if value.startswith("\\"):
        return None, value.lstrip("\\"), True

    if not value:
        return None, raw, False

    first, _, rest = value.partition("\\")
    if _VOLUME_GUID_RE.match(first):
        return first, rest, True

    return None, value, False


def _describe_record(record: MftRecord | None) -> dict[str, Any] | None:
    if record is None:
        return None

    generation = _record_generation(record)
    result: dict[str, Any] = {
        "segment": generation.segment,
        "sequence": generation.sequence,
    }
    try:
        result["name"] = record.filename
    except (Error, AttributeError, EOFError, ValueError):
        result["name"] = None
    try:
        result["path"] = record.full_path()
    except (Error, AttributeError, EOFError, ValueError):
        result["path"] = None
    return result


PathAttestation = PathProof
PathResolution = PathProof
LocalProof = PathProof
ProofStatus = PathProofStatus
PathStatus = PathProofStatus
CompositionCycle = PathProofStatus.CYCLE
RecordReference = RecordGeneration
Volume = VolumeIdentity
TargetClaim = TargetDeclaration
ExternalTarget = TargetDeclaration


__all__ = [
    "CompositionCycle",
    "ExternalTarget",
    "LocalProof",
    "PathAttestation",
    "PathProof",
    "PathProofStatus",
    "PathResolution",
    "PathResolver",
    "PathStatus",
    "PathStep",
    "ProofStatus",
    "RecordGeneration",
    "RecordReference",
    "TargetClaim",
    "TargetDeclaration",
    "Volume",
    "VolumeIdentity",
    "attest_path",
    "path_proof",
    "prove_path",
    "resolve_path",
    "resolve_path_proof",
    "trace_path",
]

"""Read-only cross-check of hand-filled directory listings against observed parent links.

Recovered FAT material can arrive split into a root directory listing and a few
separately imaged subdirectories, with paths hand-filled by an archivist.  A
hand-filled path can place one directory in two locations.  This module takes
two kinds of actual observations:

- directory listings: the plain short (8.3) entries a directory claims as children;
- subdirectory images: each carrying a trusted ``..`` parent link,

keyed by explicit image identities supplied by the caller.  Every claimed
parent-child relation is checked against the trusted parent link resolved from
the child's own image.  Recursing into a directory whose image was not obtained
yields an unknown component instead of a fabricated parent.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable

ROOT_CLUSTER = 0
DOT = "."
DOTDOT = ".."
UNKNOWN_COMPONENT = "?"


@dataclass(frozen=True)
class ShortEntry:
    """One plain short (8.3) directory entry observation."""

    name: str
    cluster: int
    is_directory: bool


@dataclass(frozen=True)
class DirectoryImage:
    """One obtained directory image under an explicit, caller-supplied identity."""

    identity: int
    entries: tuple[ShortEntry, ...]

    def lookup(self, name: str) -> ShortEntry | None:
        for entry in self.entries:
            if entry.name == name:
                return entry
        return None


class Verdict(Enum):
    MATCH = "match"
    CONFLICT = "conflict"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ClaimCheck:
    """Outcome of checking one claimed parent-child relation."""

    name: str
    cluster: int
    claimed_parent: int
    claimed_path: str
    trusted_parent: int | None
    trusted_path: str | None
    verdict: Verdict
    divergence_depth: int | None


@dataclass(frozen=True)
class IdentityIssue:
    """An image whose ``.`` entry contradicts its explicit identity."""

    identity: int
    dot_cluster: int | None


class CrossCheck:
    """Read-only comparison of claimed listings against trusted parent links."""

    def __init__(self, images: Iterable[DirectoryImage], root: int = ROOT_CLUSTER) -> None:
        self.root = root
        self.images: dict[int, DirectoryImage] = {}
        for image in images:
            if image.identity in self.images:
                raise ValueError(f"Duplicate image identity: {image.identity}")
            self.images[image.identity] = image

        self.names: dict[int, str] = {}
        for image in self.images.values():
            for entry in image.entries:
                if entry.name not in (DOT, DOTDOT):
                    self.names.setdefault(entry.cluster, entry.name)

    def trusted_parent(self, cluster: int) -> int | None:
        """Trusted parent cluster from the image's own ``..`` entry, or None if unknown."""
        image = self.images.get(cluster)
        if image is None:
            return None
        dotdot = image.lookup(DOTDOT)
        return dotdot.cluster if dotdot is not None else None

    def trusted_lineage(self, cluster: int) -> tuple[list[int], bool]:
        """Ancestor clusters obtained via ``..`` links, nearest first.

        The second element is True when recursion stopped at an unobtained
        directory, meaning everything above is unknown and must not be
        fabricated on behalf of whoever recovers that directory later.
        """
        lineage: list[int] = []
        seen = {cluster}
        current = cluster
        while current != self.root:
            parent = self.trusted_parent(current)
            if parent is None:
                return lineage, True
            if parent == self.root:
                return lineage, False
            if parent in seen:
                return lineage, True
            lineage.append(parent)
            seen.add(parent)
            current = parent
        return lineage, False

    def trusted_path(self, cluster: int, name: str | None = None) -> str:
        """Path resolved purely from trusted parent links, with unknown components marked."""
        lineage, truncated = self.trusted_lineage(cluster)
        components = [UNKNOWN_COMPONENT] if truncated else []
        components += [self._component(ancestor) for ancestor in reversed(lineage)]
        components.append(name or self._component(cluster))
        return "/" + "/".join(components)

    def claimed_paths(self) -> dict[int, str]:
        """Path per cluster as claimed by the listings, breadth-first from the root listing."""
        paths = {self.root: ""}
        queue = deque([self.root])
        while queue:
            parent = queue.popleft()
            image = self.images.get(parent)
            if image is None:
                continue
            for entry in image.entries:
                if entry.is_directory and entry.name not in (DOT, DOTDOT) and entry.cluster not in paths:
                    paths[entry.cluster] = f"{paths[parent]}/{entry.name}"
                    queue.append(entry.cluster)
        return paths

    def check_claims(self) -> list[ClaimCheck]:
        """Check every claimed parent-child relation against the trusted parent links."""
        paths = self.claimed_paths()
        checks = []
        for image in self.images.values():
            parent_path = paths.get(image.identity, UNKNOWN_COMPONENT)
            for entry in image.entries:
                if not entry.is_directory or entry.name in (DOT, DOTDOT):
                    continue
                claimed_path = f"{parent_path}/{entry.name}"
                trusted_parent = self.trusted_parent(entry.cluster)
                if trusted_parent is None:
                    checks.append(self._check(entry, image, claimed_path, None, Verdict.UNKNOWN, None))
                elif trusted_parent == image.identity:
                    trusted_path = self.trusted_path(entry.cluster, entry.name)
                    checks.append(self._check(entry, image, claimed_path, trusted_path, Verdict.MATCH, None))
                else:
                    trusted_path = self.trusted_path(entry.cluster, entry.name)
                    depth = first_divergence(claimed_path, trusted_path)
                    checks.append(self._check(entry, image, claimed_path, trusted_path, Verdict.CONFLICT, depth))
        return checks

    def _check(
        self,
        entry: ShortEntry,
        image: DirectoryImage,
        claimed_path: str,
        trusted_path: str | None,
        verdict: Verdict,
        divergence_depth: int | None,
    ) -> ClaimCheck:
        return ClaimCheck(
            name=entry.name,
            cluster=entry.cluster,
            claimed_parent=image.identity,
            claimed_path=claimed_path,
            trusted_parent=self.trusted_parent(entry.cluster),
            trusted_path=trusted_path,
            verdict=verdict,
            divergence_depth=divergence_depth,
        )

    def identity_issues(self) -> list[IdentityIssue]:
        """Images whose ``.`` entry contradicts their explicit identity."""
        issues = []
        for image in self.images.values():
            if image.identity == self.root:
                continue
            dot = image.lookup(DOT)
            if dot is None or dot.cluster != image.identity:
                issues.append(IdentityIssue(image.identity, dot.cluster if dot is not None else None))
        return issues

    def format_report(self) -> str:
        """Human-readable report of every claim check, conflicts first."""
        lines = ["FAT directory cross-check (read-only)"]
        lines.extend(
            f"IDENTITY  image {issue.identity}: '.' entry points to cluster {issue.dot_cluster}"
            for issue in self.identity_issues()
        )
        for check in sorted(self.check_claims(), key=lambda c: c.verdict is Verdict.MATCH):
            if check.verdict is Verdict.MATCH:
                lines.append(f"MATCH     {check.claimed_path} (claimed by image {check.claimed_parent})")
            elif check.verdict is Verdict.UNKNOWN:
                lines.append(f"UNKNOWN   {check.claimed_path} (image {check.cluster} not obtained, parent unknown)")
            else:
                claimed_component = _component_at(check.claimed_path, check.divergence_depth)
                trusted_component = _component_at(check.trusted_path, check.divergence_depth)
                lines.append(f"CONFLICT  {check.claimed_path} (claimed by image {check.claimed_parent})")
                lines.append(f"          trusted path: {check.trusted_path}")
                lines.append(
                    f"          earliest divergence at depth {check.divergence_depth}:"
                    f" claimed {claimed_component!r} vs trusted {trusted_component!r}"
                )
        return "\n".join(lines)

    def _component(self, cluster: int) -> str:
        return self.names.get(cluster, f"<#{cluster}>")


def first_divergence(claimed_path: str, trusted_path: str) -> int:
    """Earliest 1-based path depth at which two paths declare different parents."""
    claimed = [component for component in claimed_path.split("/") if component]
    trusted = [component for component in trusted_path.split("/") if component]
    for depth, (claimed_component, trusted_component) in enumerate(zip(claimed, trusted, strict=False), start=1):
        if claimed_component != trusted_component:
            return depth
    return min(len(claimed), len(trusted)) + 1


def _component_at(path: str, depth: int) -> str:
    components = [component for component in path.split("/") if component]
    return components[depth - 1] if 0 < depth <= len(components) else "<none>"


def demo_images() -> tuple[DirectoryImage, DirectoryImage, DirectoryImage]:
    """Root listing plus two subdirectory images, with SUBDIR1 hand-filled into two places."""
    root_listing = DirectoryImage(
        ROOT_CLUSTER,
        (
            ShortEntry("DATA", 3, True),
            ShortEntry("SUBDIR1", 5, True),
            ShortEntry("ORPHAN", 12, True),
            ShortEntry("FILE1.TXT", 8, False),
        ),
    )
    data_image = DirectoryImage(
        3,
        (
            ShortEntry(DOT, 3, True),
            ShortEntry(DOTDOT, ROOT_CLUSTER, True),
            ShortEntry("SUBDIR1", 5, True),
            ShortEntry("FILE2.TXT", 9, False),
        ),
    )
    subdir_image = DirectoryImage(
        5,
        (
            ShortEntry(DOT, 5, True),
            ShortEntry(DOTDOT, 3, True),
            ShortEntry("FILE3.TXT", 10, False),
        ),
    )
    return root_listing, data_image, subdir_image


def main() -> None:
    print(CrossCheck(demo_images()).format_report())


if __name__ == "__main__":
    main()

"""Optional cross-acquisition lineage comparison for FAT volumes.

Directory traversal alone can show that a path existed in two acquisitions of the same
volume, but it cannot show that the file behind that path is the same file: a repaired
or rebuilt directory area may reuse names and slots for new content. This module compares
two :class:`~dissect.fat.fat.FATFS` instances and links directory entries only when volume
and directory-structure evidence supports it. Where that evidence is missing, for example
when a directory page was rebuilt or could not be read, the observation boundary is
preserved and entries are reported as observed within their own acquisition only.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from dissect.fat.exceptions import Error

if TYPE_CHECKING:
    import datetime

    from dissect.fat.fat import FATFS, DirectoryEntry

_ROOT_PATH = "\\"


class LineageStatus(Enum):
    """How two observations of a directory entry relate across acquisitions."""

    #: Volume and directory-structure evidence links both observations to the same file.
    CONTINUOUS = "continuous"
    #: A matching name or path exists, but the evidence cannot bridge the observation
    #: boundary, so the identity of the file across acquisitions remains undecided.
    UNDECIDED = "undecided"
    #: Observed in the first acquisition only.
    FIRST_ONLY = "first-only"
    #: Observed in the second acquisition only.
    SECOND_ONLY = "second-only"


class BoundaryKind(Enum):
    """Why a directory page cannot bridge two acquisitions."""

    #: The directory page layout changed between both acquisitions.
    REBUILT = "rebuilt"
    #: The directory is only present in the first acquisition.
    MISSING_IN_FIRST = "missing-in-first"
    #: The directory is only present in the second acquisition.
    MISSING_IN_SECOND = "missing-in-second"
    #: The directory page could not be read in the first acquisition.
    UNREADABLE_IN_FIRST = "unreadable-in-first"
    #: The directory page could not be read in the second acquisition.
    UNREADABLE_IN_SECOND = "unreadable-in-second"


@dataclass(frozen=True)
class Observation:
    """A single directory entry as observed in one acquisition.

    The :attr:`entry`, :attr:`parent_path` and :attr:`offset` allow tracing the
    observation back to the physical directory slot in the image.
    """

    entry: DirectoryEntry
    path: str
    name: str
    parent_path: str
    offset: int
    cluster: int
    size: int
    ctime: datetime.datetime
    mtime: datetime.datetime
    is_directory: bool
    raw: bytes

    @property
    def fingerprint(self) -> tuple[bool, int, int, datetime.datetime, datetime.datetime]:
        """Structural identity of the observed file, independent of its name."""
        return (self.is_directory, self.cluster, self.size, self.ctime, self.mtime)


@dataclass(frozen=True)
class Boundary:
    """An observation boundary: a directory page that cannot bridge the acquisitions.

    Entries below a boundary can only be asserted to have existed within their own
    acquisition.
    """

    path: str
    kind: BoundaryKind
    detail: str


@dataclass(frozen=True)
class LineageRecord:
    """The lineage assessment for one directory entry across two acquisitions."""

    status: LineageStatus
    first: Observation | None = None
    second: Observation | None = None
    renamed: bool = False
    evidence: tuple[str, ...] = ()
    boundary: Boundary | None = None

    @property
    def path(self) -> str:
        """The path of the entry in the first acquisition that observed it."""
        observation = self.first or self.second
        return observation.path if observation else ""


@dataclass
class LineageReport:
    """Result of a lineage comparison between two acquisitions of the same volume."""

    volume_label: tuple[str, str]
    volume_id: tuple[str, str]
    records: list[LineageRecord]
    boundaries: list[Boundary]

    @property
    def volume_consistent(self) -> bool:
        """Whether both acquisitions present the same volume label and serial number."""
        return self.volume_label[0] == self.volume_label[1] and self.volume_id[0] == self.volume_id[1]

    @property
    def continuous(self) -> list[LineageRecord]:
        """Records with a continuous lineage across both acquisitions."""
        return [record for record in self.records if record.status is LineageStatus.CONTINUOUS]

    @property
    def undecided(self) -> list[LineageRecord]:
        """Records whose identity across the acquisitions could not be decided."""
        return [record for record in self.records if record.status is LineageStatus.UNDECIDED]

    @property
    def first_only(self) -> list[LineageRecord]:
        """Records only observed in the first acquisition."""
        return [record for record in self.records if record.status is LineageStatus.FIRST_ONLY]

    @property
    def second_only(self) -> list[LineageRecord]:
        """Records only observed in the second acquisition."""
        return [record for record in self.records if record.status is LineageStatus.SECOND_ONLY]

    @property
    def renames(self) -> list[LineageRecord]:
        """Continuous records where the entry was renamed or moved between acquisitions."""
        return [record for record in self.continuous if record.renamed]


def compare_lineage(first: FATFS, second: FATFS) -> LineageReport:
    """Compare two acquisitions of the same FAT volume and assess per-entry lineage.

    Entries are linked across the acquisitions when their structural fingerprint
    (start cluster, size, creation and modification timestamps) is unique and identical,
    which is how renames and slot reuse after a directory rebuild are told apart. When
    only the name or path matches and the containing directory page was rebuilt, moved
    or could not be read, the record is marked :attr:`LineageStatus.UNDECIDED` and the
    responsible :class:`Boundary` is attached.
    """
    boundaries: list[Boundary] = []
    observations_first = _walk(first, "first", boundaries)
    observations_second = _walk(second, "second", boundaries)
    _detect_boundaries(observations_first, observations_second, boundaries)

    records: list[LineageRecord] = []
    matched_second: set[int] = set()

    # Pass 1: link entries whose structural fingerprint is unique in both acquisitions.
    # A fingerprint survives a rename or move, because those only rewrite the name
    # records of a directory entry, not the cluster chain, size or timestamps.
    counts_first = Counter(observation.fingerprint for observation in observations_first)
    counts_second = Counter(observation.fingerprint for observation in observations_second)
    unique_second = {
        observation.fingerprint: observation
        for observation in observations_second
        if counts_second[observation.fingerprint] == 1
    }

    unmatched_first = []
    for observation in observations_first:
        match = None
        if counts_first[observation.fingerprint] == 1:
            match = unique_second.get(observation.fingerprint)
        if match is None:
            unmatched_first.append(observation)
            continue

        matched_second.add(id(match))
        renamed = observation.name != match.name or observation.parent_path != match.parent_path
        records.append(
            LineageRecord(
                status=LineageStatus.CONTINUOUS,
                first=observation,
                second=match,
                renamed=renamed,
                evidence=("cluster", "size", "ctime", "mtime"),
            )
        )

    # Pass 2: entries without a structural link can only be related by name and path.
    # That requires an intact directory page holding the same entry bytes at the same
    # slot; otherwise the observation boundary stands and identity stays undecided.
    boundary_by_path = {boundary.path: boundary for boundary in boundaries}
    second_by_path = {observation.path: observation for observation in observations_second}
    for observation in unmatched_first:
        match = second_by_path.get(observation.path)
        if match is None or id(match) in matched_second:
            records.append(LineageRecord(status=LineageStatus.FIRST_ONLY, first=observation))
            continue

        matched_second.add(id(match))
        boundary = _nearest_boundary(observation.parent_path, boundary_by_path)
        if boundary is None and observation.offset == match.offset and observation.raw == match.raw:
            records.append(
                LineageRecord(
                    status=LineageStatus.CONTINUOUS,
                    first=observation,
                    second=match,
                    evidence=("directory-entry", "slot-offset"),
                )
            )
        else:
            records.append(
                LineageRecord(
                    status=LineageStatus.UNDECIDED,
                    first=observation,
                    second=match,
                    evidence=("path",),
                    boundary=boundary,
                )
            )

    records.extend(
        LineageRecord(status=LineageStatus.SECOND_ONLY, second=observation)
        for observation in observations_second
        if id(observation) not in matched_second
    )

    records.sort(key=lambda record: record.path)

    return LineageReport(
        volume_label=(first.volume_label, second.volume_label),
        volume_id=(first.volume_id, second.volume_id),
        records=records,
        boundaries=boundaries,
    )


def _walk(fs: FATFS, acquisition: str, boundaries: list[Boundary]) -> list[Observation]:
    """Collect observations of all directory entries, noting unreadable directory pages."""
    observations = []

    def recurse(directory: DirectoryEntry, path: str) -> None:
        try:
            children = list(directory.iterdir())
        except Error as e:
            boundaries.append(
                Boundary(
                    path=path or _ROOT_PATH,
                    kind=BoundaryKind(f"unreadable-in-{acquisition}"),
                    detail=str(e),
                )
            )
            return

        for child in children:
            if child.name in (".", "..") or child.is_volume_id():
                continue

            observations.append(
                Observation(
                    entry=child,
                    path=child.path,
                    name=child.name,
                    parent_path=path,
                    offset=child.offset,
                    cluster=child.cluster,
                    size=child.dirent.DIR_FileSize,
                    ctime=child.ctime,
                    mtime=child.mtime,
                    is_directory=child.is_directory(),
                    raw=child.raw,
                )
            )
            if child.is_directory():
                recurse(child, child.path)

    recurse(fs.root, "")
    return observations


def _detect_boundaries(
    observations_first: list[Observation],
    observations_second: list[Observation],
    boundaries: list[Boundary],
) -> None:
    """Detect rebuilt or missing directory pages and append them to boundaries."""
    pages_first = _directory_pages(observations_first)
    pages_second = _directory_pages(observations_second)
    directories_first = {""} | {observation.path for observation in observations_first if observation.is_directory}
    directories_second = {""} | {observation.path for observation in observations_second if observation.is_directory}
    unreadable = {boundary.path for boundary in boundaries}

    for path in sorted(directories_first | directories_second):
        display = path or _ROOT_PATH
        if display in unreadable:
            continue

        in_first = path in directories_first
        in_second = path in directories_second
        if in_first and in_second:
            if pages_first.get(path, []) != pages_second.get(path, []):
                boundaries.append(
                    Boundary(display, BoundaryKind.REBUILT, "directory page layout changed between acquisitions")
                )
        elif in_first:
            boundaries.append(
                Boundary(display, BoundaryKind.MISSING_IN_SECOND, "directory page only exists in the first acquisition")
            )
        else:
            boundaries.append(
                Boundary(display, BoundaryKind.MISSING_IN_FIRST, "directory page only exists in the second acquisition")
            )


def _directory_pages(observations: list[Observation]) -> dict[str, list[tuple[int, bytes]]]:
    """Group observations into directory pages of (slot offset, raw entry) records."""
    pages: dict[str, list[tuple[int, bytes]]] = defaultdict(list)
    for observation in observations:
        pages[observation.parent_path].append((observation.offset, observation.raw))
    for page in pages.values():
        page.sort()
    return dict(pages)


def _nearest_boundary(path: str, boundary_by_path: dict[str, Boundary]) -> Boundary | None:
    """Find the closest observation boundary at or above the directory path."""
    path = path or _ROOT_PATH
    while True:
        boundary = boundary_by_path.get(path)
        if boundary is not None:
            return boundary
        if path == _ROOT_PATH:
            return None
        parent, _, _ = path.rpartition(_ROOT_PATH)
        path = parent or _ROOT_PATH

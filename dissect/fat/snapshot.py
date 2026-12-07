"""Multi-snapshot visibility comparison for FAT volumes.

When a volume is imaged at multiple points in time (for example a card that
suffered a power interruption, imaged before and after a repair attempt), the
question arises which files a device would have been able to list at each
point in time.

This module compares directory reading with cluster chain parsing across an
ordered series of snapshots. Three evidence time points are recorded
independently for every file:

- data_first_seen: the first snapshot in which the content of the file's
  data clusters was fully present (all sectors readable).
- dirent_first_seen: the first snapshot in which the file's directory
  entry appeared.
- reachable_first_seen: the first snapshot in which the entry was
  reachable by walking the directory tree from the root.

Sectors that are missing in a snapshot are never filled in from a later
snapshot: every snapshot is judged only on its own evidence. A "browsable"
conclusion is only given for time points where the evidence is sufficient;
otherwise the conclusion is None (unknown).
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import AlignedStream

from dissect.fat.exceptions import (
    BadClusterError,
    FreeClusterError,
    InvalidBPB,
    MissingSectorError,
)
from dissect.fat.fat import FATFS

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from dissect.fat.fat import DirectoryEntry, RootDirectory

DEFAULT_SECTOR_SIZE = 512


class SnapshotStream(AlignedStream):
    """A stream that fails reads touching sectors that are missing in this snapshot."""

    def __init__(
        self,
        fh: BinaryIO,
        missing_sectors: Iterable[int] = (),
        sector_size: int = DEFAULT_SECTOR_SIZE,
        size: int | None = None,
    ):
        self.fh = fh
        self.missing_sectors = frozenset(missing_sectors)
        self.sector_size = sector_size

        if size is None:
            fh.seek(0, io.SEEK_END)
            size = fh.tell()

        super().__init__(size=size, align=sector_size)

    def _read(self, offset: int, length: int) -> bytes:
        if length == -1:
            length = self.size - offset
        length = min(length, self.size - offset)

        if length > 0:
            first_sector = offset // self.sector_size
            last_sector = (offset + length - 1) // self.sector_size
            missing = [s for s in range(first_sector, last_sector + 1) if s in self.missing_sectors]
            if missing:
                raise MissingSectorError(f"Read touches missing sector(s): {missing}")

        self.fh.seek(offset)
        return self.fh.read(length)


class Snapshot:
    """A point-in-time image of a FAT volume, with optionally missing sectors."""

    def __init__(
        self,
        name: str,
        fh: BinaryIO,
        missing_sectors: Iterable[int] = (),
        sector_size: int = DEFAULT_SECTOR_SIZE,
    ):
        self.name = name
        self.missing_sectors = frozenset(missing_sectors)
        self.stream = SnapshotStream(fh, self.missing_sectors, sector_size)
        self._fs = None

    def __repr__(self) -> str:
        return f"<Snapshot name={self.name!r} missing_sectors={sorted(self.missing_sectors)}>"

    @property
    def fs(self) -> FATFS:
        if self._fs is None:
            self._fs = FATFS(self.stream)
        return self._fs


@dataclass
class EntryObservation:
    """A directory entry observed while walking a single snapshot."""

    path: str
    cluster: int
    is_directory: bool
    reachable: bool


class SnapshotAnalysis:
    """Directory and cluster chain evidence gathered from a single snapshot."""

    def __init__(self, snapshot: Snapshot):
        self.snapshot = snapshot
        self.parseable = False
        self.entries: dict[str, EntryObservation] = {}
        # Directories whose listing was cut short by missing sectors. Entries
        # that would have been found there are unknown, not confirmed absent.
        self.incomplete_dirs: set[str] = set()

        try:
            self.fs = snapshot.fs
        except (MissingSectorError, InvalidBPB):
            return

        self.parseable = True
        self._walk(self.fs.root, "")

    def _walk(self, directory: DirectoryEntry | RootDirectory, dir_path: str) -> None:
        iterator = directory.iterdir()
        while True:
            try:
                entry = next(iterator)
            except StopIteration:
                break
            except MissingSectorError:
                self.incomplete_dirs.add(dir_path)
                break

            if entry.is_volume_id() or entry.name in (".", ".."):
                continue

            path = f"{dir_path}\\{entry.name}" if dir_path else entry.name
            self.entries[path] = EntryObservation(path, entry.cluster, entry.is_directory(), reachable=True)

            if entry.is_directory():
                self._walk(entry, path)

    def data_present(self, cluster: int | None) -> bool | None:
        """Tri-state verdict on whether the content of a cluster chain is fully present.

        Only this snapshot's own evidence is used: its FAT copy resolves the
        chain and its own missing sector map decides presence. Nothing is
        filled in from other snapshots.
        """
        if not self.parseable or cluster is None:
            return None

        if cluster < 2:
            # No data clusters allocated, content is vacuously present.
            return True

        try:
            chain = list(self.fs.fat.chain(cluster))
        except MissingSectorError:
            return None
        except (FreeClusterError, BadClusterError):
            return False

        sectors_per_cluster = self.fs.bpb.BPB_SecPerClus
        for cluster_number in chain:
            first_sector = self.fs.first_data_sector + (cluster_number - 2) * sectors_per_cluster
            for sector in range(first_sector, first_sector + sectors_per_cluster):
                if sector in self.snapshot.missing_sectors:
                    return False
        return True


@dataclass
class SnapshotEvidence:
    """Evidence for one file at one snapshot (time point)."""

    snapshot: str
    dirent_present: bool | None
    reachable: bool | None
    data_present: bool | None
    browsable: bool | None


@dataclass
class VisibilityRow:
    """Comparison row for one file across all snapshots."""

    path: str
    dirent_first_seen: str | None
    data_first_seen: str | None
    reachable_first_seen: str | None
    snapshots: list[SnapshotEvidence] = field(default_factory=list)

    def browsable_at(self, snapshot: str) -> bool | None:
        for evidence in self.snapshots:
            if evidence.snapshot == snapshot:
                return evidence.browsable
        raise KeyError(f"Unknown snapshot: {snapshot}")


class VisibilityComparison:
    """Compare file visibility across an ordered series of snapshots."""

    def __init__(self, snapshots: Iterable[Snapshot]):
        self.snapshots = list(snapshots)
        self.analyses = [SnapshotAnalysis(snapshot) for snapshot in self.snapshots]
        self.rows = self._build()

    def _build(self) -> list[VisibilityRow]:
        paths: list[str] = []
        for analysis in self.analyses:
            for path in analysis.entries:
                if path not in paths:
                    paths.append(path)

        return [self._build_row(path) for path in paths]

    def _build_row(self, path: str) -> VisibilityRow:
        # The start cluster is metadata learned from whichever snapshot shows
        # the directory entry; it is only used to know which clusters to look
        # for, never to fill in sector content of another snapshot.
        cluster = next((a.entries[path].cluster for a in self.analyses if path in a.entries), None)

        evidence = [self._build_evidence(analysis, path, cluster) for analysis in self.analyses]
        return VisibilityRow(
            path=path,
            dirent_first_seen=_first_seen(evidence, "dirent_present"),
            data_first_seen=_first_seen(evidence, "data_present"),
            reachable_first_seen=_first_seen(evidence, "reachable"),
            snapshots=evidence,
        )

    def _build_evidence(self, analysis: SnapshotAnalysis, path: str, cluster: int | None) -> SnapshotEvidence:
        name = analysis.snapshot.name

        if not analysis.parseable:
            return SnapshotEvidence(name, None, None, None, None)

        observation = analysis.entries.get(path)
        if observation is not None:
            dirent_present: bool | None = True
            reachable: bool | None = observation.reachable
        else:
            parent = path.rpartition("\\")[0]
            if parent in analysis.incomplete_dirs:
                # The directory sector that would hold this entry is missing,
                # so absence cannot be confirmed from this snapshot alone.
                dirent_present = None
                reachable = None
            else:
                dirent_present = False
                reachable = False

        data_present = analysis.data_present(cluster)
        browsable = _browsable(dirent_present, reachable, data_present)
        return SnapshotEvidence(name, dirent_present, reachable, data_present, browsable)

    def __iter__(self) -> Iterator[VisibilityRow]:
        return iter(self.rows)

    def get(self, path: str) -> VisibilityRow:
        for row in self.rows:
            if row.path == path:
                return row
        raise KeyError(f"Unknown path: {path}")

    def table(self) -> list[VisibilityRow]:
        return self.rows

    def render(self) -> str:
        verdict = {True: "browsable", False: "no", None: "unknown"}
        names = [snapshot.name for snapshot in self.snapshots]
        lines = [f"{'path':<24} {'dirent@':<8} {'data@':<8} {'reach@':<8} " + " ".join(f"{n:>10}" for n in names)]
        for row in self.rows:
            line = (
                f"{row.path:<24} "
                f"{_cell(row.dirent_first_seen):<8} "
                f"{_cell(row.data_first_seen):<8} "
                f"{_cell(row.reachable_first_seen):<8} "
            )
            line += " ".join(f"{verdict[e.browsable]:>10}" for e in row.snapshots)
            lines.append(line)
        return "\n".join(lines)


def _cell(value: str | None) -> str:
    return value if value is not None else "-"


def _first_seen(evidence: list[SnapshotEvidence], attribute: str) -> str | None:
    for entry in evidence:
        if getattr(entry, attribute) is True:
            return entry.snapshot
    return None


def _browsable(dirent_present: bool | None, reachable: bool | None, data_present: bool | None) -> bool | None:
    if dirent_present and reachable and data_present:
        return True
    if dirent_present is None or reachable is None or data_present is None:
        return None
    return False

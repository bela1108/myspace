"""Offline read-only assembly planning for sector-aligned evidence fragments."""

from __future__ import annotations

import bisect
import hashlib
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from math import gcd
from typing import BinaryIO, Iterable

from dissect.util.stream import AlignedStream

from dissect.fat.exceptions import AssemblyConflictError, MissingEvidenceError


class RangeKind(Enum):
    COMPLEMENTARY = "complementary"
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"
    GAP = "gap"


@dataclass(frozen=True)
class EvidenceFragment:
    evidence_id: str
    volume_id: str
    fh: BinaryIO
    sector_size: int
    logical_sector: int
    sector_count: int
    snapshot_time: datetime
    source_offset: int = 0

    def __post_init__(self) -> None:
        if not self.evidence_id:
            raise ValueError("evidence_id must not be empty")
        if not self.volume_id:
            raise ValueError("volume_id must not be empty")
        if self.sector_size <= 0:
            raise ValueError("sector_size must be positive")
        if self.sector_count <= 0:
            raise ValueError("sector_count must be positive")
        if self.logical_sector < 0:
            raise ValueError("logical_sector must not be negative")
        if self.source_offset < 0:
            raise ValueError("source_offset must not be negative")
        if not self.fh.seekable() or not self.fh.readable():
            raise ValueError(f"fragment {self.evidence_id} must be a seekable and readable file object")

    @property
    def logical_byte_offset(self) -> int:
        return self.logical_sector * self.sector_size

    @property
    def byte_length(self) -> int:
        return self.sector_count * self.sector_size

    @property
    def logical_end_offset(self) -> int:
        return self.logical_byte_offset + self.byte_length

    def read(self, logical_offset: int, length: int) -> bytes:
        local_offset = logical_offset - self.logical_byte_offset
        if local_offset < 0 or local_offset + length > self.byte_length:
            raise ValueError("requested range is outside the evidence fragment")
        self.fh.seek(self.source_offset + local_offset)
        data = self.fh.read(length)
        if len(data) != length:
            raise EOFError(
                f"fragment {self.evidence_id} is short: requested {length} bytes at logical offset {logical_offset}, "
                f"received {len(data)} bytes"
            )
        return data


@dataclass(frozen=True)
class AssemblyRange:
    sector_size: int
    start_sector: int
    sector_count: int
    kind: RangeKind
    sources: tuple[EvidenceFragment, ...]
    selected: EvidenceFragment | None

    @property
    def logical_byte_offset(self) -> int:
        return self.start_sector * self.sector_size

    @property
    def byte_length(self) -> int:
        return self.sector_count * self.sector_size

    @property
    def logical_end_offset(self) -> int:
        return self.logical_byte_offset + self.byte_length


@dataclass(frozen=True)
class AssemblyPlan:
    volume_id: str
    sector_size: int
    volume_size: int
    ranges: tuple[AssemblyRange, ...]
    fragments: tuple[EvidenceFragment, ...]
    snapshot_time: datetime | None

    @property
    def is_point_in_time(self) -> bool:
        return self.snapshot_time is not None

    def ranges_of_kind(self, kind: RangeKind) -> tuple[AssemblyRange, ...]:
        return tuple(range_ for range_ in self.ranges if range_.kind == kind)

    @property
    def complementary_ranges(self) -> tuple[AssemblyRange, ...]:
        return self.ranges_of_kind(RangeKind.COMPLEMENTARY)

    @property
    def duplicate_ranges(self) -> tuple[AssemblyRange, ...]:
        return self.ranges_of_kind(RangeKind.DUPLICATE)

    @property
    def conflicting_ranges(self) -> tuple[AssemblyRange, ...]:
        return self.ranges_of_kind(RangeKind.CONFLICT)

    @property
    def missing_ranges(self) -> tuple[AssemblyRange, ...]:
        return self.ranges_of_kind(RangeKind.GAP)


@dataclass(frozen=True)
class SourceRun:
    fragment_id: str
    volume_id: str
    logical_offset: int
    source_offset: int
    length: int
    snapshot_time: datetime


class AssemblyPlanner:
    def __init__(
        self,
        fragments: Iterable[EvidenceFragment],
        volume_sizes: dict[str, int] | None = None,
    ):
        self.fragments = tuple(fragments)
        if not self.fragments:
            raise ValueError("at least one evidence fragment is required")
        self.volume_sizes = volume_sizes or {}
        self._fragments_by_volume: dict[str, list[EvidenceFragment]] = {}

        for fragment in self.fragments:
            existing_fragments = self._fragments_by_volume.get(fragment.volume_id, [])
            if any(existing.evidence_id == fragment.evidence_id for existing in existing_fragments):
                raise ValueError(f"duplicate evidence_id {fragment.evidence_id} in volume {fragment.volume_id}")
            self._fragments_by_volume.setdefault(fragment.volume_id, []).append(fragment)

        for volume_id, size in self.volume_sizes.items():
            if size <= 0:
                raise ValueError(f"configured size for volume {volume_id} must be positive")

        self._plans = {volume_id: self._build_plan(volume_id) for volume_id in self._fragments_by_volume}

    @property
    def volume_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._plans))

    def plan(self, volume_id: str) -> AssemblyPlan:
        try:
            return self._plans[volume_id]
        except KeyError:
            raise KeyError(f"no fragments found for volume {volume_id}") from None

    def view(self, volume_id: str) -> AssemblyView:
        return AssemblyView(self.plan(volume_id))

    def _build_plan(self, volume_id: str) -> AssemblyPlan:
        fragments = tuple(
            sorted(
                self._fragments_by_volume[volume_id],
                key=lambda fragment: (fragment.snapshot_time, fragment.evidence_id),
            )
        )
        sector_size = fragments[0].sector_size
        for fragment in fragments[1:]:
            sector_size = gcd(sector_size, fragment.sector_size)

        for fragment in fragments:
            if fragment.logical_byte_offset % sector_size or fragment.byte_length % sector_size:
                raise ValueError(f"fragment {fragment.evidence_id} is not aligned to the assembly sector size")

        start_sector = min(fragment.logical_byte_offset for fragment in fragments) // sector_size
        known_end = max(fragment.logical_end_offset for fragment in fragments)
        configured_size = self.volume_sizes.get(volume_id)
        if configured_size is not None:
            if configured_size < known_end:
                raise ValueError(f"configured size for volume {volume_id} is smaller than its evidence")
            if configured_size % sector_size:
                raise ValueError(f"configured size for volume {volume_id} is not sector aligned")
            volume_size = configured_size
        else:
            volume_size = known_end

        end_sector = volume_size // sector_size
        coverage: dict[int, list[EvidenceFragment]] = {}
        for fragment in fragments:
            first_sector = fragment.logical_byte_offset // sector_size
            last_sector = fragment.logical_end_offset // sector_size
            for sector in range(first_sector, last_sector):
                coverage.setdefault(sector, []).append(fragment)

        ranges: list[AssemblyRange] = []
        for sector in range(start_sector, end_sector):
            sources = tuple(
                sorted(
                    coverage.get(sector, ()),
                    key=lambda fragment: (fragment.snapshot_time, fragment.evidence_id),
                )
            )
            kind, selected = self._classify_sector(sector, sector_size, sources)
            candidate = AssemblyRange(sector_size, sector, 1, kind, sources, selected)
            if ranges and self._can_merge(ranges[-1], candidate):
                previous = ranges.pop()
                candidate = AssemblyRange(
                    previous.sector_size,
                    previous.start_sector,
                    previous.sector_count + 1,
                    previous.kind,
                    previous.sources,
                    previous.selected,
                )
            ranges.append(candidate)

        snapshot_times = {fragment.snapshot_time for fragment in fragments}
        snapshot_time = next(iter(snapshot_times)) if len(snapshot_times) == 1 else None
        return AssemblyPlan(volume_id, sector_size, volume_size, tuple(ranges), fragments, snapshot_time)

    @staticmethod
    def _classify_sector(
        sector: int, sector_size: int, sources: tuple[EvidenceFragment, ...]
    ) -> tuple[RangeKind, EvidenceFragment | None]:
        if not sources:
            return RangeKind.GAP, None

        logical_offset = sector * sector_size
        digests = {
            hashlib.sha256(fragment.read(logical_offset, sector_size)).digest(): fragment for fragment in sources
        }
        if len(digests) == 1:
            if len(sources) == 1:
                return RangeKind.COMPLEMENTARY, sources[0]
            return RangeKind.DUPLICATE, sources[0]
        return RangeKind.CONFLICT, None

    @staticmethod
    def _can_merge(left: AssemblyRange, right: AssemblyRange) -> bool:
        return (
            left.kind == right.kind
            and left.selected == right.selected
            and left.sources == right.sources
            and left.logical_end_offset == right.logical_byte_offset
        )


class AssemblyView(AlignedStream):
    def __init__(self, plan: AssemblyPlan):
        super().__init__(plan.volume_size, plan.sector_size)
        self.plan = plan
        self._range_starts = [range_.start_sector for range_ in plan.ranges]
        self._fragments = {fragment.evidence_id: fragment for fragment in plan.fragments}

    def source_runs(self, offset: int, length: int) -> list[SourceRun]:
        self._validate_range(offset, length)
        if length == 0:
            return []

        runs: list[SourceRun] = []
        current = offset
        end = offset + length
        while current < end:
            range_ = self._range_at(current)
            run_end = min(end, range_.logical_end_offset)
            run_length = run_end - current
            fragment = range_.selected
            if (
                runs
                and runs[-1].fragment_id == fragment.evidence_id
                and runs[-1].logical_offset + runs[-1].length == current
            ):
                previous = runs.pop()
                runs.append(
                    SourceRun(
                        previous.fragment_id,
                        previous.volume_id,
                        previous.logical_offset,
                        previous.source_offset,
                        previous.length + run_length,
                        previous.snapshot_time,
                    )
                )
            else:
                source_offset = fragment.source_offset + (current - fragment.logical_byte_offset)
                runs.append(
                    SourceRun(
                        fragment.evidence_id,
                        fragment.volume_id,
                        current,
                        source_offset,
                        run_length,
                        fragment.snapshot_time,
                    )
                )
            current = run_end
        return runs

    def provenance(self, offset: int) -> SourceRun:
        return self.source_runs(offset, 1)[0]

    def _read(self, offset: int, length: int) -> bytes:
        self._validate_range(offset, length)
        result = []
        for run in self.source_runs(offset, length):
            fragment = self._fragments[run.fragment_id]
            result.append(fragment.read(run.logical_offset, run.length))
        return b"".join(result)

    def _validate_range(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0:
            raise ValueError("offset and length must not be negative")
        if offset + length > self.size:
            raise ValueError("requested range extends beyond the planned volume")

        end = offset + length
        position = offset
        while position < end:
            range_ = self._range_at(position)
            if range_.kind == RangeKind.GAP:
                missing_end = min(end, range_.logical_end_offset)
                raise MissingEvidenceError(
                    f"no evidence for logical bytes {position}..{missing_end - 1} in volume {self.plan.volume_id}",
                    position,
                    missing_end - position,
                )
            if range_.kind == RangeKind.CONFLICT:
                conflict_end = min(end, range_.logical_end_offset)
                fragment_ids = ", ".join(fragment.evidence_id for fragment in range_.sources)
                raise AssemblyConflictError(
                    f"conflicting evidence for logical bytes {position}..{conflict_end - 1} from {fragment_ids}",
                    position,
                    conflict_end - position,
                )
            position = min(end, range_.logical_end_offset)

    def _range_at(self, offset: int) -> AssemblyRange:
        if offset < 0 or offset >= self.plan.volume_size:
            raise ValueError("offset is outside the planned volume")
        sector = offset // self.plan.sector_size
        index = bisect.bisect_right(self._range_starts, sector) - 1
        return self.plan.ranges[index]

"""Stable logical sampling and page-level evidence for bbolt databases.

Quarterly sampling of bbolt databases used to select keys through their
physical bucket/page numbers. After a compaction (or a bbolt compact rewrite)
the exact same logical key/value pairs are stored on different pages, so a
page-number based sample silently changes the sampled population.

This module implements layout-independent logical forensic sampling:

1. Every reachable key/value pair is enumerated through the bbolt B+tree,
   recursing into nested buckets, and sorted by its fully-qualified logical
   key (the byte join of bucket path and key with a slash separator).
2. An optional byte key range filters that canonical logical ordering.
3. A fixed seed produces a deterministic quota sample of sample_size keys.
   Two strategies are available:

   - seeded_sample (default): random.Random(seed).sample over the sorted
     in-range population. Identical logical populations yield the same
     selection regardless of physical page layout.
   - hash_priority: every key receives sha256(seed || NUL || key) and the
     smallest hashes are selected. The choice is a pure function of the seed
     and key, so it is independent of traversal order and population size.

Every selected record retains its physical provenance: base page id and file
offset, page flags/count/overflow, SHA-256 of the complete page span, leaf
element index, exact key/value offsets and the branch-page chain traversed.
A separate PageCoverage inventory hashes and classifies every base page of
the file. SamplingReport.write_bundle persists samples.json and
page_coverage.json as independent evidence artifacts plus a hash-pinned
manifest.json.

References:
    - https://github.com/etcd-io/bbolt/blob/main/internal/common/page.go
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from dissect.database.bbolt.bbolt import Bbolt

if TYPE_CHECKING:
    from typing import Any, BinaryIO

SCHEMA_VERSION = "dissect.bbolt.stable-bbolt-sampling/v1"

PAGE_HEADER = struct.Struct("<QHHL")  # pgid, flags, count, overflow
LEAF_ELEMENT = struct.Struct("<IIII")  # flags, pos, ksize, vsize
BRANCH_ELEMENT = struct.Struct("<IIQ")  # pos, ksize, child pgid
IN_BUCKET_HEADER = struct.Struct("<QQ")  # bucket root pgid, sequence

FLAG_BRANCH = 0x01
FLAG_LEAF = 0x02
FLAG_META = 0x04
FLAG_FREELIST = 0x10
FLAG_BUCKET_LEAF = 0x01

SamplingMethod = Literal["seeded_sample", "hash_priority"]
KeyBound = bytes | str | None


class StableSamplingError(ValueError):
    """Raised when stable sampling cannot be performed or validated."""


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _utf8_display(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def _bound_to_bytes(bound: KeyBound) -> bytes | None:
    if bound is None:
        return None
    if isinstance(bound, str):
        return bound.encode("utf-8")
    return bytes(bound)


def _flag_names(flags: int) -> list[str]:
    names: list[str] = []
    if flags & FLAG_BRANCH:
        names.append("branch")
    if flags & FLAG_LEAF:
        names.append("leaf")
    if flags & FLAG_META:
        names.append("meta")
    if flags & FLAG_FREELIST:
        names.append("freelist")
    return names or ["unknown"]


def _role_for_flags(flags: int) -> str:
    if flags == FLAG_META:
        return "meta"
    if flags == FLAG_FREELIST:
        return "freelist"
    if flags == FLAG_BRANCH:
        return "branch"
    if flags == FLAG_LEAF:
        return "leaf"
    return "unknown"


def _read_exact(fh: BinaryIO, offset: int, size: int) -> bytes:
    """Read exactly size bytes at offset, filling short reads."""
    fh.seek(offset)
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = fh.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def open_bbolt(source: Bbolt | str | Path | BinaryIO) -> Bbolt:
    """Return a Bbolt instance for the given path or file-like source."""
    if isinstance(source, Bbolt):
        return source
    if isinstance(source, str):
        source = Path(source)
    return Bbolt(source)


@dataclass(frozen=True)
class BranchStep:
    """One branch page on the B+tree path to a sampled leaf page."""

    pgid: int
    key_b64: str
    key: str

    def to_dict(self) -> dict[str, Any]:
        return {"pgid": self.pgid, "key_b64": self.key_b64, "key": self.key}


@dataclass(frozen=True)
class PhysicalLocation:
    """Exact physical provenance of one logical key/value pair."""

    pgid: int
    offset: int
    page_size: int
    page_flags: int
    page_flag_names: tuple[str, ...]
    page_count: int
    page_overflow: int
    page_span_pages: int
    page_sha256: str
    element_index: int
    element_offset: int
    key_offset: int
    value_offset: int
    key_size: int
    value_size: int
    branch_chain: tuple[BranchStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "pgid": self.pgid,
            "offset": self.offset,
            "page_size": self.page_size,
            "page_flags": self.page_flags,
            "page_flag_names": list(self.page_flag_names),
            "page_count": self.page_count,
            "page_overflow": self.page_overflow,
            "page_span_pages": self.page_span_pages,
            "page_sha256": self.page_sha256,
            "element_index": self.element_index,
            "element_offset": self.element_offset,
            "key_offset": self.key_offset,
            "value_offset": self.value_offset,
            "key_size": self.key_size,
            "value_size": self.value_size,
            "branch_chain": [step.to_dict() for step in self.branch_chain],
        }


@dataclass
class PageRecord:
    """Inventory record for one base page, including its overflow span."""

    pgid: int
    offset: int
    page_size: int
    span_pages: int
    flags: int
    flag_names: list[str]
    count: int
    overflow: int
    sha256: str
    role: str
    reachable: bool = False
    bucket_path_b64: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pgid": self.pgid,
            "offset": self.offset,
            "page_size": self.page_size,
            "span_pages": self.span_pages,
            "flags": self.flags,
            "flag_names": self.flag_names,
            "count": self.count,
            "overflow": self.overflow,
            "sha256": self.sha256,
            "role": self.role,
            "reachable": self.reachable,
            "bucket_path_b64": self.bucket_path_b64,
        }


@dataclass
class PageCoverage:
    """Independent page-level coverage evidence for a bbolt file."""

    page_size: int
    file_size: int
    page_slots: int
    pages: list[PageRecord]

    @property
    def total_base_pages(self) -> int:
        return len(self.pages)

    @property
    def reachable_pages(self) -> int:
        return sum(1 for page in self.pages if page.reachable)

    @property
    def unreachable_pages(self) -> int:
        return self.total_base_pages - self.reachable_pages

    @property
    def reachability_ratio(self) -> float:
        return self.reachable_pages / self.total_base_pages if self.pages else 0.0

    def summary(self) -> dict[str, Any]:
        pages_by_role: dict[str, int] = {}
        for page in self.pages:
            pages_by_role[page.role] = pages_by_role.get(page.role, 0) + 1
        return {
            "page_size": self.page_size,
            "file_size": self.file_size,
            "page_slots": self.page_slots,
            "total_base_pages": self.total_base_pages,
            "reachable_pages": self.reachable_pages,
            "unreachable_pages": self.unreachable_pages,
            "reachability_ratio": round(self.reachability_ratio, 6),
            "pages_by_role": pages_by_role,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "artifact": "page_coverage",
            **self.summary(),
            "pages": [page.to_dict() for page in self.pages],
        }

    def write_json(self, path: Path | str) -> Path:
        """Write the coverage inventory as standalone JSON evidence."""
        output = Path(path)
        output.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return output


@dataclass(frozen=True)
class LogicalEntry:
    """One enumerated logical key/value pair with its physical location."""

    bucket_path: tuple[bytes, ...]
    key: bytes
    value: bytes
    full_key: bytes
    location: PhysicalLocation


@dataclass(frozen=True)
class SamplingParameters:
    """The fixed sampling plan: seed, quota, key range and strategy."""

    seed: int | str
    sample_size: int
    method: SamplingMethod = "seeded_sample"
    key_start: bytes | None = None
    key_end: bytes | None = None
    start_inclusive: bool = True
    end_inclusive: bool = True

    def __post_init__(self) -> None:
        if self.sample_size < 0:
            raise StableSamplingError("sample_size must be non-negative")
        if self.method not in ("seeded_sample", "hash_priority"):
            raise StableSamplingError(f"unknown sampling method: {self.method!r}")
        if self.key_start is not None and self.key_end is not None and self.key_start > self.key_end:
            raise StableSamplingError("key_range start bound is greater than end bound")

    @property
    def seed_material(self) -> bytes:
        if isinstance(self.seed, int):
            return str(self.seed).encode("utf-8")
        return self.seed.encode("utf-8")

    def key_range_dict(self) -> dict[str, Any]:
        return {
            "ordering": "byte order of slash-joined bucket path and key",
            "start_b64": _b64encode(self.key_start) if self.key_start is not None else None,
            "end_b64": _b64encode(self.key_end) if self.key_end is not None else None,
            "start_inclusive": self.start_inclusive,
            "end_inclusive": self.end_inclusive,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "seed_type": type(self.seed).__name__,
            "sample_size": self.sample_size,
            "method": self.method,
            "key_range": self.key_range_dict(),
        }


@dataclass(frozen=True)
class SampleRecord:
    """One selected key with its logical identity and physical provenance."""

    ordinal: int
    population_index: int
    full_key: bytes
    bucket_path: tuple[bytes, ...]
    key: bytes
    value_size: int
    value_sha256: str
    value: bytes | None
    score: str | None
    location: PhysicalLocation

    def to_dict(self, *, include_values: bool = True) -> dict[str, Any]:
        record: dict[str, Any] = {
            "ordinal": self.ordinal,
            "population_index": self.population_index,
            "full_key_b64": _b64encode(self.full_key),
            "full_key": _utf8_display(self.full_key),
            "bucket_path_b64": [_b64encode(part) for part in self.bucket_path],
            "bucket_path": [_utf8_display(part) for part in self.bucket_path],
            "key_b64": _b64encode(self.key),
            "key_sha256": _sha256_hex(self.key),
            "value_sha256": self.value_sha256,
            "value_size": self.value_size,
            "selection_score": self.score,
            "provenance": self.location.to_dict(),
        }
        if include_values and self.value is not None:
            record["value_b64"] = _b64encode(self.value)
        return record


@dataclass(frozen=True)
class BundlePaths:
    """Paths of the artifacts written by SamplingReport.write_bundle."""

    samples: Path
    coverage: Path
    manifest: Path


@dataclass
class SamplingReport:
    """Complete result of one stable sampling run."""

    db_label: str | None
    db_path: str | None
    db_sha256: str | None
    page_size: int
    version: int
    magic: int
    root_pgid: int
    parameters: SamplingParameters
    total_entries: int
    in_range_entries: int
    samples: list[SampleRecord]
    coverage: PageCoverage
    generated_at: str = field(default_factory=_now_iso)
    schema: str = SCHEMA_VERSION

    def database_dict(self) -> dict[str, Any]:
        return {
            "label": self.db_label,
            "path": self.db_path,
            "sha256": self.db_sha256,
            "version": self.version,
            "magic": f"0x{self.magic:08x}",
            "page_size": self.page_size,
            "root_pgid": self.root_pgid,
        }

    def samples_dict(self, *, include_values: bool = True) -> list[dict[str, Any]]:
        return [sample.to_dict(include_values=include_values) for sample in self.samples]

    def to_dict(self, *, include_values: bool = True) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "generated_at": self.generated_at,
            "database": self.database_dict(),
            "parameters": self.parameters.to_dict(),
            "population": {
                "total_logical_entries": self.total_entries,
                "in_range_entries": self.in_range_entries,
                "selected": len(self.samples),
            },
            "samples": self.samples_dict(include_values=include_values),
            "page_coverage": self.coverage.to_dict(),
        }

    def write_bundle(self, out_dir: Path | str, *, include_values: bool = True) -> BundlePaths:
        """Write samples.json, page_coverage.json and manifest.json.

        The coverage inventory is a standalone evidence file; the manifest
        pins the SHA-256 of both evidence artifacts.
        """
        output = Path(out_dir)
        output.mkdir(parents=True, exist_ok=True)

        samples_path = output / "samples.json"
        coverage_path = output / "page_coverage.json"
        manifest_path = output / "manifest.json"

        samples_payload = {
            "schema": self.schema,
            "artifact": "samples",
            "generated_at": self.generated_at,
            "database": self.database_dict(),
            "parameters": self.parameters.to_dict(),
            "population": {
                "total_logical_entries": self.total_entries,
                "in_range_entries": self.in_range_entries,
                "selected": len(self.samples),
            },
            "samples": self.samples_dict(include_values=include_values),
        }
        samples_path.write_text(json.dumps(samples_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        coverage_path.write_text(
            json.dumps(self.coverage.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

        manifest_payload = {
            "schema": self.schema,
            "artifact": "bundle_manifest",
            "generated_at": self.generated_at,
            "database": self.database_dict(),
            "parameters": self.parameters.to_dict(),
            "population": {
                "total_logical_entries": self.total_entries,
                "in_range_entries": self.in_range_entries,
                "selected": len(self.samples),
            },
            "sample_keys_b64": [_b64encode(sample.full_key) for sample in self.samples],
            "artifacts": {
                "samples.json": {
                    "sha256": _hash_file(samples_path),
                    "bytes": samples_path.stat().st_size,
                },
                "page_coverage.json": {
                    "sha256": _hash_file(coverage_path),
                    "bytes": coverage_path.stat().st_size,
                },
            },
        }
        manifest_path.write_text(json.dumps(manifest_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return BundlePaths(samples_path, coverage_path, manifest_path)


@dataclass
class CrossCheckResult:
    """Result of re-checking two logically identical, physically different DBs."""

    label_a: str
    label_b: str
    parameters: SamplingParameters
    report_a: SamplingReport
    report_b: SamplingReport
    comparison: list[dict[str, Any]]

    @property
    def keys_a(self) -> list[bytes]:
        return [sample.full_key for sample in self.report_a.samples]

    @property
    def keys_b(self) -> list[bytes]:
        return [sample.full_key for sample in self.report_b.samples]

    @property
    def same_key_set(self) -> bool:
        return set(self.keys_a) == set(self.keys_b)

    @property
    def same_ordered_keys(self) -> bool:
        return self.keys_a == self.keys_b

    @property
    def provenance_distinct(self) -> bool:
        return bool(self.comparison) and all(not item["same_page_sha256"] for item in self.comparison)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "artifact": "cross_check",
            "labels": {"a": self.label_a, "b": self.label_b},
            "parameters": self.parameters.to_dict(),
            "same_key_set": self.same_key_set,
            "same_ordered_keys": self.same_ordered_keys,
            "provenance_distinct": self.provenance_distinct,
            "keys_a_b64": [_b64encode(key) for key in self.keys_a],
            "keys_b_b64": [_b64encode(key) for key in self.keys_b],
            "coverage_summary_a": self.report_a.coverage.summary(),
            "coverage_summary_b": self.report_b.coverage.summary(),
            "comparison": self.comparison,
        }

    def write_bundle(self, out_dir: Path | str) -> Path:
        """Write both evidence bundles and the cross_check.json report."""
        output = Path(out_dir)
        self.report_a.write_bundle(output / "a")
        self.report_b.write_bundle(output / "b")
        cross_check_path = output / "cross_check.json"
        cross_check_path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return cross_check_path


@dataclass
class LogicalView:
    """All logical entries of a database plus its page coverage inventory."""

    entries: list[LogicalEntry]
    coverage: PageCoverage
    file_size: int


def _build_coverage(db: Bbolt) -> PageCoverage:
    """Inventory every base page slot of the file with a hash and role."""
    fh = db.fh
    page_size = db.page_size
    fh.seek(0, 2)
    file_size = fh.tell()

    records: list[PageRecord] = []
    pgid = 0
    while pgid * page_size < file_size:
        offset = pgid * page_size
        header = _read_exact(fh, offset, PAGE_HEADER.size)
        if len(header) < PAGE_HEADER.size:
            break
        _page_id, flags, count, overflow = PAGE_HEADER.unpack(header)
        span_pages = int(overflow) + 1
        span_size = min(span_pages * page_size, file_size - offset)
        image = _read_exact(fh, offset, span_size)
        records.append(
            PageRecord(
                pgid=pgid,
                offset=offset,
                page_size=page_size,
                span_pages=span_pages,
                flags=flags,
                flag_names=_flag_names(flags),
                count=count,
                overflow=overflow,
                sha256=_sha256_hex(image),
                role=_role_for_flags(flags),
            )
        )
        pgid += span_pages

    return PageCoverage(
        page_size=page_size,
        file_size=file_size,
        page_slots=file_size // page_size,
        pages=records,
    )


def _walk_tree(
    db: Bbolt,
    records_by_pgid: dict[int, PageRecord],
    page_pgid: int,
    bucket_path: tuple[bytes, ...],
    chain: tuple[BranchStep, ...],
    entries: list[LogicalEntry],
) -> None:
    record = records_by_pgid.get(page_pgid)
    if record is None:
        raise StableSamplingError(f"bbolt tree references missing page pgid={page_pgid}")

    record.reachable = True
    if bucket_path and not record.bucket_path_b64:
        record.bucket_path_b64 = [_b64encode(part) for part in bucket_path]

    image = _read_exact(db.fh, record.offset, record.span_pages * record.page_size)

    if record.flags == FLAG_LEAF:
        for index in range(record.count):
            element_rel = 16 + index * LEAF_ELEMENT.size
            flags, pos, ksize, vsize = LEAF_ELEMENT.unpack_from(image, element_rel)
            key_rel = element_rel + pos
            key = bytes(image[key_rel : key_rel + ksize])
            value_rel = key_rel + ksize
            value = bytes(image[value_rel : value_rel + vsize])

            location = PhysicalLocation(
                pgid=record.pgid,
                offset=record.offset,
                page_size=record.page_size,
                page_flags=record.flags,
                page_flag_names=tuple(record.flag_names),
                page_count=record.count,
                page_overflow=record.overflow,
                page_span_pages=record.span_pages,
                page_sha256=record.sha256,
                element_index=index,
                element_offset=record.offset + element_rel,
                key_offset=record.offset + key_rel,
                value_offset=record.offset + value_rel,
                key_size=ksize,
                value_size=vsize,
                branch_chain=chain,
            )

            if flags & FLAG_BUCKET_LEAF:
                if len(value) < IN_BUCKET_HEADER.size:
                    raise StableSamplingError(f"bucket leaf at pgid={record.pgid} index={index} has truncated InBucket")
                child_root = IN_BUCKET_HEADER.unpack(value[: IN_BUCKET_HEADER.size])[0]
                _walk_tree(
                    db,
                    records_by_pgid,
                    child_root,
                    (*bucket_path, key),
                    (),
                    entries,
                )
            else:
                full_key = b"/".join((*bucket_path, key))
                entries.append(
                    LogicalEntry(
                        bucket_path=bucket_path,
                        key=key,
                        value=value,
                        full_key=full_key,
                        location=location,
                    )
                )

    elif record.flags == FLAG_BRANCH:
        for index in range(record.count):
            element_rel = 16 + index * BRANCH_ELEMENT.size
            pos, ksize, child_pgid = BRANCH_ELEMENT.unpack_from(image, element_rel)
            key_rel = element_rel + pos
            key = bytes(image[key_rel : key_rel + ksize])
            step = BranchStep(
                pgid=child_pgid,
                key_b64=_b64encode(key),
                key=_utf8_display(key),
            )
            _walk_tree(
                db,
                records_by_pgid,
                child_pgid,
                bucket_path,
                (*chain, step),
                entries,
            )
    else:
        raise StableSamplingError(f"unexpected page flag 0x{record.flags:x} at pgid={page_pgid} during tree walk")


def collect_logical_view(source: Bbolt | str | Path | BinaryIO) -> LogicalView:
    """Enumerate all logical entries and build the page coverage inventory.

    Entries are returned in canonical full_key byte order. The coverage
    inventory contains every base page of the file, whether or not it is part
    of the live B+tree.
    """
    db = open_bbolt(source)
    coverage = _build_coverage(db)
    records_by_pgid = {record.pgid: record for record in coverage.pages}

    entries: list[LogicalEntry] = []
    root_pgid = db.meta.root.root
    _walk_tree(db, records_by_pgid, root_pgid, (), (), entries)
    entries.sort(key=lambda entry: entry.full_key)

    active_meta = records_by_pgid.get(0)
    if active_meta is not None and active_meta.role == "meta":
        active_meta.reachable = True

    return LogicalView(entries=entries, coverage=coverage, file_size=coverage.file_size)


def _within_range(full_key: bytes, parameters: SamplingParameters) -> bool:
    if parameters.key_start is not None:
        if parameters.start_inclusive:
            if full_key < parameters.key_start:
                return False
        elif full_key <= parameters.key_start:
            return False
    if parameters.key_end is not None:
        if parameters.end_inclusive:
            if full_key > parameters.key_end:
                return False
        elif full_key >= parameters.key_end:
            return False
    return True


def _resolve_parameters(
    *,
    seed: int | str,
    sample_size: int,
    method: SamplingMethod,
    key_range: tuple[KeyBound, KeyBound] | None,
    parameters: SamplingParameters | None,
) -> SamplingParameters:
    if parameters is not None:
        return parameters
    start, end = key_range if key_range is not None else (None, None)
    return SamplingParameters(
        seed=seed,
        sample_size=sample_size,
        method=method,
        key_start=_bound_to_bytes(start),
        key_end=_bound_to_bytes(end),
    )


def _database_sha256(db: Bbolt, hash_db: bool) -> str | None:
    if not hash_db:
        return None
    if db.path is not None and Path(db.path).is_file():
        return _hash_file(Path(db.path))
    try:
        current = db.fh.tell()
        db.fh.seek(0)
        digest = hashlib.sha256()
        while True:
            chunk = db.fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        db.fh.seek(current)
        return digest.hexdigest()
    except (OSError, ValueError):
        return None


def sample_database(
    source: Bbolt | str | Path | BinaryIO,
    *,
    seed: int | str = 0,
    sample_size: int = 0,
    key_range: tuple[KeyBound, KeyBound] | None = None,
    method: SamplingMethod = "seeded_sample",
    include_values: bool = True,
    hash_db: bool = True,
    label: str | None = None,
    parameters: SamplingParameters | None = None,
    generated_at: str | None = None,
) -> SamplingReport:
    """Run a deterministic stable logical sample over a bbolt database.

    Args:
        source: A Bbolt instance, filesystem path or binary file.
        seed: Fixed PRNG seed (integer or string) for seeded_sample and the
            hash salt for hash_priority.
        sample_size: Total number of samples to draw (the sampling quota).
        key_range: Optional (start, end) bounds over the canonical slash
            joined logical key. Strings are UTF-8 encoded; bytes are used
            as-is. Both bounds are inclusive by default.
        method: seeded_sample (fixed-seed random.sample) or hash_priority
            (seeded SHA-256 top-k).
        include_values: Embed sampled value bytes as base64 in samples.json;
            value hashes and sizes are always recorded.
        hash_db: Compute a SHA-256 of the whole database file as fingerprint.
        label: Human-readable database label used in the evidence bundle.
        parameters: A pre-built SamplingParameters plan; when given it
            overrides seed/sample_size/key_range/method.
        generated_at: Override the evidence timestamp (mainly for tests).

    Returns:
        A SamplingReport with selected samples, provenance and the independent
        page coverage inventory.

    Raises:
        StableSamplingError: If the quota exceeds the in-range population or
            the database structure cannot be walked.
    """
    db = open_bbolt(source)
    plan = _resolve_parameters(
        seed=seed,
        sample_size=sample_size,
        method=method,
        key_range=key_range,
        parameters=parameters,
    )
    view = collect_logical_view(db)

    population = [entry for entry in view.entries if _within_range(entry.full_key, plan)]
    if plan.sample_size > len(population):
        raise StableSamplingError(
            f"sample_size={plan.sample_size} exceeds {len(population)} keys in the key range "
            f"({len(view.entries)} logical entries total)"
        )

    chosen: list[tuple[int, str | None]] = []
    if plan.method == "seeded_sample":
        rng = random.Random(plan.seed)
        chosen = [(index, None) for index in rng.sample(range(len(population)), plan.sample_size)]
    else:
        scored: list[tuple[str, int]] = []
        for index, entry in enumerate(population):
            score = _sha256_hex(plan.seed_material + b"\x00" + entry.full_key)
            scored.append((score, index))
        scored.sort(key=lambda item: (item[0], population[item[1]].full_key))
        chosen = [(index, score) for score, index in scored[: plan.sample_size]]

    samples = [
        SampleRecord(
            ordinal=ordinal,
            population_index=population_index,
            full_key=population[population_index].full_key,
            bucket_path=population[population_index].bucket_path,
            key=population[population_index].key,
            value_size=len(population[population_index].value),
            value_sha256=_sha256_hex(population[population_index].value),
            value=population[population_index].value if include_values else None,
            score=score,
            location=population[population_index].location,
        )
        for ordinal, (population_index, score) in enumerate(chosen, start=1)
    ]

    db_path = str(db.path) if db.path is not None else None
    if label is None and db_path is not None:
        label = Path(db_path).name

    return SamplingReport(
        db_label=label,
        db_path=db_path,
        db_sha256=_database_sha256(db, hash_db),
        page_size=db.page_size,
        version=db.version,
        magic=db.meta.magic,
        root_pgid=db.meta.root.root,
        parameters=plan,
        total_entries=len(view.entries),
        in_range_entries=len(population),
        samples=samples,
        coverage=view.coverage,
        generated_at=generated_at or _now_iso(),
    )


def cross_check_layouts(
    source_a: Bbolt | str | Path | BinaryIO,
    source_b: Bbolt | str | Path | BinaryIO,
    *,
    label_a: str | None = None,
    label_b: str | None = None,
    out_dir: Path | str | None = None,
    **kwargs: Any,
) -> CrossCheckResult:
    """Sample two logically identical but physically different bbolt DBs.

    The same fixed plan is applied to both databases. The returned
    CrossCheckResult verifies that the same ordered key group is selected
    while each sample keeps its own physical provenance. When out_dir is given,
    both evidence bundles and cross_check.json are written under it.
    """
    report_a = sample_database(source_a, label=label_a, **kwargs)
    report_b = sample_database(source_b, label=label_b, **kwargs)

    if label_a is None:
        label_a = report_a.db_label or "database-a"
    if label_b is None:
        label_b = report_b.db_label or "database-b"

    samples_b = {sample.full_key: sample for sample in report_b.samples}
    comparison: list[dict[str, Any]] = []
    for sample_a in report_a.samples:
        sample_b = samples_b.get(sample_a.full_key)
        location_a = sample_a.location.to_dict()
        location_b = sample_b.location.to_dict() if sample_b is not None else None
        comparison.append(
            {
                "ordinal": sample_a.ordinal,
                "full_key_b64": _b64encode(sample_a.full_key),
                "full_key": _utf8_display(sample_a.full_key),
                "matched_in_b": sample_b is not None,
                "location_a": location_a,
                "location_b": location_b,
                "same_pgid": location_b is not None and location_a["pgid"] == location_b["pgid"],
                "same_offset": location_b is not None and location_a["offset"] == location_b["offset"],
                "same_page_sha256": (location_b is not None and location_a["page_sha256"] == location_b["page_sha256"]),
                "same_element_index": (
                    location_b is not None and location_a["element_index"] == location_b["element_index"]
                ),
            }
        )

    result = CrossCheckResult(
        label_a=label_a,
        label_b=label_b,
        parameters=report_a.parameters,
        report_a=report_a,
        report_b=report_b,
        comparison=comparison,
    )
    if out_dir is not None:
        result.write_bundle(out_dir)
    return result


# Convenience aliases matching the feature vocabulary.
sample_bbolt = sample_database
stable_sample = sample_database

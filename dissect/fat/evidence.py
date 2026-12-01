from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.fat.exfat import ExFAT
from dissect.fat.fat import FATFS

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping, Sequence


DIGEST_ALGORITHM = "sha256"
EMPTY_FILE_DIGEST = hashlib.sha256(b"").hexdigest()


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _stream_digest(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    stream.seek(0)
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def _canonical_digest(value: Any) -> str:
    return _sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


@dataclass(frozen=True)
class PathEvidence:
    path: str
    is_directory: bool
    size: int
    content_digest: str | None = None
    metadata_digest: str = ""
    runs: tuple[tuple[int, int], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "is_directory": self.is_directory,
            "size": self.size,
            "content_digest": self.content_digest,
            "metadata_digest": self.metadata_digest,
            "runs": [list(run) for run in self.runs],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> PathEvidence:
        return cls(
            path=str(value["path"]),
            is_directory=bool(value["is_directory"]),
            size=int(value["size"]),
            content_digest=value.get("content_digest"),
            metadata_digest=str(value["metadata_digest"]),
            runs=tuple((int(start), int(length)) for start, length in value["runs"]),
        )


@dataclass(frozen=True)
class BootEvidence:
    raw_digest: str
    normalized_digest: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "raw_digest": self.raw_digest,
            "normalized_digest": self.normalized_digest,
            "size": self.size,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> BootEvidence:
        return cls(
            raw_digest=str(value["raw_digest"]),
            normalized_digest=str(value["normalized_digest"]),
            size=int(value["size"]),
        )


@dataclass(frozen=True)
class CloneCredential:
    filesystem: str
    volume_serial: int
    volume_labels: Mapping[str, str]
    boot: BootEvidence
    geometry: Mapping[str, int]
    path_index: Mapping[str, PathEvidence]
    path_index_digest: str
    digest_algorithm: str = DIGEST_ALGORITHM

    def __post_init__(self) -> None:
        object.__setattr__(self, "volume_labels", MappingProxyType(dict(self.volume_labels)))
        object.__setattr__(self, "geometry", MappingProxyType(dict(self.geometry)))
        object.__setattr__(self, "path_index", MappingProxyType(dict(self.path_index)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "filesystem": self.filesystem,
            "volume_serial": self.volume_serial,
            "volume_labels": dict(self.volume_labels),
            "boot": self.boot.to_dict(),
            "geometry": dict(self.geometry),
            "path_index": {path: evidence.to_dict() for path, evidence in self.path_index.items()},
            "path_index_digest": self.path_index_digest,
            "digest_algorithm": self.digest_algorithm,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> CloneCredential:
        path_index = {
            str(path): PathEvidence.from_dict(evidence)
            for path, evidence in value["path_index"].items()
        }
        return cls(
            filesystem=str(value["filesystem"]),
            volume_serial=int(value["volume_serial"]),
            volume_labels={str(key): str(label) for key, label in value["volume_labels"].items()},
            boot=BootEvidence.from_dict(value["boot"]),
            geometry={str(key): int(item) for key, item in value["geometry"].items()},
            path_index=path_index,
            path_index_digest=str(value["path_index_digest"]),
            digest_algorithm=str(value.get("digest_algorithm", DIGEST_ALGORITHM)),
        )


@dataclass(frozen=True)
class CaptureReport:
    credential: CloneCredential

    def to_dict(self) -> dict[str, Any]:
        return {"credential": self.credential.to_dict()}


@dataclass(frozen=True)
class VerificationResult:
    matched: bool
    allowed_changes: tuple[str, ...]
    mismatches: tuple[str, ...]
    credential: CloneCredential
    observed: CloneCredential

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "allowed_changes": list(self.allowed_changes),
            "mismatches": list(self.mismatches),
            "credential": self.credential.to_dict(),
            "observed": self.observed.to_dict(),
        }


class CloneReviewService:
    def capture(self, filesystem: FATFS | ExFAT) -> CaptureReport:
        if isinstance(filesystem, FATFS):
            credential = _capture_fat(filesystem)
        else:
            credential = _capture_exfat(filesystem)
        return CaptureReport(credential=credential)

    def verify(
        self,
        credential: CloneCredential | Mapping[str, Any],
        filesystem: FATFS | ExFAT,
    ) -> VerificationResult:
        expected = credential if isinstance(credential, CloneCredential) else CloneCredential.from_dict(credential)
        observed = self.capture(filesystem).credential
        return compare_credentials(expected, observed)


def compare_credentials(expected: CloneCredential, observed: CloneCredential) -> VerificationResult:
    mismatches: list[str] = []
    allowed_changes: list[str] = []

    if expected.filesystem != observed.filesystem:
        mismatches.append("filesystem")
    if expected.volume_serial != observed.volume_serial:
        mismatches.append("volume_serial")
    if expected.volume_labels != observed.volume_labels:
        allowed_changes.append("volume_labels")
    if expected.boot.normalized_digest != observed.boot.normalized_digest:
        mismatches.append("boot.normalized_digest")
    if expected.geometry != observed.geometry:
        mismatches.append("geometry")
    if expected.path_index_digest != observed.path_index_digest:
        mismatches.append("path_index_digest")
    if expected.path_index != observed.path_index:
        mismatches.append("path_index")
    if expected.digest_algorithm != observed.digest_algorithm:
        mismatches.append("digest_algorithm")

    return VerificationResult(
        matched=not mismatches,
        allowed_changes=tuple(allowed_changes),
        mismatches=tuple(mismatches),
        credential=expected,
        observed=observed,
    )


def _path_index_digest(path_index: Mapping[str, PathEvidence]) -> str:
    return _canonical_digest({path: evidence.to_dict() for path, evidence in sorted(path_index.items())})


def _capture_fat(filesystem: FATFS) -> CloneCredential:
    path_index = {evidence.path: evidence for evidence in _fat_path_evidence(filesystem)}
    boot = _fat_boot_evidence(filesystem)
    root_label = _fat_root_volume_label(filesystem)
    labels = {"boot_record": filesystem.volume_label}
    if root_label is not None:
        labels["root_directory"] = root_label

    return CloneCredential(
        filesystem=filesystem.type.name,
        volume_serial=filesystem.volume_serial,
        volume_labels=labels,
        boot=boot,
        geometry={
            "bytes_per_sector": filesystem.sector_size,
            "bytes_per_cluster": filesystem.cluster_size,
            "total_sectors": filesystem.total_sectors,
            "first_data_sector": filesystem.first_data_sector,
        },
        path_index=path_index,
        path_index_digest=_path_index_digest(path_index),
    )


def _fat_boot_evidence(filesystem: FATFS) -> BootEvidence:
    filesystem.fh.seek(0)
    boot = filesystem.fh.read(512)
    normalized = bytearray(boot)
    serial_offset = 39 if filesystem.type.name != "FAT32" else 67
    normalized[serial_offset : serial_offset + 4] = b"\x00" * 4
    label_offset = 43 if filesystem.type.name != "FAT32" else 71
    normalized[label_offset : label_offset + 11] = b"\x20" * 11
    return BootEvidence(raw_digest=_sha256(boot), normalized_digest=_sha256(normalized), size=len(boot))


def _fat_root_volume_label(filesystem: FATFS) -> str | None:
    for entry in filesystem.root.iterdir():
        if entry.is_volume_id():
            return entry.name
    return None


def _fat_path_evidence(filesystem: FATFS) -> Iterator[PathEvidence]:
    stack = list(filesystem.root.iterdir())
    while stack:
        entry = stack.pop()
        if entry.is_volume_id() or (entry.is_directory() and entry.name in (".", "..")):
            continue

        runs = tuple(entry.dataruns()) if entry.is_directory() or entry.cluster != 0 else ()
        content_digest = None
        if not entry.is_directory():
            content_digest = _stream_digest(entry.open()) if entry.size else EMPTY_FILE_DIGEST

        evidence_runs = tuple((start + 2, length) for start, length in runs)
        metadata = {
            "name": entry.name,
            "short_name": entry.short_name,
            "attributes": entry.dirent.DIR_Attr,
            "cluster": entry.cluster,
            "size": entry.size,
            "ctime": entry.ctime.isoformat(),
            "atime": entry.atime.isoformat(),
            "mtime": entry.mtime.isoformat(),
            "runs": [list(run) for run in evidence_runs],
        }
        yield PathEvidence(
            path=entry.path,
            is_directory=entry.is_directory(),
            size=entry.size,
            content_digest=content_digest,
            metadata_digest=_canonical_digest(metadata),
            runs=evidence_runs,
        )

        if entry.is_directory():
            stack.extend(entry.iterdir())


def _capture_exfat(filesystem: ExFAT) -> CloneCredential:
    path_index = {evidence.path: evidence for evidence in _exfat_path_evidence(filesystem)}
    return CloneCredential(
        filesystem="EXFAT",
        volume_serial=filesystem.volume_serial,
        volume_labels={"root_directory": filesystem.volume_label},
        boot=_exfat_boot_evidence(filesystem),
        geometry={
            "bytes_per_sector": filesystem.sector_size,
            "bytes_per_cluster": filesystem.cluster_size,
            "cluster_count": filesystem.cluster_count,
            "root_directory_cluster": filesystem.root_dir_cluster,
            "root_directory_sector": filesystem.root_dir_sector,
        },
        path_index=path_index,
        path_index_digest=_path_index_digest(path_index),
    )


def _exfat_boot_evidence(filesystem: ExFAT) -> BootEvidence:
    filesystem.filesystem.seek(0)
    boot_size = filesystem.sector_size * 12
    boot = filesystem.filesystem.read(boot_size)
    normalized = bytearray(boot)
    normalized[0x64:0x68] = b"\x00" * 4
    normalized[0x70] = 0
    return BootEvidence(raw_digest=_sha256(boot), normalized_digest=_sha256(normalized), size=len(boot))


def _exfat_path_evidence(filesystem: ExFAT) -> Iterator[PathEvidence]:
    root = filesystem.files["/"]
    yield from _exfat_entries(filesystem, root[1], "")


def _exfat_entries(
    filesystem: ExFAT,
    entries: Mapping[str, tuple[Any, Any]],
    parent_path: str,
) -> Iterator[PathEvidence]:
    for raw_name, (file_entry, children) in entries.items():
        name = raw_name.rstrip("/")
        path = "\\".join([parent_path, name]).lstrip("\\")
        stream = file_entry.stream
        is_directory = bool(file_entry.metadata.attributes.directory)
        runlist = _exfat_runlist(filesystem, file_entry, is_directory)
        content_digest = None
        if not is_directory:
            content_digest = (
                _exfat_stream_digest(filesystem, stream, runlist)
                if stream.data_length
                else EMPTY_FILE_DIGEST
            )

        metadata = {
            "name": name,
            "attributes": {
                "read_only": bool(file_entry.metadata.attributes.read_only),
                "hidden": bool(file_entry.metadata.attributes.hidden),
                "system": bool(file_entry.metadata.attributes.system),
                "directory": is_directory,
                "archive": bool(file_entry.metadata.attributes.archive),
            },
            "cluster": stream.location,
            "size": stream.data_length,
            "create_time": file_entry.metadata.create_time,
            "modified_time": file_entry.metadata.modified_time,
            "access_time": file_entry.metadata.access_time,
            "runs": [list(run) for run in runlist],
        }
        yield PathEvidence(
            path=path,
            is_directory=is_directory,
            size=stream.data_length,
            content_digest=content_digest,
            metadata_digest=_canonical_digest(metadata),
            runs=tuple(runlist),
        )
        if is_directory and children is not None:
            yield from _exfat_entries(filesystem, children, path)


def _exfat_runlist(filesystem: ExFAT, file_entry: Any, is_directory: bool) -> list[tuple[int, int]]:
    stream = file_entry.stream
    not_fragmented = bool(stream.flags.not_fragmented)
    size = stream.data_length if is_directory else None
    return [tuple(run) for run in filesystem.runlist(stream.location, not_fragmented, size=size)]


def _exfat_stream_digest(
    filesystem: ExFAT,
    stream: Any,
    runlist: Sequence[tuple[int, int]],
) -> str:
    from dissect.util.stream import RunlistStream

    data_stream = RunlistStream(filesystem.filesystem, runlist, stream.data_length, filesystem.sector_size)
    return _stream_digest(data_stream)

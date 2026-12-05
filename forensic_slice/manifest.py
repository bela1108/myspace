"""Reliable collection manifests ("采集说明") for offline captures.

Collection-point attribution may ONLY come from:

1. a structured, offline collection manifest (this module); or
2. an explicit operator mapping on the command line / API.

Payload content, file names and overlapping timestamps are never used to
infer a collection point.  Mirror relationships are declarations in the
manifest and are only trusted after offline hash verification.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from forensic_slice.model import SCHEMA_MANIFEST


class ManifestError(ValueError):
    """Raised when a collection manifest is malformed or internally inconsistent."""


@dataclass
class SourceDecl:
    """One declared capture source in a collection manifest."""

    source_id: str
    path: str
    collection_point: Optional[str] = None
    collection_point_label: Optional[str] = None
    capture_id: Optional[str] = None
    role: str = "primary"  # primary | mirror | unknown | stitched
    mirror_of: Optional[str] = None  # capture_id of the origin capture
    origin_source_id: Optional[str] = None
    sha256: Optional[str] = None
    custody_note: Optional[str] = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def is_mirror(self) -> bool:
        return self.role == "mirror" or bool(self.mirror_of)


@dataclass
class CollectionManifest:
    """Parsed collection manifest with paths resolved relative to its file."""

    manifest_path: Path
    sources: list[SourceDecl]
    schema: str = SCHEMA_MANIFEST
    note: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def base_dir(self) -> Path:
        return self.manifest_path.resolve().parent

    def resolve_path(self, declared_path: str) -> Path:
        candidate = Path(declared_path)
        if candidate.is_absolute():
            return candidate
        return (self.base_dir / candidate).resolve()

    def by_source_id(self, source_id: str) -> Optional[SourceDecl]:
        for source in self.sources:
            if source.source_id == source_id:
                return source
        return None

    def by_capture_id(self, capture_id: str) -> Optional[SourceDecl]:
        for source in self.sources:
            if source.capture_id == capture_id and source.role != "mirror":
                return source
        for source in self.sources:
            if source.capture_id == capture_id:
                return source
        return None

    def path_index(self) -> dict[str, SourceDecl]:
        return {str(self.resolve_path(source.path)): source for source in self.sources}

    @classmethod
    def load(cls, path: str | Path) -> "CollectionManifest":
        manifest_path = Path(path).expanduser().resolve()
        if not manifest_path.is_file():
            raise ManifestError(f"collection manifest not found: {manifest_path}")
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ManifestError(f"invalid JSON manifest {manifest_path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ManifestError("manifest root must be a JSON object")

        raw_sources = raw.get("sources")
        if not isinstance(raw_sources, list) or not raw_sources:
            raise ManifestError("manifest must contain a non-empty 'sources' list")

        sources: list[SourceDecl] = []
        seen_ids: set[str] = set()
        for index, item in enumerate(raw_sources):
            if not isinstance(item, dict):
                raise ManifestError(f"sources[{index}] must be an object")
            source_id = item.get("source_id")
            declared_path = item.get("path")
            if not isinstance(source_id, str) or not source_id:
                raise ManifestError(f"sources[{index}].source_id is required")
            if source_id in seen_ids:
                raise ManifestError(f"duplicate source_id in manifest: {source_id}")
            seen_ids.add(source_id)
            if not isinstance(declared_path, str) or not declared_path:
                raise ManifestError(
                    f"sources[{index}] ({source_id}).path is required"
                )
            point = item.get("collection_point")
            if point is not None and not isinstance(point, str):
                raise ManifestError(
                    f"sources[{index}] ({source_id}).collection_point must be a string or null"
                )
            role = item.get("role", "primary")
            if role not in {"primary", "mirror", "unknown", "stitched"}:
                raise ManifestError(
                    f"sources[{index}] ({source_id}) has unsupported role {role!r}"
                )
            sources.append(
                SourceDecl(
                    source_id=source_id,
                    path=declared_path,
                    collection_point=point,
                    collection_point_label=item.get("collection_point_label"),
                    capture_id=item.get("capture_id"),
                    role=role,
                    mirror_of=item.get("mirror_of"),
                    origin_source_id=item.get("origin_source_id"),
                    sha256=item.get("sha256"),
                    custody_note=item.get("custody_note"),
                    extra={
                        key: value
                        for key, value in item.items()
                        if key
                        not in {
                            "source_id",
                            "path",
                            "collection_point",
                            "collection_point_label",
                            "capture_id",
                            "role",
                            "mirror_of",
                            "origin_source_id",
                            "sha256",
                            "custody_note",
                        }
                    },
                )
            )

        return cls(
            manifest_path=manifest_path,
            sources=sources,
            schema=str(raw.get("schema", SCHEMA_MANIFEST)),
            note=raw.get("note"),
            raw=raw,
        )


def discover_manifest(start: str | Path | None = None) -> Optional[Path]:
    """Look for ``collection_manifest.json`` in ``start`` and its parents.

    Used by the CLI when ``--manifest`` is omitted.  Returns the first match or
    ``None``.
    """
    current = Path(start or Path.cwd()).resolve()
    if current.is_file():
        current = current.parent
    for directory in (current, *current.parents):
        try:
            candidate = directory / "collection_manifest.json"
            if candidate.is_file():
                return candidate
        except OSError:
            # Restricted sandboxes may deny stat on out-of-tree parents.
            continue
    return None

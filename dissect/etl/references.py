from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from dissect.etl.exceptions import ManifestVersionConflictError, ReferenceResolutionError
from dissect.etl.manifest import ManifestInfo, parse_manifest

if TYPE_CHECKING:
    from types import ModuleType

    from dissect.etl.manifest import ManifestEvent, ManifestField


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class EventLocation:
    """The location an event was read from.

    ``buffer_index`` and ``offset`` identify the raw record in the ETL file.
    They are optional so references can also be created for events supplied by
    a caller that is not reading through :class:`~dissect.etl.etl.Buffer`.
    """

    provider_id: UUID
    event_id: int | None = None
    event_version: int | None = None
    opcode: int | str | None = None
    buffer_index: int | None = None
    offset: int | None = None
    file_offset: int | None = None
    size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": str(self.provider_id),
            "event_id": self.event_id,
            "event_version": self.event_version,
            "opcode": self.opcode,
            "buffer_index": self.buffer_index,
            "offset": self.offset,
            "file_offset": self.file_offset,
            "size": self.size,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EventLocation:
        return cls(
            provider_id=UUID(data["provider_id"]),
            event_id=data.get("event_id"),
            event_version=data.get("event_version"),
            opcode=data.get("opcode"),
            buffer_index=data.get("buffer_index"),
            offset=data.get("offset"),
            file_offset=data.get("file_offset"),
            size=data.get("size"),
        )


@dataclass(frozen=True)
class FieldKey:
    """All the information needed to find a field in one manifest version."""

    provider_id: UUID
    manifest_version: str
    manifest_digest: str
    event_id: int
    event_version: int
    field_index: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": str(self.provider_id),
            "manifest_version": self.manifest_version,
            "manifest_digest": self.manifest_digest,
            "event_id": self.event_id,
            "event_version": self.event_version,
            "field_index": self.field_index,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FieldKey:
        return cls(
            provider_id=UUID(data["provider_id"]),
            manifest_version=str(data["manifest_version"]),
            manifest_digest=str(data["manifest_digest"]),
            event_id=int(data["event_id"]),
            event_version=int(data["event_version"]),
            field_index=int(data["field_index"]),
        )


@dataclass(frozen=True)
class FieldReference:
    """A report-safe reference to a manifest field.

    The reference pins both the manifest identity and the annotation version.
    Serialising and later restoring it therefore does not depend on whichever
    manifest or annotation happened to be current when the old report was made.
    """

    provider_id: UUID
    provider_name: str
    manifest_version: str
    manifest_digest: str
    event_id: int
    event_version: int
    field_index: int
    field_name: str
    annotation_version: int | None = None
    event: EventLocation | None = None

    def key(self) -> FieldKey:
        return FieldKey(
            provider_id=self.provider_id,
            manifest_version=self.manifest_version,
            manifest_digest=self.manifest_digest,
            event_id=self.event_id,
            event_version=self.event_version,
            field_index=self.field_index,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": str(self.provider_id),
            "provider_name": self.provider_name,
            "manifest_version": self.manifest_version,
            "manifest_digest": self.manifest_digest,
            "event_id": self.event_id,
            "event_version": self.event_version,
            "field_index": self.field_index,
            "field_name": self.field_name,
            "annotation_version": self.annotation_version,
            "event": self.event.to_dict() if self.event else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FieldReference:
        event = data.get("event")
        annotation_version = data.get("annotation_version")
        return cls(
            provider_id=UUID(data["provider_id"]),
            provider_name=str(data.get("provider_name", "")),
            manifest_version=str(data["manifest_version"]),
            manifest_digest=str(data["manifest_digest"]),
            event_id=int(data["event_id"]),
            event_version=int(data["event_version"]),
            field_index=int(data["field_index"]),
            field_name=str(data.get("field_name", "")),
            annotation_version=int(annotation_version) if annotation_version is not None else None,
            event=EventLocation.from_dict(event) if event else None,
        )


@dataclass(frozen=True)
class Annotation:
    """One immutable explanation attached to a manifest field."""

    version: int
    text: str
    original_text: str
    created_at: str
    previous_version: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "text": self.text,
            "original_text": self.original_text,
            "created_at": self.created_at,
            "previous_version": self.previous_version,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Annotation:
        previous_version = data.get("previous_version")
        return cls(
            version=int(data["version"]),
            text=str(data["text"]),
            original_text=str(data.get("original_text", data["text"])),
            created_at=str(data.get("created_at", "")),
            previous_version=int(previous_version) if previous_version is not None else None,
        )


@dataclass(frozen=True)
class ResolvedField:
    """A reference resolved against one dictionary snapshot."""

    reference: FieldReference
    manifest: ManifestInfo
    event: ManifestEvent
    field: ManifestField
    annotation: Annotation | None
    original_annotation: Annotation | None

    @property
    def text(self) -> str | None:
        return self.annotation.text if self.annotation else None

    @property
    def original_text(self) -> str | None:
        return self.original_annotation.text if self.original_annotation else None

    @property
    def event_location(self) -> EventLocation | None:
        return self.reference.event

    def to_dict(self) -> dict[str, Any]:
        return {
            "reference": self.reference.to_dict(),
            "manifest": {
                "provider_id": str(self.manifest.provider_id),
                "provider_name": self.manifest.provider_name,
                "version": self.manifest.version,
                "digest": self.manifest.digest,
            },
            "event": self.event.to_dict(),
            "field": self.field.to_dict(),
            "annotation": self.annotation.to_dict() if self.annotation else None,
            "original_annotation": self.original_annotation.to_dict() if self.original_annotation else None,
        }


class FieldDictionary:
    """Versioned manifest field definitions and their annotation history.

    Registering a newer manifest never removes an older one. A
    :class:`FieldReference` records the exact manifest version, digest, event
    descriptor and field ordinal used by the report, so an old report keeps
    resolving to the definitions and annotation it was written against. New
    reports can be made from the same dictionary and will pick up the latest
    annotation version.
    """

    def __init__(self) -> None:
        self._manifests: dict[tuple[UUID, str, str], ManifestInfo] = {}
        self._by_provider: dict[UUID, list[ManifestInfo]] = {}
        self._annotations: dict[FieldKey, list[Annotation]] = {}

    def register(
        self,
        manifest: str | bytes | Path | ManifestInfo | ModuleType,
        *,
        version: str | None = None,
    ) -> ManifestInfo:
        """Register a manifest version and keep earlier versions available."""
        if isinstance(manifest, ManifestInfo):
            info = manifest
        elif hasattr(manifest, "MANIFEST") and not isinstance(manifest, (str, bytes)):
            info = ManifestInfo.from_module(manifest)
        else:
            if isinstance(manifest, Path):
                manifest = manifest.read_text()
            if isinstance(manifest, bytes):
                manifest = manifest.decode("utf-8")
            info = parse_manifest(manifest, version=version)

        if version is not None and info.version != version:
            info = replace(info, version=version)

        for existing in self._by_provider.get(info.provider_id, []):
            if existing.version == info.version and existing.digest != info.digest:
                raise ManifestVersionConflictError(
                    f"manifest {info.provider_id} version {info.version} already has different contents"
                )

        key = (info.provider_id, info.version, info.digest)
        existing = self._manifests.get(key)
        if existing is not None and existing != info:
            raise ManifestVersionConflictError(
                f"manifest {info.provider_id} version {info.version} already has different contents"
            )

        self._manifests[key] = info
        versions = self._by_provider.setdefault(info.provider_id, [])
        if not any(item.digest == info.digest and item.version == info.version for item in versions):
            versions.append(info)
        return info

    def register_file(self, path: str | Path, *, version: str | None = None) -> ManifestInfo:
        return self.register(Path(path).read_text(), version=version)

    def update(
        self, manifest: str | bytes | Path | ManifestInfo | ModuleType, *, version: str | None = None
    ) -> ManifestInfo:
        """Add a manifest version without discarding versions used by old reports."""
        return self.register(manifest, version=version)

    def manifests(self, provider_id: UUID | None = None) -> list[ManifestInfo]:
        if provider_id is None:
            return [manifest for versions in self._by_provider.values() for manifest in versions]
        return list(self._by_provider.get(provider_id, []))

    def manifest(
        self,
        provider_id: UUID,
        *,
        version: str | None = None,
        digest: str | None = None,
    ) -> ManifestInfo:
        versions = self._by_provider.get(provider_id, [])
        if not versions:
            raise ReferenceResolutionError(f"no manifest registered for provider {provider_id}")

        if version is None and digest is None:
            return versions[-1]

        for manifest in versions:
            if version is not None and manifest.version != version:
                continue
            if digest is not None and manifest.digest != digest:
                continue
            return manifest

        raise ReferenceResolutionError(
            f"no manifest for provider {provider_id}" + (f" version {version}" if version else "")
        )

    def reference(
        self,
        manifest: ManifestInfo | UUID | ModuleType,
        event_id: int,
        field_index: int,
        *,
        event_version: int = 0,
        event: EventLocation | None = None,
        annotation_version: int | None = None,
    ) -> FieldReference:
        """Create a reference pinned to the current annotation version."""
        if isinstance(manifest, ManifestInfo):
            info = self.register(manifest)
        elif isinstance(manifest, UUID):
            info = self.manifest(manifest)
        else:
            info = self.register(manifest)

        event_definition = info.event(event_id, event_version)
        field_definition = event_definition.field(field_index)
        key = FieldKey(
            provider_id=info.provider_id,
            manifest_version=info.version,
            manifest_digest=info.digest,
            event_id=event_id,
            event_version=event_version,
            field_index=field_index,
        )
        if annotation_version is None:
            history = self._annotations.get(key, [])
            annotation_version = history[-1].version if history else 0

        if event is None:
            event = EventLocation(provider_id=info.provider_id, event_id=event_id, event_version=event_version)

        return FieldReference(
            provider_id=info.provider_id,
            provider_name=info.provider_name,
            manifest_version=info.version,
            manifest_digest=info.digest,
            event_id=event_id,
            event_version=event_version,
            field_index=field_index,
            field_name=field_definition.name,
            annotation_version=annotation_version,
            event=event,
        )

    def annotate(self, reference: FieldReference, text: str) -> FieldReference:
        """Append an explanation and return a new reference pinned to it.

        The previous reference remains valid and keeps resolving to the earlier
        text. The first text ever added is retained as ``original_text``.
        """
        key = reference.key()
        history = self._annotations.setdefault(key, [])
        previous = history[-1] if history else None
        annotation = Annotation(
            version=(previous.version + 1) if previous else 1,
            text=text,
            original_text=previous.original_text if previous else text,
            created_at=_utcnow(),
            previous_version=previous.version if previous else None,
        )
        history.append(annotation)
        return replace(reference, annotation_version=annotation.version)

    def update_annotation(self, reference: FieldReference, text: str) -> FieldReference:
        """Alias for :meth:`annotate` used by report update flows."""
        return self.annotate(reference, text)

    def history(self, reference: FieldReference) -> list[Annotation]:
        return list(self._annotations.get(reference.key(), []))

    def original(self, reference: FieldReference) -> Annotation | None:
        history = self._annotations.get(reference.key(), [])
        return history[0] if history else None

    def resolve(self, reference: FieldReference) -> ResolvedField:
        """Resolve a reference to the exact manifest and annotation it pinned."""
        try:
            info = self._manifests[(reference.provider_id, reference.manifest_version, reference.manifest_digest)]
        except KeyError:
            try:
                info = self.manifest(
                    reference.provider_id,
                    version=reference.manifest_version,
                    digest=reference.manifest_digest,
                )
            except ReferenceResolutionError:
                raise ReferenceResolutionError(
                    f"manifest {reference.provider_id} version {reference.manifest_version} is not available"
                ) from None

        event = info.event(reference.event_id, reference.event_version)
        try:
            field = event.field(reference.field_index)
        except KeyError:
            raise ReferenceResolutionError(
                f"field {reference.field_index} is not present in event {reference.event_id}:"
                f"{reference.event_version} of manifest {info.version}"
            ) from None

        history = self._annotations.get(reference.key(), [])
        annotation = None
        if reference.annotation_version is not None:
            if reference.annotation_version != 0:
                annotation = next((item for item in history if item.version == reference.annotation_version), None)
                if annotation is None:
                    raise ReferenceResolutionError(
                        f"annotation version {reference.annotation_version} is not available for field "
                        f"{reference.field_index} of event {reference.event_id}:{reference.event_version}"
                    )
        elif history:
            annotation = history[-1]

        return ResolvedField(
            reference=reference,
            manifest=info,
            event=event,
            field=field,
            annotation=annotation,
            original_annotation=history[0] if history else None,
        )

    def open_event(self, reference: FieldReference) -> ResolvedField:
        """Reopen an event reference against its pinned manifest and annotation."""
        return self.resolve(reference)

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifests": [manifest.to_dict() for manifest in self.manifests()],
            "annotations": [
                {"field": key.to_dict(), "versions": [annotation.to_dict() for annotation in versions]}
                for key, versions in self._annotations.items()
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FieldDictionary:
        dictionary = cls()
        for manifest in data.get("manifests", []):
            dictionary.register(ManifestInfo.from_dict(manifest))
        for entry in data.get("annotations", []):
            key = FieldKey.from_dict(entry["field"])
            dictionary._annotations[key] = [Annotation.from_dict(item) for item in entry.get("versions", [])]
        return dictionary

    def save(self, path: str | Path) -> None:
        import json

        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True))

    @classmethod
    def load(cls, path: str | Path) -> FieldDictionary:
        import json

        return cls.from_dict(json.loads(Path(path).read_text()))

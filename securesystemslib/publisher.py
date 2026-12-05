"""DSSE-gated package publishing helpers."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from copy import deepcopy
from dataclasses import dataclass
from datetime import UTC, datetime
from io import BytesIO
from typing import IO, Any

from securesystemslib.dsse import Envelope
from securesystemslib.exceptions import Error, StorageError, VerificationError
from securesystemslib.signer import Key
from securesystemslib.storage import FilesystemBackend, StorageBackendInterface

DEFAULT_PAYLOAD_TYPE = "application/vnd.securesystemslib.publish-attestation+json"
PACKAGE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
ATTESTATION_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")


class PublisherError(Error):
    """A package could not be published or promoted."""


@dataclass(frozen=True)
class PublishResult:
    """Result of processing a package and its DSSE attestations."""

    package: str
    digest: str
    test_path: str
    roles: frozenset[str]
    missing_roles: frozenset[str]
    promoted: bool
    release_path: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation."""
        return {
            "package": self.package,
            "digest": self.digest,
            "test_path": self.test_path,
            "roles": sorted(self.roles),
            "missing_roles": sorted(self.missing_roles),
            "promoted": self.promoted,
            "release_path": self.release_path,
        }


class PackagePublisher:
    """Coordinate package candidates, DSSE roles, and release slots."""

    def __init__(
        self,
        root: str,
        role_keys: dict[str, Key],
        required_roles: set[str] | frozenset[str] | None = None,
        storage_backend: StorageBackendInterface | None = None,
        payload_type: str = DEFAULT_PAYLOAD_TYPE,
    ):
        if not role_keys:
            raise ValueError("At least one role key must be configured")
        if any(not role for role in role_keys):
            raise ValueError("Role names must not be empty")
        keyids = [key.keyid for key in role_keys.values()]
        if len(keyids) != len(set(keyids)):
            raise ValueError("Each signing key may be assigned to one role only")

        self.root = root
        self.role_keys = dict(role_keys)
        self.required_roles = (
            frozenset(required_roles)
            if required_roles is not None
            else frozenset(self.role_keys)
        )
        unknown_roles = self.required_roles.difference(self.role_keys)
        if unknown_roles:
            raise ValueError(f"Missing keys for roles: {sorted(unknown_roles)}")

        self.storage_backend = (
            storage_backend if storage_backend is not None else FilesystemBackend()
        )
        self.payload_type = payload_type
        self.state_path = self._path("publisher-state.json")
        self.test_index_path = self._path("test-index.json")
        self.release_index_path = self._path("release-index.json")
        self.audit_log_path = self._path("audit.log")
        self.storage_backend.create_folder(root)
        self.state = self._load_state()

    def publish(
        self,
        package: str,
        package_file: IO[bytes],
        envelopes: list[Envelope],
    ) -> PublishResult:
        """Store a candidate and process its DSSE attestation envelopes."""
        previous_state = deepcopy(self.state)
        self._validate_package_name(package)
        if not envelopes:
            raise PublisherError("At least one DSSE envelope is required")

        digest = self._digest(package_file)
        package_path = self._material_path(package, digest, "package")
        accepted: list[tuple[dict[str, str], Envelope]] = []
        for envelope in envelopes:
            try:
                entry = self._validate_envelope(package, digest, envelope)
            except PublisherError as error:
                self._append_audit(
                    "attestation_rejected",
                    package,
                    digest,
                    reason=str(error),
                )
                self.state = previous_state
                raise
            accepted.append((entry, envelope))

        candidate_existed = self._candidate_exists(package, digest)
        try:
            if not self._exists(package_path):
                self.storage_backend.create_folder(os.path.dirname(package_path))
                self.storage_backend.put(package_file, package_path, restrict=True)

            for entry, envelope in accepted:
                self._store_attestation(package, digest, entry, envelope)
        except StorageError:
            self.state = previous_state
            raise
        if not candidate_existed:
            self._append_audit("candidate_stored", package, digest)

        roles = frozenset(self.state["candidates"][package][digest]["roles"])
        missing_roles = self.required_roles.difference(roles)
        promoted = not missing_roles
        self.state["test_index"][package] = digest

        if promoted:
            previous_digest = self.state["release_index"].get(package)
            self.state["release_index"][package] = digest
            self._append_audit(
                "release_promoted",
                package,
                digest,
                previous_digest=previous_digest,
            )
        else:
            self._append_audit(
                "release_deferred",
                package,
                digest,
                missing_roles=sorted(missing_roles),
            )

        try:
            self._persist_state()
        except StorageError:
            self.state = previous_state
            raise
        return PublishResult(
            package=package,
            digest=digest,
            test_path=package_path,
            roles=roles,
            missing_roles=missing_roles,
            promoted=promoted,
            release_path=package_path if promoted else None,
        )

    def get_test_digest(self, package: str) -> str | None:
        """Return the digest currently referenced by the test index."""
        return self.state["test_index"].get(package)

    def get_release_digest(self, package: str) -> str | None:
        """Return the digest currently referenced by the release index."""
        return self.state["release_index"].get(package)

    def get_candidate(self, package: str, digest: str) -> dict[str, Any]:
        """Return an immutable copy of a stored candidate record."""
        try:
            candidate = self.state["candidates"][package][digest]
        except KeyError:
            raise PublisherError(f"Unknown candidate {package}@{digest}") from None
        return json.loads(json.dumps(candidate))

    def get_audit_events(
        self,
        package: str | None = None,
        digest: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return audit events, optionally filtered by package and digest."""
        try:
            with self.storage_backend.get(self.audit_log_path) as audit_file:
                lines = audit_file.read().decode("utf-8").splitlines()
        except StorageError:
            return []

        events = [json.loads(line) for line in lines if line]
        if package is not None:
            events = [event for event in events if event.get("package") == package]
        if digest is not None:
            events = [event for event in events if event.get("digest") == digest]
        return events

    def _candidate_exists(self, package: str, digest: str) -> bool:
        return digest in self.state["candidates"].get(package, {})

    def _validate_envelope(
        self, package: str, digest: str, envelope: Envelope
    ) -> dict[str, str]:
        if len(envelope.signatures) != 1:
            raise PublisherError("Each attestation envelope must have one signature")
        if envelope.payload_type != self.payload_type:
            raise PublisherError("Unexpected DSSE payload type")

        try:
            payload = json.loads(envelope.payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise PublisherError("Attestation payload must be JSON") from error
        if not isinstance(payload, dict):
            raise PublisherError("Attestation payload must be a JSON object")

        self._require_payload_value(payload, "package", package)
        self._require_payload_value(payload, "digest", digest)
        attestation_id = payload.get("attestation_id")
        if not isinstance(attestation_id, str) or not ATTESTATION_ID_PATTERN.fullmatch(
            attestation_id
        ):
            raise PublisherError("Invalid attestation_id")
        if self._attestation_id_exists(attestation_id):
            raise PublisherError("Attestation ID has already been used")

        signature = next(iter(envelope.signatures.values()))
        role = self._role_for_key(signature.keyid)
        self._require_payload_value(payload, "role", role)

        try:
            envelope.verify([self.role_keys[role]], 1)
        except VerificationError as error:
            raise PublisherError(
                "Attestation signature could not be verified"
            ) from error

        return {
            "attestation_id": attestation_id,
            "role": role,
            "keyid": signature.keyid,
            "envelope_path": self._material_path(
                package, digest, f"attestations/{attestation_id}.json"
            ),
        }

    def _store_attestation(
        self,
        package: str,
        digest: str,
        entry: dict[str, str],
        envelope: Envelope,
    ) -> None:
        attestation_id = entry["attestation_id"]
        role = entry["role"]
        candidate = (
            self.state["candidates"]
            .setdefault(package, {})
            .setdefault(
                digest,
                {
                    "package": package,
                    "digest": digest,
                    "package_path": self._material_path(package, digest, "package"),
                    "attestations": {},
                    "roles": {},
                    "created_at": self._timestamp(),
                    "updated_at": self._timestamp(),
                },
            )
        )

        envelope_data = json.dumps(
            envelope.to_dict(), separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        self.storage_backend.create_folder(os.path.dirname(entry["envelope_path"]))
        self.storage_backend.put(
            BytesIO(envelope_data), entry["envelope_path"], restrict=True
        )

        candidate["attestations"][attestation_id] = {
            **entry,
            "stored_at": self._timestamp(),
        }
        if role in candidate["roles"]:
            self._append_audit(
                "attestation_duplicate_role",
                package,
                digest,
                role=role,
                attestation_id=attestation_id,
                selected_attestation_id=candidate["roles"][role],
            )
        else:
            candidate["roles"][role] = attestation_id
            self._append_audit(
                "attestation_accepted",
                package,
                digest,
                role=role,
                attestation_id=attestation_id,
            )
        candidate["updated_at"] = self._timestamp()

    def _attestation_id_exists(self, attestation_id: str) -> bool:
        return any(
            attestation_id in candidate["attestations"]
            for package_candidates in self.state["candidates"].values()
            for candidate in package_candidates.values()
        )

    def _role_for_key(self, keyid: str) -> str:
        for role, key in self.role_keys.items():
            if key.keyid == keyid:
                return role
        raise PublisherError(f"Signing key {keyid} is not assigned to a role")

    def _load_state(self) -> dict[str, Any]:
        try:
            with self.storage_backend.get(self.state_path) as state_file:
                state = json.loads(state_file.read().decode("utf-8"))
        except StorageError:
            state = {
                "version": 1,
                "candidates": {},
                "test_index": {},
                "release_index": {},
            }
        if state.get("version") != 1:
            raise PublisherError("Unsupported publisher state version")
        return state

    def _persist_state(self) -> None:
        self._write_json(self.state_path, self.state)
        self._write_json(
            self.test_index_path,
            {"version": 1, "packages": self.state["test_index"]},
        )
        self._write_json(
            self.release_index_path,
            {"version": 1, "packages": self.state["release_index"]},
        )

    def _write_json(self, filepath: str, data: dict[str, Any]) -> None:
        content = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        self._replace_file(filepath, content)

    def _replace_file(self, filepath: str, content: bytes) -> None:
        temporary_path = f"{filepath}.tmp-{uuid.uuid4().hex}"
        self.storage_backend.put(BytesIO(content), temporary_path, restrict=True)
        if isinstance(self.storage_backend, FilesystemBackend):
            os.replace(temporary_path, filepath)
        else:
            self.storage_backend.put(BytesIO(content), filepath, restrict=True)
            self.storage_backend.remove(temporary_path)

    def _append_audit(
        self, event: str, package: str, digest: str, **details: Any
    ) -> None:
        try:
            with self.storage_backend.get(self.audit_log_path) as audit_file:
                existing = audit_file.read()
        except StorageError:
            existing = b""

        record = {
            "id": uuid.uuid4().hex,
            "timestamp": self._timestamp(),
            "event": event,
            "package": package,
            "digest": digest,
            **details,
        }
        line = json.dumps(record, sort_keys=True).encode("utf-8") + b"\n"
        self._replace_file(self.audit_log_path, existing + line)

    def _digest(self, package_file: IO[bytes]) -> str:
        package_file.seek(0)
        digest = hashlib.file_digest(package_file, "sha256").hexdigest()
        package_file.seek(0)
        return digest

    def _exists(self, filepath: str) -> bool:
        try:
            self.storage_backend.getsize(filepath)
        except StorageError:
            return False
        return True

    def _path(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def _material_path(self, package: str, digest: str, relative_path: str) -> str:
        return self._path("materials", package, digest, relative_path)

    @staticmethod
    def _validate_package_name(package: str) -> None:
        if not isinstance(package, str) or not PACKAGE_NAME_PATTERN.fullmatch(package):
            raise PublisherError("Invalid package name")

    @staticmethod
    def _require_payload_value(
        payload: dict[str, Any], field: str, expected: str
    ) -> None:
        if payload.get(field) != expected:
            raise PublisherError(f"Attestation {field} does not match candidate")

    @staticmethod
    def _timestamp() -> str:
        return datetime.now(UTC).isoformat()

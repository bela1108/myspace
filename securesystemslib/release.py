"""Paired release evidence envelopes."""

from __future__ import annotations

import json
from enum import Enum
from typing import Any

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.signer import Key, Signer

DEFAULT_PAYLOAD_TYPE = "application/vnd.securesystemslib.release+json"


class ReleaseEvidenceRole(str, Enum):  # noqa: UP042
    """Roles that must separately confirm a release candidate."""

    BUILD = "build"
    REVIEW = "review"


class ReleaseEvidence:
    """DSSE envelope containing one role's release evidence."""

    def __init__(self, role: ReleaseEvidenceRole, envelope: Envelope):
        self.role = role
        self.envelope = envelope

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, ReleaseEvidence):
            return False
        return self.role == other.role and self.envelope == other.envelope

    def __hash__(self) -> int:
        return hash((self.role, self.envelope))

    @classmethod
    def sign(  # noqa: PLR0913
        cls,
        role: ReleaseEvidenceRole,
        signer: Signer,
        release_candidate_id: str,
        version: str,
        materials: dict[str, Any],
        rationale: str,
        payload_type: str = DEFAULT_PAYLOAD_TYPE,
    ) -> ReleaseEvidence:
        """Create and sign evidence for one release role."""
        payload = _build_payload(
            role=role,
            release_candidate_id=release_candidate_id,
            version=version,
            materials=materials,
            rationale=rationale,
        )
        envelope = Envelope(
            json.dumps(payload, separators=(",", ":")).encode(),
            payload_type,
            {},
        )
        envelope.sign(signer)
        return cls(role, envelope)

    @classmethod
    def from_dict(
        cls, role: ReleaseEvidenceRole, data: dict[str, Any]
    ) -> ReleaseEvidence:
        """Deserialize a role's evidence from a DSSE envelope dict."""
        return cls(role, Envelope.from_dict(data))

    def to_dict(self) -> dict[str, Any]:
        """Return the DSSE envelope's JSON-serializable representation."""
        return self.envelope.to_dict()

    def payload(self) -> dict[str, Any]:
        """Decode and validate this evidence's JSON payload."""
        try:
            data = json.loads(self.envelope.payload)
        except (TypeError, json.JSONDecodeError) as e:
            raise exceptions.FormatError("Release evidence payload must be JSON") from e

        if not isinstance(data, dict):
            raise exceptions.FormatError(
                "Release evidence payload must be a JSON object"
            )

        return data

    def resign(
        self,
        signer: Signer,
        version: str,
        materials: dict[str, Any] | None = None,
        rationale: str | None = None,
    ) -> ReleaseEvidence:
        """Create a new signed version while keeping the candidate association."""
        payload = self.payload()
        old_role = _required_string(payload, "role")
        if old_role != self.role.value:
            raise exceptions.FormatError(
                f"Expected {self.role.value} evidence, found {old_role}"
            )

        return ReleaseEvidence.sign(
            role=self.role,
            signer=signer,
            release_candidate_id=_required_string(payload, "releaseCandidateId"),
            version=version,
            materials=payload["materials"] if materials is None else materials,
            rationale=payload["rationale"] if rationale is None else rationale,
            payload_type=self.envelope.payload_type,
        )

    def verify(self, keys: list[Key], threshold: int = 1) -> dict[str, Key]:
        """Verify the underlying DSSE envelope independently."""
        return self.envelope.verify(keys, threshold)


class ReleaseEvidenceSet:
    """Build and review evidence that must point to one release candidate."""

    def __init__(self, build: ReleaseEvidence, review: ReleaseEvidence):
        if build.role != ReleaseEvidenceRole.BUILD:
            raise ValueError(f"Expected build evidence, found {build.role.value}")
        if review.role != ReleaseEvidenceRole.REVIEW:
            raise ValueError(f"Expected review evidence, found {review.role.value}")

        self.build = build
        self.review = review

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, ReleaseEvidenceSet):
            return False
        return self.build == other.build and self.review == other.review

    def __hash__(self) -> int:
        return hash((self.build, self.review))

    @classmethod
    def from_dict(cls, data: dict[str, dict[str, Any]]) -> ReleaseEvidenceSet:
        """Deserialize paired evidence from DSSE envelope dicts."""
        return cls(
            ReleaseEvidence.from_dict(ReleaseEvidenceRole.BUILD, data["build"]),
            ReleaseEvidence.from_dict(ReleaseEvidenceRole.REVIEW, data["review"]),
        )

    def to_dict(self) -> dict[str, dict[str, Any]]:
        """Return JSON-serializable paired DSSE envelope representations."""
        return {
            "build": self.build.to_dict(),
            "review": self.review.to_dict(),
        }

    def verify(
        self,
        build_keys: list[Key],
        review_keys: list[Key],
        build_threshold: int = 1,
        review_threshold: int = 1,
    ) -> dict[ReleaseEvidenceRole, dict[str, Key]]:
        """Verify both signed envelopes and their shared release candidate."""
        verified_keys = {
            ReleaseEvidenceRole.BUILD: self.build.verify(build_keys, build_threshold),
            ReleaseEvidenceRole.REVIEW: self.review.verify(
                review_keys, review_threshold
            ),
        }

        build_payload = _validated_payload(self.build, ReleaseEvidenceRole.BUILD)
        review_payload = _validated_payload(self.review, ReleaseEvidenceRole.REVIEW)

        build_id = _required_string(build_payload, "releaseCandidateId")
        review_id = _required_string(review_payload, "releaseCandidateId")
        if build_id != review_id:
            raise exceptions.VerificationError(
                f"Release candidate mismatch: {build_id} != {review_id}"
            )

        _required_string(build_payload, "version")
        _required_string(review_payload, "version")
        _required_materials(build_payload)
        _required_materials(review_payload)
        _required_string(build_payload, "rationale")
        _required_string(review_payload, "rationale")

        return verified_keys


def _build_payload(
    *,
    role: ReleaseEvidenceRole,
    release_candidate_id: str,
    version: str,
    materials: dict[str, Any],
    rationale: str,
) -> dict[str, Any]:
    if not isinstance(materials, dict):
        raise ValueError("materials must be a dictionary")

    payload = {
        "role": role.value,
        "releaseCandidateId": _require_non_empty_string(
            release_candidate_id, "release_candidate_id"
        ),
        "version": _require_non_empty_string(version, "version"),
        "materials": materials,
        "rationale": _require_non_empty_string(rationale, "rationale"),
    }

    try:
        json.dumps(payload)
    except TypeError as e:
        raise exceptions.FormatError(
            "Release evidence materials must be JSON-serializable"
        ) from e

    return payload


def _validated_payload(
    evidence: ReleaseEvidence, expected_role: ReleaseEvidenceRole
) -> dict[str, Any]:
    payload = evidence.payload()
    role = _required_string(payload, "role")
    if role != expected_role.value:
        raise exceptions.FormatError(
            f"Expected {expected_role.value} evidence, found {role}"
        )
    return payload


def _required_string(payload: dict[str, Any], name: str) -> str:
    value = payload.get(name)
    if not isinstance(value, str) or not value:
        raise exceptions.FormatError(f"Required string field '{name}' is invalid")
    return value


def _required_materials(payload: dict[str, Any]) -> dict[str, Any]:
    materials = payload.get("materials")
    if not isinstance(materials, dict):
        raise exceptions.FormatError("Required object field 'materials' is invalid")
    return materials


def _require_non_empty_string(value: str, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string")
    return value

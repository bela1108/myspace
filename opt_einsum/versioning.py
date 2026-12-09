"""Versioned lifecycle for static operands in reusable contractions.

The contraction path is shape-specific and can remain fixed while the values
of approved constant operands change.  This module keeps the small amount of
state needed to switch between immutable constant versions without rebuilding
a :class:`~opt_einsum.contract.ContractExpression`.

The registry is intentionally backend-neutral.  Arrays are stored by
reference; callers remain responsible for supplying arrays with the expected
shape and backend-native type.
"""

from __future__ import annotations

from collections.abc import Hashable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from opt_einsum.parser import get_shape
from opt_einsum.typing import ArrayType

__all__ = ["ConstantVersion", "ConstantVersionRegistry"]

VersionId = Hashable
ConstantPayload = tuple[tuple[int, ArrayType], ...]


def _arrays_equal(left: ArrayType, right: ArrayType) -> bool:
    """Compare two constant payloads without requiring a specific backend."""
    if left is right:
        return True

    try:
        import numpy as np  # type: ignore[import-not-found]

        if isinstance(left, np.ndarray) and isinstance(right, np.ndarray):
            return bool(np.array_equal(left, right, equal_nan=True))
    except Exception:
        pass

    try:
        import torch  # type: ignore[import-not-found]

        if isinstance(left, torch.Tensor) and isinstance(right, torch.Tensor):
            return bool(torch.equal(left, right))
    except Exception:
        pass

    try:
        comparison = left == right
        if hasattr(comparison, "all"):
            return bool(comparison.all())
        return bool(comparison)
    except Exception:
        return False


def _same_payload(left: ConstantPayload, right: ConstantPayload) -> bool:
    if len(left) != len(right):
        return False

    for (left_index, left_array), (right_index, right_array) in zip(left, right):
        if left_index != right_index or not _arrays_equal(left_array, right_array):
            return False
    return True


@dataclass(frozen=True, slots=True)
class ConstantVersion:
    """An immutable set of constant operands for one approved version."""

    version_id: VersionId
    constants: ConstantPayload
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[int, ArrayType]:
        """Return the constant positions mapped to their arrays."""
        return dict(self.constants)


class ConstantVersionRegistry:
    """Store approved constant versions and the currently active revision.

    A registry retains all registered version records, but contraction caches
    are managed by :class:`~opt_einsum.contract.ContractExpression` and only
    kept for the active version and the immediately previous version.
    """

    def __init__(
        self,
        constant_positions: Sequence[int],
        expected_shapes: Mapping[int, tuple[int, ...]] | None = None,
    ) -> None:
        self._positions = tuple(constant_positions)
        self._expected_shapes = dict(expected_shapes or {})
        self._versions: dict[VersionId, ConstantVersion] = {}
        self._active_id: VersionId | None = None
        self._previous_id: VersionId | None = None

    @property
    def positions(self) -> tuple[int, ...]:
        """Original operand indices occupied by constants."""
        return self._positions

    @property
    def active_id(self) -> VersionId | None:
        """ID of the version used by new requests."""
        return self._active_id

    @property
    def previous_id(self) -> VersionId | None:
        """ID of the one version retained for an immediate rollback."""
        return self._previous_id

    @property
    def active(self) -> ConstantVersion:
        """The active constant version."""
        if self._active_id is None:
            raise RuntimeError("Constant version registry has no active version")
        return self._versions[self._active_id]

    @property
    def previous(self) -> ConstantVersion | None:
        """The immediately previous active version, if one exists."""
        if self._previous_id is None:
            return None
        return self._versions[self._previous_id]

    def version_ids(self) -> tuple[VersionId, ...]:
        """Return all registered version IDs in registration order."""
        return tuple(self._versions)

    def get(self, version_id: VersionId) -> ConstantVersion:
        """Return a registered version."""
        return self._versions[version_id]

    def __contains__(self, version_id: object) -> bool:
        return version_id in self._versions

    def __len__(self) -> int:
        return len(self._versions)

    def _normalize_payload(self, constants: Any) -> ConstantPayload:
        if isinstance(constants, ConstantVersion):
            payload = constants.constants
            if {index for index, _ in payload} != set(self._positions):
                raise ValueError("Constant version positions do not match the expression")
            return payload

        if isinstance(constants, Mapping):
            items = {int(position): array for position, array in constants.items()}
            if set(items) != set(self._positions):
                raise ValueError(
                    "Constant mapping keys must exactly match constant positions: "
                    f"{self._positions!r}, got {tuple(sorted(items))!r}"
                )
            payload = tuple((position, items[position]) for position in self._positions)
        elif len(self._positions) == 1 and hasattr(constants, "shape"):
            payload = ((self._positions[0], constants),)
        elif isinstance(constants, (list, tuple)):
            if len(constants) != len(self._positions):
                raise ValueError(f"Expected {len(self._positions)} constant arrays, got {len(constants)}")
            payload = tuple(zip(self._positions, constants, strict=True))
        else:
            raise TypeError(
                "constants must be a mapping of operand positions to arrays, "
                "a sequence aligned with constant positions, or a single array"
            )

        for position, array in payload:
            expected_shape = self._expected_shapes.get(position)
            if expected_shape is not None:
                actual_shape = tuple(get_shape(array))
                if actual_shape != expected_shape:
                    raise ValueError(
                        f"Constant at operand {position} has shape {actual_shape}; "
                        f"the expression requires {expected_shape}"
                    )
        return payload

    def register(
        self,
        version_id: VersionId,
        constants: Any,
        *,
        activate: bool = False,
        metadata: Mapping[str, Any] | None = None,
    ) -> ConstantVersion:
        """Register an approved version without changing the active version unless asked.

        Registering an existing ID with equal constants is idempotent and does
        not create another cache state.  Registering the same ID with different
        constants raises before any registry pointer is changed.
        """
        if not isinstance(version_id, Hashable):
            raise TypeError("version_id must be hashable")

        payload = self._normalize_payload(constants)
        existing = self._versions.get(version_id)
        if existing is not None:
            if not _same_payload(existing.constants, payload):
                raise ValueError(f"Constant version {version_id!r} is already registered with different constants")
            if activate:
                self.activate(version_id)
            return existing

        version = ConstantVersion(version_id, payload, dict(metadata or {}))
        self._versions[version_id] = version
        if activate or self._active_id is None:
            self.activate(version_id)
        return version

    def activate(self, version_id: VersionId) -> ConstantVersion:
        """Atomically make a registered version the active version."""
        try:
            version = self._versions[version_id]
        except KeyError as exc:
            raise KeyError(f"Unknown constant version: {version_id!r}") from exc

        if self._active_id != version_id:
            self._previous_id = self._active_id
            self._active_id = version_id
        return version

    def rollback(self) -> ConstantVersion:
        """Switch back to the retained previous version and retain the current one."""
        if self._previous_id is None:
            raise LookupError("No previous constant version is available for rollback")

        previous_id = self._previous_id
        current_id = self._active_id
        self._active_id = previous_id
        self._previous_id = current_id
        return self.active

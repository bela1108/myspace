from __future__ import annotations

import hashlib
import hmac
import typing as t

from .encoding import want_bytes
from .exc import BadPayload
from .exc import BadSignature
from .url_safe import URLSafeSerializer

ScopedAction = t.Literal["read", "preview", "confirm"]


class ScopedReceiptClaims(t.TypedDict):
    business_id: str
    material_digest: str
    version: str
    action: ScopedAction


class _ScopedSerializer(t.Protocol):
    def dumps(self, obj: t.Any) -> str: ...

    def loads(self, s: str | bytes) -> t.Any: ...


@t.final
class ScopedReceiptSerializer:
    """Sign and verify receipts bound to a specific material revision."""

    def __init__(
        self,
        secret_key: str | bytes,
        *,
        salt: str | bytes = b"itsdangerous.ScopedReceipt",
        serializer: _ScopedSerializer | None = None,
    ) -> None:
        self.serializer = serializer or URLSafeSerializer(secret_key, salt=salt)

    def issue(
        self,
        *,
        business_id: str,
        material: str | bytes,
        version: str,
        action: ScopedAction,
    ) -> str:
        """Create a receipt that cannot be applied to another revision."""
        claims = {
            "business_id": business_id,
            "material_digest": self.digest(material),
            "version": version,
            "action": action,
        }
        return self.serializer.dumps(claims)

    def read(
        self,
        receipt: str | bytes,
        *,
        business_id: str,
        material: str | bytes,
        version: str,
    ) -> ScopedReceiptClaims:
        """Verify a read-only receipt for its original material revision."""
        return self._decode(
            receipt,
            business_id=business_id,
            material=material,
            version=version,
            action="read",
        )

    def preview(
        self,
        receipt: str | bytes,
        *,
        business_id: str,
        material: str | bytes,
        version: str,
    ) -> ScopedReceiptClaims:
        """Verify a receipt for an archive preview in the current scope."""
        return self._decode(
            receipt,
            business_id=business_id,
            material=material,
            version=version,
            action="preview",
        )

    def confirm(
        self,
        receipt: str | bytes,
        *,
        business_id: str,
        material: str | bytes,
        version: str,
    ) -> ScopedReceiptClaims:
        """Verify a receipt for a formal confirmation in the current scope."""
        return self._decode(
            receipt,
            business_id=business_id,
            material=material,
            version=version,
            action="confirm",
        )

    def _decode(
        self,
        receipt: str | bytes,
        *,
        business_id: str,
        material: str | bytes,
        version: str,
        action: ScopedAction,
    ) -> ScopedReceiptClaims:
        try:
            claims = self.serializer.loads(receipt)
        except BadSignature:
            raise
        except Exception as e:
            raise BadPayload("Invalid scoped receipt payload.", e) from e

        if not isinstance(claims, dict):
            raise BadPayload("Scoped receipt payload must be an object.")

        expected = {
            "business_id": business_id,
            "material_digest": self.digest(material),
            "version": version,
        }

        for key, value in expected.items():
            if not self._matches(claims.get(key), value):
                raise BadSignature("Scoped receipt does not match the material.")

        receipt_action = claims.get("action")

        if receipt_action not in ("read", "preview", "confirm"):
            raise BadSignature("Scoped receipt has an invalid action.")

        if not self._allows(t.cast(ScopedAction, receipt_action), action):
            raise BadSignature("Scoped receipt action is not allowed.")

        return t.cast(ScopedReceiptClaims, claims)

    @staticmethod
    def digest(material: str | bytes) -> str:
        return hashlib.sha256(want_bytes(material)).hexdigest()

    @staticmethod
    def _matches(actual: t.Any, expected: str) -> bool:
        return isinstance(actual, str) and hmac.compare_digest(actual, expected)

    @staticmethod
    def _allows(issued_action: ScopedAction, requested_action: ScopedAction) -> bool:
        if requested_action == "confirm":
            return issued_action == "confirm"

        return issued_action in ("read", "preview", "confirm")

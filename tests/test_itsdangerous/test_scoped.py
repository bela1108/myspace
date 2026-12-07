import pytest

from itsdangerous import BadSignature
from itsdangerous import ScopedReceiptSerializer
from itsdangerous import URLSafeSerializer


SECRET_KEY = "fixed-test-secret"
BUSINESS_ID = "BUS-2026-001"
OLD_VERSION = "v1"
NEW_VERSION = "v2"
OLD_MATERIAL = b"temporary material version 1"
NEW_MATERIAL = b"temporary material version 2"


@pytest.fixture()
def receipt_serializer() -> ScopedReceiptSerializer:
    return ScopedReceiptSerializer(SECRET_KEY)


def test_old_read_receipt_remains_bound_to_old_material(
    receipt_serializer: ScopedReceiptSerializer,
) -> None:
    old_receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=OLD_MATERIAL,
        version=OLD_VERSION,
        action="read",
    )
    new_receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
        action="read",
    )

    old_claims = receipt_serializer.read(
        old_receipt,
        business_id=BUSINESS_ID,
        material=OLD_MATERIAL,
        version=OLD_VERSION,
    )

    assert old_claims == {
        "business_id": BUSINESS_ID,
        "material_digest": ScopedReceiptSerializer.digest(OLD_MATERIAL),
        "version": OLD_VERSION,
        "action": "read",
    }

    assert receipt_serializer.preview(
        old_receipt,
        business_id=BUSINESS_ID,
        material=OLD_MATERIAL,
        version=OLD_VERSION,
    ) == old_claims

    with pytest.raises(BadSignature):
        receipt_serializer.preview(
            old_receipt,
            business_id=BUSINESS_ID,
            material=NEW_MATERIAL,
            version=NEW_VERSION,
        )

    with pytest.raises(BadSignature):
        receipt_serializer.confirm(
            old_receipt,
            business_id=BUSINESS_ID,
            material=NEW_MATERIAL,
            version=NEW_VERSION,
        )

    with pytest.raises(BadSignature):
        receipt_serializer.confirm(
            old_receipt,
            business_id=BUSINESS_ID,
            material=OLD_MATERIAL,
            version=OLD_VERSION,
        )

    with pytest.raises(BadSignature):
        receipt_serializer.confirm(
            new_receipt,
            business_id=BUSINESS_ID,
            material=NEW_MATERIAL,
            version=NEW_VERSION,
        )


def test_preview_and_confirm_share_the_same_serializer_scope(
    receipt_serializer: ScopedReceiptSerializer,
) -> None:
    receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
        action="confirm",
    )
    raw_claims = URLSafeSerializer(
        SECRET_KEY, salt="itsdangerous.ScopedReceipt"
    ).loads(receipt)

    assert receipt_serializer.preview(
        receipt,
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
    ) == raw_claims
    assert receipt_serializer.confirm(
        receipt,
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
    ) == raw_claims


def test_preview_receipt_cannot_be_confirmed(
    receipt_serializer: ScopedReceiptSerializer,
) -> None:
    receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
        action="preview",
    )

    assert receipt_serializer.preview(
        receipt,
        business_id=BUSINESS_ID,
        material=NEW_MATERIAL,
        version=NEW_VERSION,
    )["action"] == "preview"

    with pytest.raises(BadSignature):
        receipt_serializer.confirm(
            receipt,
            business_id=BUSINESS_ID,
            material=NEW_MATERIAL,
            version=NEW_VERSION,
        )


def test_receipt_rejects_same_version_with_different_material(
    receipt_serializer: ScopedReceiptSerializer,
) -> None:
    receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=OLD_MATERIAL,
        version=OLD_VERSION,
        action="read",
    )

    with pytest.raises(BadSignature):
        receipt_serializer.read(
            receipt,
            business_id=BUSINESS_ID,
            material=b"different material with the same version",
            version=OLD_VERSION,
        )


def test_receipt_rejects_changed_business_id(
    receipt_serializer: ScopedReceiptSerializer,
) -> None:
    receipt = receipt_serializer.issue(
        business_id=BUSINESS_ID,
        material=OLD_MATERIAL,
        version=OLD_VERSION,
        action="read",
    )

    with pytest.raises(BadSignature):
        receipt_serializer.preview(
            receipt,
            business_id="BUS-OTHER",
            material=OLD_MATERIAL,
            version=OLD_VERSION,
        )

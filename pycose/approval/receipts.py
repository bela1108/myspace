"""Old-document receipts (旧件回单).

A receipt is the offline service acknowledgement that a particular signature
was accepted against a particular revision/payload digest.  It is itself a
COSE_Sign1 message signed by the ledger custodian, and it is anchored to a
hash-chained ledger event.  Receipts let an auditor reconstruct
responsibility for a superseded document even after the envelope payload has
been replaced.
"""

from __future__ import annotations

import dataclasses
from typing import Optional

from pycose.keys.ec2 import EC2Key

from .canonical import canonical_bytes, digest_bytes, signature_ref as make_signature_ref
from .cosebridge import build_sign1_cbor, decode_sign1, safe_verify_sign1, signer_kid
from .ledger import HashChainLedger
from .model import ReceiptCheck

RECEIPT_KIND_OLD_DOCUMENT = "old_document_receipt"


@dataclasses.dataclass
class Receipt:
    receipt_id: str
    kind: str
    package_id: str
    revision: int
    payload_digest: str
    signature_ref: str
    signer_kid_hex: str
    custodian_kid_hex: str
    issued_at: str
    claims: dict
    cose_cbor: bytes
    artifact: Optional[str] = None
    ledger_seq: Optional[int] = None

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


def build_receipt(receipt_id: str, package_id: str, revision: int,
                  payload: bytes, signature: bytes, signer_kid: bytes,
                  custodian_kid: bytes, custodian_key: EC2Key,
                  issued_at: str, kind: str = RECEIPT_KIND_OLD_DOCUMENT,
                  extra_claims: Optional[dict] = None) -> Receipt:
    """Create a custodian-signed receipt binding a signature to a revision."""
    payload_digest = digest_bytes(payload)
    sig_ref = make_signature_ref(signature)
    claims = {
        "receipt_id": receipt_id,
        "kind": kind,
        "package_id": package_id,
        "revision": revision,
        "payload_digest": payload_digest,
        "signature_ref": sig_ref,
        "signer_kid_hex": signer_kid.hex(),
        "custodian_kid_hex": custodian_kid.hex(),
        "issued_at": issued_at,
    }
    if extra_claims:
        claims.update(extra_claims)
    cose_cbor = build_sign1_cbor(canonical_bytes(claims), custodian_kid,
                                  custodian_key)
    return Receipt(
        receipt_id=receipt_id,
        kind=kind,
        package_id=package_id,
        revision=revision,
        payload_digest=payload_digest,
        signature_ref=sig_ref,
        signer_kid_hex=signer_kid.hex(),
        custodian_kid_hex=custodian_kid.hex(),
        issued_at=issued_at,
        claims=claims,
        cose_cbor=cose_cbor,
    )


def verify_receipt(receipt: Receipt, keyring, ledger: Optional[HashChainLedger],
                   archived_digests: Optional[dict[tuple[str, int], str]] = None,
                   archived_signature_refs: Optional[dict[str, int]] = None
                   ) -> ReceiptCheck:
    """Verify a receipt's COSE signature, claim consistency and ledger link."""
    archived_digests = archived_digests or {}
    archived_signature_refs = archived_signature_refs or {}
    details: list[str] = []

    cose_valid = False
    cose_detail = ""
    try:
        message = decode_sign1(receipt.cose_cbor)
        custodian_kid = signer_kid(message) or bytes.fromhex(receipt.custodian_kid_hex)
        custodian_key = keyring.get(custodian_kid)
        if custodian_key is None:
            cose_detail = f"custodian key {custodian_kid.hex()} not in keyring"
        else:
            cose_valid, cose_detail = safe_verify_sign1(message, custodian_key)
            if not cose_valid:
                details.append(f"receipt COSE verification failed: {cose_detail}")
    except Exception as exc:  # noqa: BLE001
        details.append(f"receipt COSE decode failed: {type(exc).__name__}: {exc}")

    claims_consistent = False
    try:
        message = decode_sign1(receipt.cose_cbor)
        claims_consistent = message.payload == canonical_bytes(receipt.claims)
        if not claims_consistent:
            details.append("receipt signed payload does not match claims")
    except Exception:
        claims_consistent = False

    cross_ok = True
    expected_digest = archived_digests.get((receipt.package_id, receipt.revision))
    if expected_digest is not None and expected_digest != receipt.payload_digest:
        cross_ok = False
        details.append(
            f"receipt payload digest {receipt.payload_digest} != archived {expected_digest}")
    bound_rev = archived_signature_refs.get(receipt.signature_ref)
    if bound_rev is not None and bound_rev != receipt.revision:
        cross_ok = False
        details.append(
            f"receipt signature ref belongs to revision {bound_rev}, "
            f"receipt claims {receipt.revision}")

    ledger_linked = False
    if ledger is not None:
        event = None
        for candidate in ledger.find("receipt_issued"):
            if candidate.data.get("receipt_id") == receipt.receipt_id:
                event = candidate
                break
        if event is None:
            details.append("no receipt_issued ledger event")
        else:
            ledger_linked = (
                event.data.get("payload_digest") == receipt.payload_digest
                and event.data.get("signature_ref") == receipt.signature_ref
            )
            if receipt.ledger_seq is not None and event.seq != receipt.ledger_seq:
                ledger_linked = False
                details.append(f"ledger seq mismatch: event {event.seq} vs receipt {receipt.ledger_seq}")
            if not ledger_linked:
                details.append("ledger event data does not match receipt claims")
    else:
        details.append("no ledger provided for receipt linkage")

    valid = bool(cose_valid and claims_consistent and cross_ok and ledger_linked)
    return ReceiptCheck(
        receipt_id=receipt.receipt_id,
        kind=receipt.kind,
        package_id=receipt.package_id,
        revision=receipt.revision,
        payload_digest=receipt.payload_digest,
        signature_ref=receipt.signature_ref,
        signer_kid_hex=receipt.signer_kid_hex,
        custodian_kid_hex=receipt.custodian_kid_hex,
        cose_artifact=receipt.artifact,
        cose_signature_valid=cose_valid,
        claims_consistent=claims_consistent,
        ledger_linked=ledger_linked,
        valid=valid,
        detail="; ".join(details),
    )

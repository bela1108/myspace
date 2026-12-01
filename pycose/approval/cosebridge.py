"""Thin bridge over ``pycose`` for the approval audit layer.

All cryptographic operations go through the existing pycose message classes
(``SignMessage`` / ``Sign1Message`` and their ``verify_signature``). This
module also provides assembly helpers used by the synthetic scenario builder
to graft an old COSE_Signature block (a signature produced over the replaced
payload) into a re-sent envelope.
"""

from __future__ import annotations

from typing import Optional

import cbor2

from pycose.headers import Algorithm, KID
from pycose.keys.ec2 import EC2Key
from pycose.messages.sign1message import Sign1Message
from pycose.messages.signmessage import SignMessage
from pycose.messages.signer import CoseSignature

COSE_SIGN_TAG = 98
COSE_SIGN1_TAG = 18
ES256 = "ES256"


def signer_kid(signer: CoseSignature) -> Optional[bytes]:
    value = signer.get_attr(KID)
    return value if isinstance(value, bytes) else None


def signer_algorithm(signer: CoseSignature):
    return signer.get_attr(Algorithm)


def safe_verify_signer(signer: CoseSignature, key: EC2Key
                      ) -> tuple[bool, Optional[str]]:
    """Verify a COSE_Signature; never raise for a bad signature/structure."""
    signer.key = key
    try:
        result = signer.verify_signature()
        return bool(result), None
    except Exception as exc:  # noqa: BLE001 - audit records failures
        return False, f"{type(exc).__name__}: {exc}"


def safe_verify_sign1(message: Sign1Message, key: EC2Key
                     ) -> tuple[bool, Optional[str]]:
    message.key = key
    try:
        return bool(message.verify_signature()), None
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def compute_signer_block(payload: bytes, kid: bytes, key: EC2Key,
                         parent_phdr_encoded: bytes = b"") -> list:
    """Create a ready-to-encode COSE_Signature block over ``payload``.

    The block is ``[protected_header_bytes, unprotected_header_map,
    signature_bytes]`` and is computed through pycose Sig_Structure code.
    """
    parent = SignMessage(phdr={}, payload=payload)
    if parent_phdr_encoded:
        parent._phdr_encoded = parent_phdr_encoded
    signer = CoseSignature(phdr={"ALG": ES256, KID: kid}, key=key)
    parent.signers = [signer]
    signature = signer.compute_signature()
    return [signer.phdr_encoded, {}, signature]


def assemble_sign_package(payload: bytes, signer_blocks: list[list],
                          parent_phdr: bytes = b"",
                          parent_uhdr: Optional[dict] = None,
                          tag: bool = True) -> bytes:
    """Assemble a COSE_Sign (tag 98) CBOR envelope from raw signer blocks."""
    array = [parent_phdr,
             parent_uhdr if parent_uhdr is not None else {},
             payload,
             signer_blocks]
    if tag:
        return cbor2.dumps(cbor2.CBORTag(COSE_SIGN_TAG, array))
    return cbor2.dumps(array)


def extract_raw_signer_blocks(package_cbor: bytes) -> list[list]:
    """Return raw ``[phdr, uhdr, signature]`` blocks of a COSE_Sign."""
    decoded = cbor2.loads(package_cbor)
    value = decoded.value if isinstance(decoded, cbor2.CBORTag) else decoded
    return list(value[3])


def decode_sign_package(package_cbor: bytes) -> SignMessage:
    return SignMessage.decode(package_cbor)


def build_sign1_cbor(claims: bytes, kid: bytes, key: EC2Key) -> bytes:
    """Sign canonical receipt claims with a COSE_Sign1 message."""
    message = Sign1Message(phdr={"ALG": ES256, KID: kid},
                           payload=claims, key=key)
    return message.encode(tag=True, sign=True)


def decode_sign1(cbor_bytes: bytes) -> Sign1Message:
    return Sign1Message.decode(cbor_bytes)

import hashlib
import os

from pycose.evidence import PROTECTED_HEADER, UNPROTECTED_HEADER
from pycose.algorithms import HMAC256
from pycose.headers import Algorithm, ContentType, KID
from pycose.keys import EC2Key
from pycose.keys.cosekey import CoseKey
from pycose.keys.keyparam import KpAlg, KpKeyOps, KpKty, SymKpK
from pycose.keys.keytype import KtySymmetric
from pycose.keys.keyops import MacCreateOp, MacVerifyOp, SignOp, VerifyOp
from pycose.messages import Mac0Message, Sign1Message


def _offline_message(event_id):
    key = EC2Key.generate_key(crv="P_256", optional_params={"ALG": "ES256"})
    key.key_ops = [SignOp, VerifyOp]

    message = Sign1Message(
        phdr={Algorithm: "ES256"},
        uhdr={KID: event_id.encode("utf-8"), ContentType: 1},
        payload=("device-offline:" + event_id).encode("utf-8"))
    message.key = key

    return message.encode(), key


def _field(summary, display_name):
    matches = [field for field in summary["fields"] if field["display_name"] == display_name]
    assert len(matches) == 1
    return matches[0]


def test_evidence_summary_keeps_header_region_and_display_names():
    wire, key = _offline_message("event-1")
    message = Sign1Message.decode(wire)

    summary = message.evidence_summary(wire)

    assert summary["message_type"] == "Sign1Message"
    assert summary["message_reference"] == {
        "source": "original message",
        "algorithm": "sha256",
        "hex": hashlib.sha256(wire).hexdigest(),
    }
    assert summary["protected_header_hex"] == message.phdr_encoded.hex()

    assert _field(summary, "ALG") == {
        "region": PROTECTED_HEADER,
        "region_display_name": "Protected Header",
        "label": 1,
        "display_name": "ALG",
        "value": "ES256",
    }
    assert _field(summary, "KID") == {
        "region": UNPROTECTED_HEADER,
        "region_display_name": "Unprotected Header",
        "label": 4,
        "display_name": "KID",
        "value": {"hex": b"event-1".hex()},
    }
    assert _field(summary, "CONTENT_TYPE")["region"] == UNPROTECTED_HEADER
    assert _field(summary, "CONTENT_TYPE")["value"] == 1


def test_reversed_display_order_does_not_change_evidence_attribution():
    first_wire, _ = _offline_message("event-1")
    second_wire, _ = _offline_message("event-2")

    first = Sign1Message.decode(first_wire)
    second = Sign1Message.decode(second_wire)

    forward = [
        first.evidence_summary(first_wire),
        second.evidence_summary(second_wire),
    ]
    reversed_display = [
        second.evidence_summary(second_wire, reverse_display_order=True),
        first.evidence_summary(first_wire, reverse_display_order=True),
    ]

    assert [entry["message_reference"]["hex"] for entry in reversed_display] == [
        hashlib.sha256(second_wire).hexdigest(),
        hashlib.sha256(first_wire).hexdigest(),
    ]

    for normal, flipped in zip(forward, reversed(reversed_display)):
        assert [field["region"] for field in flipped["fields"]] == \
            list(reversed([field["region"] for field in normal["fields"]]))
        assert {field["display_name"]: field["region"] for field in flipped["fields"]} == \
            {field["display_name"]: field["region"] for field in normal["fields"]}
        assert flipped["message_reference"] == normal["message_reference"]
        assert flipped["protected_header_hex"] == normal["protected_header_hex"]

        for field in flipped["fields"]:
            assert field["region_display_name"] == (
                "Protected Header" if field["region"] == PROTECTED_HEADER else "Unprotected Header")


def test_evidence_summary_can_rebuild_reference_without_original_bytes():
    wire, _ = _offline_message("event-3")
    message = Sign1Message.decode(wire)

    summary = message.evidence_summary()

    assert summary["message_reference"]["source"] == "re-encoded message"
    assert summary["message_reference"]["hex"] == hashlib.sha256(wire).hexdigest()


def test_fallback_reference_covers_the_mac0_authentication_tag():
    key = CoseKey.from_dict({
        KpKty: KtySymmetric,
        SymKpK: os.urandom(32),
        KpAlg: HMAC256,
        KpKeyOps: [MacCreateOp, MacVerifyOp],
    })
    message = Mac0Message(
        phdr={Algorithm: HMAC256},
        uhdr={KID: b"event-4"},
        payload=b"device-offline:event-4",
        key=key)
    wire = message.encode()

    summary = Mac0Message.decode(wire).evidence_summary()

    assert summary["message_reference"]["hex"] == hashlib.sha256(wire).hexdigest()
    assert _field(summary, "KID")["region"] == UNPROTECTED_HEADER

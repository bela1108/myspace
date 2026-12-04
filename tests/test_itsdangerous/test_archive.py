import dataclasses
import json
from typing import Any

import pytest

from itsdangerous.archive import archive_inspect
from itsdangerous.archive import ArchiveReader
from itsdangerous.archive import ArchiveReport
from itsdangerous.archive import CodecRegistry
from itsdangerous.archive import DecoderConfig
from itsdangerous.archive import DecodeStatus
from itsdangerous.archive import RecordStatus
from itsdangerous.archive import SignatureStatus
from itsdangerous.exc import BadPayload
from itsdangerous.serializer import Serializer
from itsdangerous.signer import Signer

CODEC_ID = "myspace-receipt-v1"
SECRET_KEY = "archive-test-secret"
SALT = "archive-test-salt"
RECEIPT = {"receipt_id": "RCPT-0001", "amount_cents": 4200}


@dataclasses.dataclass(frozen=True)
class ReceiptRecord:
    receipt_id: str
    amount_cents: int


class LegacyReceiptCodec:
    """Old self-framing JSON serializer used by the archived receipts."""

    frame = CODEC_ID.encode("ascii") + b"\n"

    def dumps(self, obj: dict[str, Any]) -> bytes:
        envelope = {
            "v": 1,
            "rcpt_id": obj.get("receipt_id", ""),
            "amt": obj.get("amount_cents", 0),
        }
        body = json.dumps(
            envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        return self.frame + body

    def loads(self, payload: bytes) -> dict[str, Any]:
        if not payload.startswith(self.frame):
            raise ValueError(f"not a {CODEC_ID} frame")

        return json.loads(payload[len(self.frame) :].decode("utf-8"))


def parse_receipt(envelope: Any) -> ReceiptRecord:
    if not isinstance(envelope, dict) or envelope.get("v") != 1:
        raise ValueError("unsupported receipt envelope version")

    return ReceiptRecord(str(envelope["rcpt_id"]), int(envelope["amt"]))


def bad_parser(envelope: Any) -> ReceiptRecord:
    raise ValueError("business record is not valid")


@pytest.fixture()
def codec() -> LegacyReceiptCodec:
    return LegacyReceiptCodec()


@pytest.fixture()
def config(codec: LegacyReceiptCodec) -> DecoderConfig:
    return DecoderConfig(
        codec_id=CODEC_ID,
        decoder=codec,
        config_name=type(codec).__name__,
        config_ref="tests.test_archive.LegacyReceiptCodec",
        summary="legacy framed JSON receipt envelope",
    )


@pytest.fixture()
def token(codec: LegacyReceiptCodec) -> bytes:
    return Serializer(SECRET_KEY, salt=SALT, serializer=codec).dumps(RECEIPT)


@pytest.fixture()
def reader(config: DecoderConfig) -> ArchiveReader:
    return ArchiveReader(
        SECRET_KEY,
        salt=SALT,
        codecs=[config],
        record_parser=parse_receipt,
    )


class TestArchiveReader:
    def test_three_stages_publish_business_record(
        self, reader: ArchiveReader, token: bytes, codec: LegacyReceiptCodec
    ) -> None:
        report = reader.inspect(token)

        assert isinstance(report, ArchiveReport)
        assert report.signature.status is SignatureStatus.VALID
        assert report.signature.valid is True
        assert report.signature.signer == "Signer"
        assert report.signature.attempts == 1
        assert report.signature.payload == codec.dumps(RECEIPT)

        assert report.decode.status is DecodeStatus.OK
        assert report.decode.codec_id == CODEC_ID
        assert report.decode.decoder == "LegacyReceiptCodec"
        assert report.decode.data == {
            "v": 1,
            "rcpt_id": "RCPT-0001",
            "amt": 4200,
        }

        assert report.record.status is RecordStatus.READY
        assert report.record.record == ReceiptRecord("RCPT-0001", 4200)
        assert report.publishable_record == ReceiptRecord("RCPT-0001", 4200)
        assert report.accepted is True
        assert reader.read_record(token) == ReceiptRecord("RCPT-0001", 4200)

    def test_stages_are_available_separately(
        self, reader: ArchiveReader, token: bytes
    ) -> None:
        signature = reader.verify_signature(token)
        assert signature.valid is True
        assert signature.payload is not None

        decode = reader.decode_payload(signature.payload)
        assert decode.ok is True

        record = reader.interpret_record(decode.data)
        assert record.ready is True
        assert record.record == ReceiptRecord("RCPT-0001", 4200)

    def test_decoder_retirement_preserves_signature_scope(
        self, config: DecoderConfig, token: bytes
    ) -> None:
        registry = CodecRegistry([config])
        active_reader = ArchiveReader(
            SECRET_KEY, salt=SALT, codecs=registry, record_parser=parse_receipt
        )

        retired = registry.retire(CODEC_ID)
        assert retired is config
        retired_reader = ArchiveReader(
            SECRET_KEY, salt=SALT, codecs=registry, record_parser=parse_receipt
        )

        report = retired_reader.inspect(token)

        assert report.signature_valid is True
        assert report.signature.payload is not None
        assert report.signature.payload.startswith(LegacyReceiptCodec.frame)
        assert report.signature.payload_sha256 is not None

        assert report.decode.status is DecodeStatus.UNKNOWN_CODEC
        assert report.decode.codec_id == CODEC_ID
        assert report.decode.data is None

        recovery = report.recovery
        assert recovery is not None
        assert recovery.codec_id == CODEC_ID
        assert "decoding configuration" in recovery.message.lower()

        assert report.record.status is RecordStatus.NOT_ATTEMPTED
        assert report.publishable_record is None
        assert report.accepted is False

        audit = report.to_audit_dict()
        json.dumps(audit)
        assert audit["accepted"] is False
        assert audit["signature"]["valid"] is True
        assert audit["decode"]["status"] == "unknown_codec"
        assert audit["decode"]["recovery"]["codec_id"] == CODEC_ID

        # The earlier reader snapshotted the registry before retirement.
        assert active_reader.inspect(token).accepted is True

    def test_missing_codec_in_plain_mapping(self, token: bytes) -> None:
        reader = ArchiveReader(SECRET_KEY, salt=SALT, codecs={})
        report = reader.inspect(token)

        assert report.signature_valid is True
        assert report.decode.status is DecodeStatus.UNKNOWN_CODEC
        assert report.recovery is not None
        assert report.recovery.codec_id == CODEC_ID
        assert report.publishable_record is None

    def test_unframed_payload(self, reader: ArchiveReader) -> None:
        outcome = reader.decode_payload(b'{"id": 42}')

        assert outcome.status is DecodeStatus.UNFRAMED
        assert outcome.codec_id is None
        assert outcome.recovery is None

    def test_decoder_exception_is_reported(self) -> None:
        class BrokenCodec:
            def dumps(self, obj: Any) -> bytes:
                return b"broken-v1\n"

            def loads(self, payload: bytes) -> Any:
                raise RuntimeError("codec implementation is gone")

        config = DecoderConfig("broken-v1", BrokenCodec())
        reader = ArchiveReader(SECRET_KEY, salt=SALT, codecs=[config])
        token = Signer(SECRET_KEY, salt=SALT).sign(b"broken-v1\nbody")

        report = reader.inspect(token)

        assert report.signature_valid is True
        assert report.decode.status is DecodeStatus.FAILED
        assert report.decode.decoder == "BrokenCodec"
        assert "RuntimeError" in (report.decode.error or "")
        assert report.publishable_record is None

    def test_record_parser_failure_keeps_earlier_stages(
        self, config: DecoderConfig, token: bytes
    ) -> None:
        reader = ArchiveReader(
            SECRET_KEY, salt=SALT, codecs=[config], record_parser=bad_parser
        )
        report = reader.inspect(token)

        assert report.signature_valid is True
        assert report.decode.ok is True
        assert report.record.status is RecordStatus.INVALID
        assert "ValueError" in (report.record.error or "")
        assert report.publishable_record is None

    def test_record_parser_returning_none_is_invalid(
        self, config: DecoderConfig, token: bytes
    ) -> None:
        reader = ArchiveReader(
            SECRET_KEY,
            salt=SALT,
            codecs=[config],
            record_parser=lambda envelope: None,
        )
        report = reader.inspect(token)

        assert report.record.status is RecordStatus.INVALID
        assert report.publishable_record is None

    def test_bad_signature_is_reported_not_raised(
        self, reader: ArchiveReader, token: bytes
    ) -> None:
        tampered = token.replace(b"RCPT-0001", b"RCPT-0002", 1)
        assert tampered != token

        report = reader.inspect(tampered)

        assert report.signature.status is SignatureStatus.INVALID
        assert report.signature.valid is False
        assert report.signature.payload is None
        assert report.signature.error is not None
        assert report.decode.status is DecodeStatus.NOT_ATTEMPTED
        assert report.record.status is RecordStatus.NOT_ATTEMPTED
        assert report.publishable_record is None

        garbage = reader.inspect(b"this is not a signed token")
        assert garbage.signature.status is SignatureStatus.INVALID
        assert garbage.publishable_record is None

    def test_inspect_many_preserves_order(
        self, reader: ArchiveReader, token: bytes
    ) -> None:
        tampered = token.replace(b"RCPT-0001", b"RCPT-0002", 1)
        reports = reader.inspect_many([token, tampered])

        assert [report.accepted for report in reports] == [True, False]

    def test_key_rotation_keeps_signature_scope(
        self, config: DecoderConfig, codec: LegacyReceiptCodec
    ) -> None:
        old_token = Serializer("old-key", salt=SALT, serializer=codec).dumps(RECEIPT)
        reader = ArchiveReader(
            ["old-key", "new-key"],
            salt=SALT,
            codecs=[config],
            record_parser=parse_receipt,
        )

        report = reader.inspect(old_token)
        assert report.signature_valid is True
        assert report.accepted is True

        new_token = Serializer(
            ["old-key", "new-key"], salt=SALT, serializer=codec
        ).dumps(RECEIPT)
        assert reader.inspect(new_token).accepted is True

    def test_functional_entry_point(self, config: DecoderConfig, token: bytes) -> None:
        report = archive_inspect(
            token,
            SECRET_KEY,
            salt=SALT,
            codecs=[config],
            record_parser=parse_receipt,
        )

        assert report.accepted is True
        assert report.publishable_record == ReceiptRecord("RCPT-0001", 4200)

    def test_report_is_immutable(self, reader: ArchiveReader, token: bytes) -> None:
        report = reader.inspect(token)

        with pytest.raises(dataclasses.FrozenInstanceError):
            report.token_sha256 = "mutated"  # type: ignore[misc]

        with pytest.raises(dataclasses.FrozenInstanceError):
            report.signature.status = SignatureStatus.INVALID  # type: ignore[misc]

        with pytest.raises((AttributeError, TypeError)):
            report.accepted = False  # type: ignore[misc]

    def test_invalid_codec_id_rejected(self, codec: LegacyReceiptCodec) -> None:
        with pytest.raises(ValueError):
            DecoderConfig("bad codec id!", codec)

    def test_ordinary_loads_keeps_original_behavior(
        self, token: bytes, codec: LegacyReceiptCodec
    ) -> None:
        # The stock JSON serializer does not understand the legacy frame.
        with pytest.raises(BadPayload):
            Serializer(SECRET_KEY, salt=SALT).loads(token)

        # The legacy serializer path still works for the issuer.
        legacy_serializer = Serializer(SECRET_KEY, salt=SALT, serializer=codec)
        assert legacy_serializer.loads(token) == {
            "v": 1,
            "rcpt_id": RECEIPT["receipt_id"],
            "amt": RECEIPT["amount_cents"],
        }

        # Default JSON signing/loading is untouched.
        default_serializer = Serializer(SECRET_KEY, salt=SALT)
        signed = default_serializer.dumps({"ok": True})
        assert default_serializer.loads(signed) == {"ok": True}

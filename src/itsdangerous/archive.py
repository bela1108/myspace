"""Read-only archival inspection for legacy signed receipts.

The regular :meth:`~itsdangerous.serializer.Serializer.loads` combines
signature verification and payload deserialization in one call and raises
as soon as the configured serializer cannot understand the payload. That
is the correct behavior for ordinary request/response cycles, but an
archive that ingests batches of old receipts has to keep the trust
layers apart:

1. **Signature verification** proves that the encoded payload has not
   been tampered with and was produced by a trusted key. This layer
   keeps its meaning even when the payload codec has been retired.
2. **Payload decoding** identifies the self-describing format framing and
   uses a registered :class:`DecoderConfig` to turn the signed bytes into
   the old serialized envelope.
3. **Business record interpretation** maps the decoded envelope to the
   typed record that downstream archive systems understand.

:class:`ArchiveReader` is the explicit, read-only entry point for this
workflow. It never mutates archived tokens and returns an immutable
:class:`ArchiveReport` describing every stage. Material that cannot be
decoded or interpreted is never exposed as a business record: the
downstream gate :attr:`ArchiveReport.publishable_record` stays ``None``.
When a decoder is missing the report carries a
:class:`DecoderRecovery` that names the decoding configuration that must
be found and restored.

The behavior of :meth:`~itsdangerous.serializer.Serializer.loads` is
unchanged; this module is an additional entry point.
"""

from __future__ import annotations

import collections.abc as cabc
import dataclasses
import enum
import hashlib
import re
import types
import typing as t

from .encoding import want_bytes
from .exc import BadSignature
from .serializer import _PDataSerializer
from .serializer import is_text_serializer
from .serializer import Serializer
from .signer import Signer

__all__ = [
    "ArchiveReader",
    "ArchiveReport",
    "CodecRegistry",
    "DecodeOutcome",
    "DecodeStatus",
    "DecoderConfig",
    "DecoderRecovery",
    "RecordOutcome",
    "RecordStatus",
    "SignatureCheck",
    "SignatureStatus",
    "archive_inspect",
]

#: Accepted shape of a codec id used as the first framing line of a
#: self-describing legacy payload.
_CODEC_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


class SignatureStatus(str, enum.Enum):
    """Outcome of the signature verification stage."""

    VALID = "valid"
    INVALID = "invalid"


class DecodeStatus(str, enum.Enum):
    """Outcome of the payload decoding stage."""

    OK = "ok"
    UNKNOWN_CODEC = "unknown_codec"
    UNFRAMED = "unframed"
    FAILED = "failed"
    NOT_ATTEMPTED = "not_attempted"


class RecordStatus(str, enum.Enum):
    """Outcome of the business record interpretation stage."""

    READY = "ready"
    INVALID = "invalid"
    NOT_ATTEMPTED = "not_attempted"


@dataclasses.dataclass(frozen=True, slots=True)
class DecoderConfig:
    """The decoding configuration for one legacy payload format.

    ``codec_id`` is both the stable identifier written as the first
    framing line of a signed payload and the key used in a
    :class:`CodecRegistry`. Recovering a retired decoder means restoring
    this configuration (the framed format conventions and the decoder
    object's ``loads`` callable); it does not mean rotating the signing
    key or re-signing the receipt.

    :param codec_id: Stable format identifier, for example
        ``"myspace-receipt-v1"``.
    :param decoder: Object with a ``loads`` method (and usually a
        ``dumps`` method) that understands the legacy serialization.
    :param config_name: Human-readable name of the configuration, such
        as the decoder class name. Defaults to the decoder class name.
    :param config_ref: Dotted reference or catalog path used to locate
        the configuration when it has been retired.
    :param summary: Short reviewer-facing description of the format.
    """

    codec_id: str
    decoder: _PDataSerializer[t.Any]
    config_name: str | None = None
    config_ref: str | None = None
    summary: str = ""

    def __post_init__(self) -> None:
        if not _CODEC_ID_RE.fullmatch(self.codec_id):
            raise ValueError(f"Invalid codec id {self.codec_id!r}.")

        if self.config_name is None:
            object.__setattr__(self, "config_name", type(self.decoder).__name__)


class CodecRegistry(cabc.Mapping[str, DecoderConfig]):
    """Catalog of active :class:`DecoderConfig` objects.

    Codec configuration changes go through the explicit :meth:`register`
    and :meth:`retire` methods; the mapping interface itself is read
    only. The archive reader takes a snapshot of the mapping it is
    given, so retiring a codec does not change a reader that was
    already built. Build a new :class:`ArchiveReader` from the updated
    registry to inspect the retired-format token.
    """

    def __init__(
        self,
        configs: cabc.Mapping[str, DecoderConfig]
        | cabc.Iterable[DecoderConfig]
        | None = None,
    ) -> None:
        self._configs: dict[str, DecoderConfig] = {}

        if configs is None:
            return

        if isinstance(configs, cabc.Mapping):
            for config in configs.values():
                self.register(config)
        else:
            for config in configs:
                self.register(config)

    def register(self, config: DecoderConfig) -> None:
        """Add or replace the configuration for ``config.codec_id``."""
        self._configs[config.codec_id] = config

    def retire(self, codec_id: str) -> DecoderConfig | None:
        """Remove a decoder configuration and return it, if present.

        This is the operational "decoder retirement" action: the format
        tag remains readable from signed payloads, but the archive can
        no longer decode that format until the configuration is restored.
        """
        return self._configs.pop(codec_id, None)

    def __getitem__(self, key: str) -> DecoderConfig:
        return self._configs[key]

    def __iter__(self) -> t.Iterator[str]:
        return iter(self._configs)

    def __len__(self) -> int:
        return len(self._configs)


@dataclasses.dataclass(frozen=True, slots=True)
class DecoderRecovery:
    """Directions for a reviewer to recover a missing decoding config.

    The report contains this when the signature is valid but the payload
    format has no registered :class:`DecoderConfig`.
    """

    codec_id: str
    config_name: str | None
    config_ref: str | None
    message: str

    def to_dict(self) -> dict[str, t.Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True, slots=True)
class SignatureCheck:
    """Result of stage 1, signature verification.

    When :attr:`valid` is true, :attr:`payload` is the exact encoded
    payload bytes covered by the valid signature. Those bytes define the
    still-trustworthy scope of the signature layer and are retained for
    the audit trail even if decoding fails.
    """

    status: SignatureStatus
    payload: bytes | None
    signer: str | None
    attempts: int
    error: str | None

    @property
    def valid(self) -> bool:
        return self.status is SignatureStatus.VALID

    @property
    def payload_sha256(self) -> str | None:
        if self.payload is None:
            return None

        return hashlib.sha256(self.payload).hexdigest()


@dataclasses.dataclass(frozen=True, slots=True)
class DecodeOutcome:
    """Result of stage 2, payload decoding.

    ``data`` is the decoded legacy envelope (or whatever the decoder
    returned); it is not yet a business record and is never published
    downstream on its own.
    """

    status: DecodeStatus
    codec_id: str | None
    decoder: str | None
    data: t.Any
    error: str | None
    recovery: DecoderRecovery | None

    @property
    def ok(self) -> bool:
        return self.status is DecodeStatus.OK


@dataclasses.dataclass(frozen=True, slots=True)
class RecordOutcome:
    """Result of stage 3, business record interpretation."""

    status: RecordStatus
    record: t.Any
    error: str | None

    @property
    def ready(self) -> bool:
        return self.status is RecordStatus.READY


@dataclasses.dataclass(frozen=True, slots=True)
class ArchiveReport:
    """Immutable, three-stage inspection result for one archived token.

    Use :attr:`publishable_record` as the only downstream boundary:
    it is the interpreted business record only when signature
    verification, payload decoding, and record interpretation all
    succeed. Otherwise it is ``None`` and no unrecognized material is
    released.
    """

    token_sha256: str
    signature: SignatureCheck
    decode: DecodeOutcome
    record: RecordOutcome

    @property
    def signature_valid(self) -> bool:
        return self.signature.valid

    @property
    def recovery(self) -> DecoderRecovery | None:
        return self.decode.recovery

    @property
    def publishable_record(self) -> t.Any:
        if self.signature.valid and self.decode.ok and self.record.ready:
            return self.record.record

        return None

    @property
    def accepted(self) -> bool:
        """Whether the token passed every stage and may be published."""
        return self.publishable_record is not None

    def to_audit_dict(self) -> dict[str, t.Any]:
        """Return a JSON-serializable summary for audit logs."""
        signature = self.signature
        decode = self.decode
        record = self.record

        return {
            "token_sha256": self.token_sha256,
            "accepted": self.accepted,
            "signature": {
                "status": signature.status.value,
                "valid": signature.valid,
                "signer": signature.signer,
                "attempts": signature.attempts,
                "payload_length": (
                    len(signature.payload) if signature.payload is not None else None
                ),
                "payload_sha256": signature.payload_sha256,
                "error": signature.error,
            },
            "decode": {
                "status": decode.status.value,
                "codec_id": decode.codec_id,
                "decoder": decode.decoder,
                "error": decode.error,
                "recovery": (
                    decode.recovery.to_dict() if decode.recovery is not None else None
                ),
            },
            "record": {
                "status": record.status.value,
                "record_type": type(record.record).__name__ if record.ready else None,
                "error": record.error,
            },
        }


class _VerifyOnlySerializer:
    """Minimal serializer used to build the signature verifier chain.

    The archive entry only uses the signer chain (the same
    :class:`~itsdangerous.signer.Signer` selection and key rotation as
    :meth:`Serializer.loads`); it never calls this object's ``loads``.
    """

    def dumps(self, obj: t.Any, /) -> bytes:
        if isinstance(obj, (str, bytes)):
            return want_bytes(obj)

        return b""

    def loads(self, payload: bytes, /) -> t.Any:
        return payload


def _read_codec_id(payload: bytes) -> str | None:
    """Read the ``<codec_id>\n`` routing line of a framed payload.

    The routing line is a lightweight identification convention; the
    registered decoder still receives the complete verified payload and
    owns its internal format.
    """
    newline = payload.find(b"\n")

    if newline <= 0:
        return None

    tag = payload[:newline]

    try:
        codec_id = tag.decode("ascii")
    except UnicodeDecodeError:
        return None

    if _CODEC_ID_RE.fullmatch(codec_id) is None:
        return None

    return codec_id


class ArchiveReader:
    """Explicit read-only entry point for inspecting archived receipts.

    Construct one reader with the signing key (or key rotation list),
    the active :class:`DecoderConfig` catalog, and an optional
    ``record_parser`` that turns decoded envelopes into business
    records. Then call :meth:`inspect` for each token. The three stages
    are also available separately as :meth:`verify_signature`,
    :meth:`decode_payload`, and :meth:`interpret_record`.

    The reader snapshots the codec mapping at construction and never
    writes to tokens or registries. Data problems are reported through
    :class:`ArchiveReport` instead of being raised, so a batch scan can
    continue.

    :param secret_key: Key or list of keys (oldest to newest) used to
        verify signatures, same as :class:`Serializer`.
    :param salt: Signing salt, must match the issuer's salt.
    :param codecs: Active decoder configurations as a
        :class:`CodecRegistry`, a mapping of codec id to config, or an
        iterable of :class:`DecoderConfig`.
    :param record_parser: Callable mapping a decoded envelope to a
        business record. Exceptions mark the record stage invalid.
    :param signer: Signer class to use, same as :class:`Serializer`.
    :param signer_kwargs: Keyword arguments for the signer class.
    :param fallback_signers: Fallback signer parameters, same as
        :class:`Serializer`.
    """

    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        *,
        codecs: cabc.Mapping[str, DecoderConfig]
        | cabc.Iterable[DecoderConfig]
        | None = None,
        record_parser: cabc.Callable[[t.Any], t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ) -> None:
        self._verifier = Serializer(
            secret_key,
            salt=salt,
            serializer=_VerifyOnlySerializer(),
            signer=signer,
            signer_kwargs=signer_kwargs,
            fallback_signers=fallback_signers,
        )
        self._codecs: cabc.Mapping[str, DecoderConfig] = self._coerce_codecs(codecs)
        self._record_parser = record_parser

    @staticmethod
    def _coerce_codecs(
        codecs: cabc.Mapping[str, DecoderConfig] | cabc.Iterable[DecoderConfig] | None,
    ) -> dict[str, DecoderConfig]:
        if codecs is None:
            return {}

        if isinstance(codecs, cabc.Mapping):
            return dict(codecs)

        return {config.codec_id: config for config in codecs}

    @property
    def codecs(self) -> cabc.Mapping[str, DecoderConfig]:
        """Immutable snapshot of the decoder configurations in use."""
        return types.MappingProxyType(self._codecs)

    def verify_signature(self, token: str | bytes) -> SignatureCheck:
        """Stage 1: verify the signature layer of a signed token.

        Uses the same signer chain (including key rotation and fallback
        signers) as :meth:`Serializer.loads`. Returns a
        :class:`SignatureCheck`; a bad or missing signature is reported
        rather than raised.
        """
        raw = want_bytes(token)
        last_error: BadSignature | None = None
        attempts = 0

        for signer in self._verifier.iter_unsigners():
            attempts += 1

            try:
                payload = signer.unsign(raw)
            except BadSignature as error:
                last_error = error
                continue

            return SignatureCheck(
                status=SignatureStatus.VALID,
                payload=payload,
                signer=type(signer).__name__,
                attempts=attempts,
                error=None,
            )

        return SignatureCheck(
            status=SignatureStatus.INVALID,
            payload=None,
            signer=None,
            attempts=attempts,
            error=(
                str(last_error)
                if last_error is not None
                else "No signer accepted the token."
            ),
        )

    def decode_payload(self, payload: bytes | bytearray) -> DecodeOutcome:
        """Stage 2: identify the format and decode verified payload bytes.

        A payload whose codec id has no registered
        :class:`DecoderConfig` returns ``UNKNOWN_CODEC`` together with a
        :class:`DecoderRecovery`. A registered decoder that raises
        returns ``FAILED``. Decoding problems are reported, not raised.
        """
        data = bytes(payload)
        codec_id = _read_codec_id(data)

        if codec_id is None:
            return DecodeOutcome(
                status=DecodeStatus.UNFRAMED,
                codec_id=None,
                decoder=None,
                data=None,
                error="Payload has no readable ``<codec_id>\\n`` framing line.",
                recovery=None,
            )

        config = self._codecs.get(codec_id)

        if config is None:
            return DecodeOutcome(
                status=DecodeStatus.UNKNOWN_CODEC,
                codec_id=codec_id,
                decoder=None,
                data=None,
                error=(
                    f"No decoding configuration is registered for codec "
                    f"{codec_id!r}; the decoder may have been retired."
                ),
                recovery=DecoderRecovery(
                    codec_id=codec_id,
                    config_name=None,
                    config_ref=None,
                    message=(
                        f"Recover the decoding configuration registered under "
                        f"{codec_id!r} (its framing convention and decoder "
                        f"loads callable), then replay this archive entry. "
                        f"The signing key and the signed receipt do not need "
                        f"to be recovered."
                    ),
                ),
            )

        decoder = config.decoder
        decoder_name = config.config_name or type(decoder).__name__

        try:
            if is_text_serializer(decoder):
                decoded = decoder.loads(data.decode("utf-8"))
            else:
                decoded = decoder.loads(data)
        except Exception as error:
            return DecodeOutcome(
                status=DecodeStatus.FAILED,
                codec_id=codec_id,
                decoder=decoder_name,
                data=None,
                error=f"{type(error).__name__}: {error}",
                recovery=None,
            )

        return DecodeOutcome(
            status=DecodeStatus.OK,
            codec_id=codec_id,
            decoder=decoder_name,
            data=decoded,
            error=None,
            recovery=None,
        )

    def interpret_record(self, decoded: t.Any) -> RecordOutcome:
        """Stage 3: map a decoded envelope to a business record.

        With no ``record_parser`` configured the stage is
        ``NOT_ATTEMPTED``. A parser exception or ``None`` result marks
        the record ``INVALID`` so a bad business record never reaches
        downstream.
        """
        if self._record_parser is None:
            return RecordOutcome(
                status=RecordStatus.NOT_ATTEMPTED,
                record=None,
                error="No record parser is configured.",
            )

        try:
            record = self._record_parser(decoded)
        except Exception as error:
            return RecordOutcome(
                status=RecordStatus.INVALID,
                record=None,
                error=f"{type(error).__name__}: {error}",
            )

        if record is None:
            return RecordOutcome(
                status=RecordStatus.INVALID,
                record=None,
                error="Record parser returned None.",
            )

        return RecordOutcome(
            status=RecordStatus.READY,
            record=record,
            error=None,
        )

    def inspect(self, token: str | bytes) -> ArchiveReport:
        """Run all three stages for one token and return an
        :class:`ArchiveReport`.

        This is the explicit read-only archive entry. It does not raise
        for token, signature, codec, or record problems; inspect the
        report stages and :attr:`ArchiveReport.publishable_record`.
        """
        raw = want_bytes(token)
        token_sha256 = hashlib.sha256(raw).hexdigest()
        signature = self.verify_signature(raw)

        if not signature.valid or signature.payload is None:
            return ArchiveReport(
                token_sha256=token_sha256,
                signature=signature,
                decode=DecodeOutcome(
                    status=DecodeStatus.NOT_ATTEMPTED,
                    codec_id=None,
                    decoder=None,
                    data=None,
                    error=(
                        "Signature layer is invalid; payload decoding "
                        "was not attempted."
                    ),
                    recovery=None,
                ),
                record=RecordOutcome(
                    status=RecordStatus.NOT_ATTEMPTED,
                    record=None,
                    error=(
                        "Signature layer is invalid; record interpretation "
                        "was not attempted."
                    ),
                ),
            )

        decode = self.decode_payload(signature.payload)

        if decode.ok:
            record = self.interpret_record(decode.data)
        else:
            record = RecordOutcome(
                status=RecordStatus.NOT_ATTEMPTED,
                record=None,
                error=(
                    "Payload was not decoded; business record "
                    "interpretation was not attempted."
                ),
            )

        return ArchiveReport(
            token_sha256=token_sha256,
            signature=signature,
            decode=decode,
            record=record,
        )

    def inspect_many(self, tokens: cabc.Iterable[str | bytes]) -> list[ArchiveReport]:
        """Inspect a batch of tokens, preserving input order."""
        return [self.inspect(token) for token in tokens]

    def read_record(self, token: str | bytes) -> t.Any:
        """Return the downstream-ready business record, or ``None``.

        Convenience boundary over :meth:`inspect`; call
        :meth:`inspect` when the auditor needs the stage details.
        """
        return self.inspect(token).publishable_record


def archive_inspect(
    token: str | bytes,
    secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
    salt: str | bytes | None = b"itsdangerous",
    *,
    codecs: cabc.Mapping[str, DecoderConfig]
    | cabc.Iterable[DecoderConfig]
    | None = None,
    record_parser: cabc.Callable[[t.Any], t.Any] | None = None,
    signer: type[Signer] | None = None,
    signer_kwargs: dict[str, t.Any] | None = None,
    fallback_signers: list[
        dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
    ]
    | None = None,
) -> ArchiveReport:
    """One-shot read-only archive inspection; see :class:`ArchiveReader`."""
    reader = ArchiveReader(
        secret_key,
        salt=salt,
        codecs=codecs,
        record_parser=record_parser,
        signer=signer,
        signer_kwargs=signer_kwargs,
        fallback_signers=fallback_signers,
    )

    return reader.inspect(token)

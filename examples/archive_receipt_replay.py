#!/usr/bin/env python3
"""Replay legacy itsdangerous receipt archives through the read-only
archive entry point.

The scenario:

1. A batch of receipts was signed years ago by a legacy serializer,
   :class:`LegacyReceiptCodecV1`, whose payload is a self-describing
   ``myspace-receipt-v1`` framed JSON envelope.
2. The archive entry (:class:`~itsdangerous.archive.ArchiveReader`)
   separates signature verification, payload decoding, and business
   record interpretation. With the legacy decoding configuration still
   registered, the receipt is verified, decoded, and interpreted into a
   downstream-ready ``ReceiptRecord``.
3. The legacy decoder is then simulated as retired (its
   ``DecoderConfig`` is removed from the active registry). The signature
   layer still verifies and its valid payload scope is retained, but the
   report flags ``unknown_codec`` and tells the reviewer exactly which
   decoding configuration to recover. No unrecognized material is
   published downstream.

Run from a checkout with either the installed package or the bundled
virtualenv::

    .venv/bin/python examples/archive_receipt_replay.py
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from itsdangerous import Serializer  # noqa: E402
from itsdangerous.archive import ArchiveReader  # noqa: E402
from itsdangerous.archive import CodecRegistry  # noqa: E402
from itsdangerous.archive import DecoderConfig  # noqa: E402
from itsdangerous.archive import DecodeStatus  # noqa: E402
from itsdangerous.archive import RecordStatus  # noqa: E402
from itsdangerous.exc import BadPayload  # noqa: E402

SECRET_KEY = "archive-receipt-demo-secret-key"
SALT = "myspace.archive.receipts"
CODEC_ID = "myspace-receipt-v1"


@dataclasses.dataclass(frozen=True)
class ReceiptRecord:
    """Modern business record expected by the archive downstream."""

    receipt_id: str
    tenant_id: str
    amount_cents: int
    currency: str
    issued_at: str
    receipt_kind: str


class LegacyReceiptCodecV1:
    """The retired old serializer for receipt envelopes (format v1).

    Frame layout: ``<codec_id>\n`` followed by a compact JSON envelope
    using the old short field names (``rcpt_id``, ``tenant_id``,
    ``amt``, ``ccy``, ``ts``, ``type``).
    """

    codec_id = CODEC_ID
    frame = CODEC_ID.encode("ascii") + b"\n"

    def dumps(self, obj: dict) -> bytes:
        envelope = {
            "v": 1,
            "rcpt_id": obj.get("receipt_id", ""),
            "tenant_id": obj.get("tenant_id", ""),
            "amt": obj.get("amount_cents", 0),
            "ccy": obj.get("currency", ""),
            "ts": obj.get("issued_at", ""),
            "type": obj.get("receipt_kind", ""),
        }
        body = json.dumps(
            envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        return self.frame + body

    def loads(self, payload: bytes | str) -> dict:
        if isinstance(payload, str):
            payload = payload.encode("utf-8")

        if not payload.startswith(self.frame):
            raise ValueError(f"payload is not a {CODEC_ID} frame")

        return json.loads(payload[len(self.frame) :].decode("utf-8"))


def interpret_receipt(envelope: object) -> ReceiptRecord:
    """Stage 3 parser: legacy envelope dict -> modern ReceiptRecord."""
    if not isinstance(envelope, dict) or envelope.get("v") != 1:
        raise ValueError("unsupported legacy receipt envelope version")

    try:
        return ReceiptRecord(
            receipt_id=str(envelope["rcpt_id"]),
            tenant_id=str(envelope["tenant_id"]),
            amount_cents=int(envelope["amt"]),
            currency=str(envelope["ccy"]),
            issued_at=str(envelope["ts"]),
            receipt_kind=str(envelope["type"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"malformed legacy receipt envelope: {error}") from error


def _rule(char: str = "=", width: int = 78) -> str:
    return char * width


def _render_report(title: str, report, config: DecoderConfig | None = None) -> str:
    lines: list[str] = [
        _rule(),
        title,
        _rule("-"),
        f"令牌 SHA-256 : {report.token_sha256}",
    ]

    signature = report.signature
    if signature.valid:
        lines.append(
            f"[1/3] 签名验证  : 通过  signer={signature.signer} "
            f"尝试签名器数={signature.attempts}"
        )
        if signature.payload is not None:
            digest = hashlib.sha256(signature.payload).hexdigest()[:16]
            lines.append(
                f"        已验证载荷保留: {len(signature.payload)} 字节, "
                f"payload-sha256={digest}... (签名层有效范围)"
            )
    else:
        lines.append(f"[1/3] 签名验证  : 不通过  诊断={signature.error}")

    decode_status_cn = {
        DecodeStatus.OK: "解码成功",
        DecodeStatus.UNKNOWN_CODEC: "未识别格式 / 解码器已退役",
        DecodeStatus.UNFRAMED: "缺少可读的格式帧标识",
        DecodeStatus.FAILED: "解码器执行失败",
        DecodeStatus.NOT_ATTEMPTED: "未执行（签名层未通过）",
    }
    decode = report.decode
    lines.append(
        f"[2/3] 载荷解码  : {decode_status_cn[decode.status]} "
        f"codec_id={decode.codec_id}"
        + (f" decoder={decode.decoder}" if decode.decoder else "")
    )
    if decode.error:
        lines.append(f"        诊断: {decode.error}")

    record_status_cn = {
        RecordStatus.READY: "业务记录解释完成",
        RecordStatus.INVALID: "业务记录解释失败",
        RecordStatus.NOT_ATTEMPTED: "未执行",
    }
    record = report.record
    lines.append(f"[3/3] 记录解释  : {record_status_cn[record.status]}")
    if record.error:
        lines.append(f"        诊断: {record.error}")

    if report.accepted:
        lines.append("下游发布闸门 : 放行 —— 仅发布已解释的业务记录")
        lines.append(
            "        下游记录: "
            + json.dumps(
                dataclasses.asdict(report.publishable_record),
                ensure_ascii=False,
                indent=2,
            ).replace("\n", "\n        ")
        )
    else:
        lines.append(
            "下游发布闸门 : 拦截 —— publishable_record=None，未识别材料不会发布给下游"
        )

    recovery = report.recovery
    if recovery is not None:
        lines.append("")
        lines.append(
            "* 审阅员待办：需要找回的是【解码配置】，不是密钥，也不是回执原件 *"
        )
        lines.append(f"  - 配置标识 codec_id : {recovery.codec_id}")
        if config is not None:
            lines.append(f"  - 配置名称           : {config.config_name}")
            if config.config_ref:
                lines.append(f"  - 配置引用           : {config.config_ref}")
            if config.summary:
                lines.append(f"  - 格式说明           : {config.summary}")
        lines.append(f"  - 归档入口指引       : {recovery.message}")
        lines.append(
            "  - 恢复动作           : 从归档配置库或版本历史找回该 DecoderConfig"
            "（帧约定 + 旧序列化器 loads），重新注册后重放本归档入口。"
        )

    return "\n".join(lines)


def main() -> int:
    legacy_codec = LegacyReceiptCodecV1()
    legacy_config = DecoderConfig(
        codec_id=CODEC_ID,
        decoder=legacy_codec,
        config_name=type(legacy_codec).__name__,
        config_ref="examples/archive_receipt_replay.py::LegacyReceiptCodecV1",
        summary="旧版回执格式: 帧头 myspace-receipt-v1 + 紧凑 JSON 旧字段信封",
    )

    # Step 1: sign a verifiable receipt with the old serializer.
    issuer = Serializer(SECRET_KEY, salt=SALT, serializer=legacy_codec)
    receipt = {
        "receipt_id": "RCPT-2026-056-0001",
        "tenant_id": "myspace-archive",
        "amount_cents": 12800,
        "currency": "CNY",
        "issued_at": "2026-12-05T09:30:00+08:00",
        "receipt_kind": "subscription",
    }
    token = issuer.dumps(receipt)
    assert isinstance(token, bytes)

    print(_rule())
    print("旧版 itsdangerous 回执归档重放：旧序列化器签出 → 三阶段归档 → 解码器退役")
    print(_rule())
    preview = token[:96].decode("ascii", errors="replace")
    print(
        f"旧序列化器签出的令牌（前 96 字节）:\n  {preview}"
        f"{' …' if len(token) > 96 else ''}"
    )

    # Step 2: ordinary loads keeps its original behavior (default JSON
    # cannot understand the legacy framed format -> BadPayload).
    ordinary = Serializer(SECRET_KEY, salt=SALT)
    try:
        ordinary.loads(token)
    except BadPayload as error:
        print(
            f"\n[对照] 普通 Serializer.loads 保持原行为: 抛出 BadPayload —— "
            f"{error.message}"
        )
    else:
        raise AssertionError("ordinary loads should not understand the legacy frame")

    # Step 3: archive entry with the legacy decoding configuration active.
    active_registry = CodecRegistry([legacy_config])
    archive_reader = ArchiveReader(
        SECRET_KEY,
        salt=SALT,
        codecs=active_registry,
        record_parser=interpret_receipt,
    )
    ok_report = archive_reader.inspect(token)
    print()
    print(
        _render_report(
            "场景 A：解码配置在位（旧解码器仍可用）", ok_report, legacy_config
        )
    )
    assert ok_report.accepted
    record = ok_report.publishable_record
    assert isinstance(record, ReceiptRecord)
    assert record.receipt_id == receipt["receipt_id"]

    # Step 4: simulate decoder retirement by removing the config.
    retired = active_registry.retire(CODEC_ID)
    assert retired is not None
    retired_reader = ArchiveReader(
        SECRET_KEY,
        salt=SALT,
        codecs=active_registry,
        record_parser=interpret_receipt,
    )
    stale_report = retired_reader.inspect(token)
    print()
    print(
        _render_report(
            "场景 B：模拟解码器退役（活动配置中已移除）", stale_report, legacy_config
        )
    )
    assert stale_report.signature_valid is True
    assert stale_report.decode.status is DecodeStatus.UNKNOWN_CODEC
    assert stale_report.recovery is not None
    assert stale_report.recovery.codec_id == CODEC_ID
    assert stale_report.publishable_record is None
    assert stale_report.record.status is RecordStatus.NOT_ATTEMPTED

    print()
    print("场景 B 结构化审计摘要 (ArchiveReport.to_audit_dict):")
    print(json.dumps(stale_report.to_audit_dict(), ensure_ascii=False, indent=2))

    # Step 5: tampered token contrast - the signature gate stays closed.
    tampered = token.replace(b"RCPT-2026-056-0001", b"RCPT-2026-056-0002", 1)
    assert tampered != token
    bad_report = archive_reader.inspect(tampered)
    print()
    print(_render_report("场景 C：篡改令牌对照（签名层失败）", bad_report))
    assert not bad_report.signature_valid
    assert bad_report.publishable_record is None

    print()
    print(_rule())
    print("结论: 签名层有效范围在解码器退役后仍被保留并可审计；归档入口只输出")
    print("      解码配置恢复指引 (DecoderConfig: myspace-receipt-v1)，未识别")
    print("      材料不发布给下游；普通 loads 的行为保持不变。")
    print(_rule())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

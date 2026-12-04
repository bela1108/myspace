"""离线 COSE 对象维护声明复查工具。

场景:检验设备离线保存两份 COSE Sign1 对象(基准对象 + 维护后对象),
维护记录声明"只调整了未受保护的展示字段"。本脚本利用 pycose 的消息
与 header 表示做受控比较,把两份对象之间的差异分成三类清单:

1. 可解释字段变更:落在维护声明范围内的未受保护展示字段;
2. 持有签名能力者可确认的变化:受保护头、payload、签名等被 COSE
   Sig_structure 覆盖的部分,只有持有签名密钥的一方才能产生仍能
   通过验签的新版本;
3. 未知扩展:未在 pycose 属性注册表中的 header 标签,审核者无法
   解释其语义,只能列出并核对是否发生变化。

脚本合成两组合成本地对象:
- 第一组只改未受保护的展示备注(维护声明应当被认可);
- 第二组改了受保护的发布时间并重新签名(维护声明应当被拒绝)。
"""

from __future__ import annotations

import json
from pathlib import Path

from pycose.algorithms import Es256
from pycose.headers import Algorithm, ContentType, CoseHeaderAttribute, KID
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.keys.keyops import SignOp, VerifyOp
from pycose.keys.keyparam import KpAlg, KpKeyOps, KpKid
from pycose.messages import Sign1Message

ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"

VENDOR_EXTENSION_LABEL = -70099

ISSUED_AT_ORIGINAL = 1733500000
ISSUED_AT_SHIFTED = 1733600000

NOTE_ORIGINAL = "设备状态正常"
NOTE_UPDATED = "设备状态正常(例行巡检,备注更新)"


@CoseHeaderAttribute.register_attribute()
class IssuedAt(CoseHeaderAttribute):
    identifier = -70001
    fullname = "ISSUED_AT"


@CoseHeaderAttribute.register_attribute()
class DisplayNote(CoseHeaderAttribute):
    identifier = -70002
    fullname = "DISPLAY_NOTE"


DECLARED_DISPLAY_FIELDS = {DisplayNote}


def build_device_key() -> EC2Key:
    return EC2Key.generate_key(
        crv=P256,
        optional_params={
            KpKid: b"device-001",
            KpAlg: Es256,
            KpKeyOps: [SignOp, VerifyOp],
        },
    )


def build_baseline(key: EC2Key) -> bytes:
    msg = Sign1Message(
        phdr={
            Algorithm: Es256,
            KID: b"device-001",
            ContentType: "application/inspection-record",
            IssuedAt: ISSUED_AT_ORIGINAL,
        },
        uhdr={
            DisplayNote: NOTE_ORIGINAL,
            VENDOR_EXTENSION_LABEL: b"vendor-ext-v1",
        },
        payload=json.dumps(
            {"device": "device-001", "reading": 42.7, "unit": "MPa"},
            ensure_ascii=False,
        ).encode("utf-8"),
        key=key,
    )
    return msg.encode()


def make_display_only_variant(base_bytes: bytes) -> bytes:
    msg = Sign1Message.decode(base_bytes)
    uhdr = dict(msg.uhdr)
    uhdr[DisplayNote] = NOTE_UPDATED
    msg.uhdr = uhdr
    return msg.encode(sign=False)


def make_retimed_variant(base_bytes: bytes, key: EC2Key) -> bytes:
    msg = Sign1Message.decode(base_bytes)
    phdr = dict(msg.phdr)
    phdr[IssuedAt] = ISSUED_AT_SHIFTED
    msg.phdr = phdr
    msg.key = key
    return msg.encode(sign=True)


def _is_known_attribute(attr) -> bool:
    return isinstance(attr, type) and issubclass(attr, CoseHeaderAttribute)


def _fmt_attr(attr) -> str:
    if _is_known_attribute(attr):
        return attr.fullname
    return f"未知标签({attr!r})"


def _fmt_value(value) -> str:
    fullname = getattr(value, "fullname", None)
    if fullname:
        return fullname
    if isinstance(value, bytes):
        if len(value) <= 16:
            return "0x" + value.hex()
        return f"0x{value[:16].hex()}…(共{len(value)}字节)"
    return repr(value)


def _diff_headers(base_hdr: dict, candidate_hdr: dict) -> list:
    diffs = []
    for attr in dict.fromkeys(list(base_hdr) + list(candidate_hdr)):
        base_has = attr in base_hdr
        candidate_has = attr in candidate_hdr
        if base_has and candidate_has and base_hdr[attr] == candidate_hdr[attr]:
            continue
        diffs.append(
            {
                "attribute": attr,
                "base": base_hdr[attr] if base_has else "<缺失>",
                "candidate": candidate_hdr[attr] if candidate_has else "<缺失>",
            }
        )
    return diffs


def _collect_unknown_extensions(base: Sign1Message, candidate: Sign1Message) -> list:
    found = {}
    for label, msg in (("基准对象", base), ("维护后对象", candidate)):
        for bucket_name, hdr in (("受保护头", msg.phdr), ("未受保护头", msg.uhdr)):
            for attr, value in hdr.items():
                if _is_known_attribute(attr):
                    continue
                entry = found.setdefault(attr, {"bucket": bucket_name, "values": {}})
                entry["values"][label] = value
    extensions = []
    for attr, entry in found.items():
        values = entry["values"]
        same = len(values) == 2 and values["基准对象"] == values["维护后对象"]
        extensions.append(
            {
                "attribute": attr,
                "bucket": entry["bucket"],
                "unchanged": same,
                "values": values,
            }
        )
    return extensions


def compare_objects(base_bytes: bytes, candidate_bytes: bytes, verify_key: EC2Key) -> dict:
    base = Sign1Message.decode(base_bytes)
    candidate = Sign1Message.decode(candidate_bytes)

    candidate.key = verify_key
    try:
        candidate_signature_valid = candidate.verify_signature()
    except Exception:
        candidate_signature_valid = False

    phdr_diffs = _diff_headers(base.phdr, candidate.phdr)
    uhdr_diffs = _diff_headers(base.uhdr, candidate.uhdr)
    payload_changed = base.payload != candidate.payload
    signature_changed = base.signature != candidate.signature

    explainable = [d for d in uhdr_diffs if d["attribute"] in DECLARED_DISPLAY_FIELDS]
    unexplained_unprotected = [
        d for d in uhdr_diffs if d["attribute"] not in DECLARED_DISPLAY_FIELDS
    ]

    signer_confirmable = list(phdr_diffs)
    if payload_changed:
        signer_confirmable.append(
            {"attribute": "PAYLOAD", "base": base.payload, "candidate": candidate.payload}
        )
    if signature_changed:
        signer_confirmable.append(
            {"attribute": "SIGNATURE", "base": base.signature, "candidate": candidate.signature}
        )

    unknown_extensions = _collect_unknown_extensions(base, candidate)
    unknown_changed = [e for e in unknown_extensions if not e["unchanged"]]

    claim_accepted = (
        not signer_confirmable
        and not unexplained_unprotected
        and not unknown_changed
    )

    return {
        "candidate_signature_valid": candidate_signature_valid,
        "explainable": explainable,
        "unexplained_unprotected": unexplained_unprotected,
        "signer_confirmable": signer_confirmable,
        "unknown_extensions": unknown_extensions,
        "claim_accepted": claim_accepted,
    }


def render_report(title: str, report: dict) -> str:
    lines = [f"## {title}", ""]
    lines.append(
        f"维护后对象验签结果: {'通过' if report['candidate_signature_valid'] else '未通过'}"
    )
    lines.append("")

    lines.append("清单 1 - 可解释字段变更(维护声明覆盖的未受保护展示字段):")
    if report["explainable"]:
        for diff in report["explainable"]:
            lines.append(
                f"  - {_fmt_attr(diff['attribute'])}: "
                f"{_fmt_value(diff['base'])} -> {_fmt_value(diff['candidate'])}"
            )
    else:
        lines.append("  - (无)")
    lines.append("")

    lines.append("清单 2 - 持有签名能力者可确认的变化(受签名覆盖的结构):")
    if report["signer_confirmable"]:
        for diff in report["signer_confirmable"]:
            attr = diff["attribute"]
            name = attr if isinstance(attr, str) else _fmt_attr(attr)
            lines.append(
                f"  - {name}: "
                f"{_fmt_value(diff['base'])} -> {_fmt_value(diff['candidate'])}"
            )
        if report["candidate_signature_valid"]:
            lines.append("  注:维护后对象验签通过,上述变化只能由持有签名密钥的一方产生。")
        else:
            lines.append("  注:维护后对象验签未通过,上述变化属于未经授权的篡改。")
    else:
        lines.append("  - (无)")
    lines.append("")

    lines.append("清单 3 - 未知扩展(未注册的 header 标签):")
    if report["unknown_extensions"]:
        for ext in report["unknown_extensions"]:
            state = "两份对象一致" if ext["unchanged"] else "两份对象不一致"
            rendered = {
                label: _fmt_value(value) for label, value in ext["values"].items()
            }
            lines.append(
                f"  - {_fmt_attr(ext['attribute'])} @ {ext['bucket']}: {state} {rendered}"
            )
    else:
        lines.append("  - (无)")
    lines.append("")

    if report["unexplained_unprotected"]:
        lines.append("额外发现 - 声明范围外的未受保护字段变更:")
        for diff in report["unexplained_unprotected"]:
            lines.append(
                f"  - {_fmt_attr(diff['attribute'])}: "
                f"{_fmt_value(diff['base'])} -> {_fmt_value(diff['candidate'])}"
            )
        lines.append("")

    verdict = "认可维护声明" if report["claim_accepted"] else "拒绝维护声明"
    lines.append(f"结论:{verdict}")
    return "\n".join(lines)


def main() -> None:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    key = build_device_key()

    base = build_baseline(key)
    group_a = make_display_only_variant(base)
    group_b = make_retimed_variant(base, key)

    (ARTIFACTS_DIR / "base.cose").write_bytes(base)
    (ARTIFACTS_DIR / "group_a_display_only.cose").write_bytes(group_a)
    (ARTIFACTS_DIR / "group_b_retimed.cose").write_bytes(group_b)

    reports = [
        render_report(
            "第一组:仅调整未受保护的展示备注",
            compare_objects(base, group_a, key),
        ),
        render_report(
            "第二组:受保护发布时间被更换(并重新签名)",
            compare_objects(base, group_b, key),
        ),
    ]
    output = "\n\n".join(reports)
    (ARTIFACTS_DIR / "audit_report.txt").write_text(output + "\n", encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()

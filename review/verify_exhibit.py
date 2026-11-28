#!/usr/bin/env python3
"""Public-key verification and exact text-boundary report for the exhibit.

Only ``review/exhibit.pub.asc`` is loaded here.  The signed cleartext is located
inside the composite exhibit, verified, and then split into whole paragraphs so
that every citation can be re-read from a half-open character range.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pgpy import PGPKey, PGPMessage  # noqa: E402
from pgpy.types import Armorable  # noqa: E402

HERE = Path(__file__).resolve().parent
EXHIBIT = HERE / "exhibit.eml"
PUBLIC_KEY = HERE / "exhibit.pub.asc"
JSON_OUT = HERE / "report.json"
MD_OUT = HERE / "REPORT.md"

BEGIN_SIGNED = "-----BEGIN PGP SIGNED MESSAGE-----\n"
END_SIGNED = "-----END PGP SIGNATURE-----\n"


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def line_span(text: str, start: int, end: int) -> tuple[int, int]:
    """Return the 1-based, inclusive line span touched by ``text[start:end]``."""
    if not 0 <= start < end <= len(text):
        raise ValueError(f"invalid half-open range [{start}, {end}) for text of length {len(text)}")
    return text.count("\n", 0, start) + 1, text.count("\n", 0, end - 1) + 1


def make_range(text: str, start: int, end: int) -> dict[str, Any]:
    line_start, line_end = line_span(text, start, end)
    byte_start = len(text[:start].encode("utf-8"))
    byte_end = len(text[:end].encode("utf-8"))
    return {
        "char_start": start,
        "char_end": end,
        "char_length": end - start,
        "byte_start": byte_start,
        "byte_end": byte_end,
        "byte_length": byte_end - byte_start,
        "line_start": line_start,
        "line_end": line_end,
        "slice_sha256": sha256_text(text[start:end]),
    }


def paragraph_spans(segment: str) -> Iterable[tuple[int, int]]:
    """Yield paragraph ranges separated by blank lines, excluding separators."""
    index = 0
    length = len(segment)
    while index < length:
        while index < length and segment[index] == "\n":
            index += 1
        if index >= length:
            return

        stop = segment.find("\n\n", index)
        if stop < 0:
            stop = length
            while stop > index and segment[stop - 1] == "\n":
                stop -= 1

        if stop > index:
            yield index, stop
        index = stop


def collect_paragraphs(
    text: str,
    *,
    segment_start: int,
    segment_end: int,
    role: str,
    prefix: str,
    provenance: str,
    provenance_zh: str,
) -> list[dict[str, Any]]:
    paragraphs = []
    for number, (local_start, local_end) in enumerate(paragraph_spans(text[segment_start:segment_end]), 1):
        start = segment_start + local_start
        end = segment_start + local_end
        value = text[start:end]
        paragraphs.append(
            {
                "id": f"{prefix}{number}",
                "role": role,
                "provenance": provenance,
                "provenance_zh": provenance_zh,
                "signed": role == "signed_body",
                "signature_status": "获签" if role == "signed_body" else "未获签",
                "text": value,
                "char_start": start,
                "char_end": end,
                "char_length": end - start,
                "line_start": line_span(text, start, end)[0],
                "line_end": line_span(text, start, end)[1],
                "sha256": sha256_text(value),
            }
        )
    return paragraphs


def signature_metadata(public_key: PGPKey, message: PGPMessage, verification: Any) -> dict[str, Any]:
    if len(message.signatures) != 1:
        raise SystemExit(f"expected exactly one signature, found {len(message.signatures)}")
    signature = message.signatures[0]
    return {
        "public_key_path": str(PUBLIC_KEY.relative_to(ROOT)),
        "public_key_fingerprint": str(public_key.fingerprint),
        "public_key_keyid": str(public_key.fingerprint.keyid),
        "public_key_algorithm": public_key.key_algorithm.name,
        "verified": bool(verification),
        "verification_method": "PGPy PGPKey.verify with a public key only",
        "private_key_loaded": False,
        "signature_count": len(message.signatures),
        "good_signature_count": len(list(verification.good_signatures)),
        "bad_signature_count": len(list(verification.bad_signatures)),
        "signature": {
            "signer_keyid": str(signature.signer),
            "type": signature.type.name,
            "hash_algorithm": signature.hash_algorithm.name,
            "created": signature.created.astimezone(timezone.utc).isoformat(),
            "expired": bool(signature.is_expired),
        },
    }


def build_report() -> dict[str, Any]:
    raw_bytes = EXHIBIT.read_bytes()
    text = raw_bytes.decode("utf-8")

    block_start = text.index(BEGIN_SIGNED)
    block_end = text.index(END_SIGNED, block_start) + len(END_SIGNED)
    block = text[block_start:block_end]

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        message = PGPMessage.from_blob(block)
        composite_message = PGPMessage.from_blob(text)
        public_key, _ = PGPKey.from_file(str(PUBLIC_KEY))
        verification = public_key.verify(message)
        composite_verification = public_key.verify(composite_message)

    signed_text = message.message
    if not isinstance(signed_text, str):
        raise SystemExit("expected cleartext message text")

    unarmored = Armorable.ascii_unarmor(block)
    raw_cleartext = unarmored["cleartext"]
    if raw_cleartext != signed_text:
        raise SystemExit("this report expects an exhibit without dash-escaped cleartext lines")

    body_start = block_start + block.index(raw_cleartext)
    body_end = body_start + len(raw_cleartext)

    if text[body_start:body_end] != signed_text:
        raise SystemExit("cleartext boundary does not round-trip to the signed text")
    if not text[body_end:block_end].startswith("\n" + "-----BEGIN PGP SIGNATURE-----\n"):
        raise SystemExit("unexpected separator between cleartext and signature armor")
    if composite_message.message != signed_text:
        raise SystemExit("parsing the whole exhibit did not isolate the signed cleartext")
    if not verification or not composite_verification:
        raise SystemExit("public-key verification failed")

    scopes = {
        "annotation_before": make_range(text, 0, block_start),
        "signed_cleartext": make_range(text, body_start, body_end),
        "annotation_after": make_range(text, block_end, len(text)),
        "armor_before_body": make_range(text, block_start, body_start),
        "armor_signature": make_range(text, body_end, block_end),
    }
    ordered = (
        scopes["annotation_before"]["char_end"]
        <= scopes["signed_cleartext"]["char_start"]
        <= scopes["signed_cleartext"]["char_end"]
        <= scopes["annotation_after"]["char_start"]
    )
    if not ordered:
        raise SystemExit("before/signed/after ranges are not ordered")

    before_paragraphs = collect_paragraphs(
        text,
        segment_start=0,
        segment_end=block_start,
        role="annotation_before",
        prefix="B",
        provenance="agent_annotation_before_signed_block",
        provenance_zh="代理附注：签署块之前（armor 之外）",
    )
    signed_paragraphs = collect_paragraphs(
        text,
        segment_start=body_start,
        segment_end=body_end,
        role="signed_body",
        prefix="S",
        provenance="pgp_signed_cleartext",
        provenance_zh="PGP 签署正文（cleartext，armor 之内）",
    )
    after_paragraphs = collect_paragraphs(
        text,
        segment_start=block_end,
        segment_end=len(text),
        role="annotation_after",
        prefix="A",
        provenance="agent_annotation_after_signed_block",
        provenance_zh="代理附注：签署块之后（armor 之外）",
    )

    paragraphs = before_paragraphs + signed_paragraphs + after_paragraphs
    for order, paragraph in enumerate(paragraphs, 1):
        paragraph["order"] = order
        paragraph["overlaps_signed_cleartext"] = not (
            paragraph["char_end"] <= body_start or paragraph["char_start"] >= body_end
        )
        if paragraph["signed"]:
            local_start = signed_text.find(paragraph["text"])
            if local_start < 0:
                raise SystemExit(f"signed paragraph {paragraph['id']} is not present in the signed text")
            local_end = local_start + len(paragraph["text"])
            if signed_text[local_start:local_end] != paragraph["text"]:
                raise SystemExit(f"signed paragraph {paragraph['id']} does not round-trip locally")
            paragraph["signed_text_char_start"] = local_start
            paragraph["signed_text_char_end"] = local_end
            paragraph["signed_text_sha256"] = paragraph["sha256"]
            paragraph["in_signed_cleartext"] = True
        else:
            paragraph["in_signed_cleartext"] = paragraph["text"] in signed_text
            if paragraph["in_signed_cleartext"]:
                raise SystemExit(f"annotation paragraph {paragraph['id']} unexpectedly occurs in the signed text")

    testimony = []
    for number, paragraph in enumerate(
        (p for p in signed_paragraphs if p["text"].startswith("Finding ")), 1
    ):
        quote = paragraph["text"]
        local_start = paragraph["signed_text_char_start"]
        local_end = paragraph["signed_text_char_end"]
        if text[paragraph["char_start"]:paragraph["char_end"]] != quote:
            raise SystemExit("testimony does not round-trip from the exhibit")
        if signed_text[local_start:local_end] != quote:
            raise SystemExit("testimony does not round-trip from the signed text")
        testimony.append(
            {
                "id": f"T{number}",
                "paragraph_id": paragraph["id"],
                "signed": True,
                "signature_status": "获签",
                "quote": quote,
                "exhibit_range": {
                    "char_start": paragraph["char_start"],
                    "char_end": paragraph["char_end"],
                    "line_start": paragraph["line_start"],
                    "line_end": paragraph["line_end"],
                },
                "signed_text_range": {
                    "char_start": local_start,
                    "char_end": local_end,
                },
                "sha256": paragraph["sha256"],
                "sha256_canonical_crlf": hashlib.sha256(
                    re.sub(r"\r?\n", "\r\n", quote).encode("utf-8")
                ).hexdigest(),
                "readback_ok": True,
            }
        )

    if len(testimony) < 3:
        raise SystemExit("expected at least three signed testimony lines")

    canonical_signed = re.sub(r"\r?\n", "\r\n", signed_text)
    signed_short_text = {
        "basis": "PGP cleartext after armor removal and dash-unescaping",
        "char_length": len(signed_text),
        "byte_length": len(signed_text.encode("utf-8")),
        "line_count": signed_text.count("\n") + (0 if signed_text.endswith("\n") else 1),
        "text": signed_text,
        "sha256_lf": sha256_text(signed_text),
        "sha256_canonical_crlf": hashlib.sha256(canonical_signed.encode("utf-8")).hexdigest(),
        "dash_unescaping_present": raw_cleartext != signed_text,
        "range_in_exhibit": scopes["signed_cleartext"],
    }

    paragraph_readback = []
    for paragraph in paragraphs:
        actual = text[paragraph["char_start"]:paragraph["char_end"]]
        ok = actual == paragraph["text"] and sha256_text(actual) == paragraph["sha256"]
        paragraph_readback.append({"id": paragraph["id"], "ok": ok})
        if not ok:
            raise SystemExit(f"paragraph {paragraph['id']} failed readback")

    testimony_readback = []
    for item in testimony:
        actual_exhibit = text[item["exhibit_range"]["char_start"]:item["exhibit_range"]["char_end"]]
        actual_signed = signed_text[item["signed_text_range"]["char_start"]:item["signed_text_range"]["char_end"]]
        ok = actual_exhibit == item["quote"] == actual_signed
        testimony_readback.append({"id": item["id"], "ok": ok})
        if not ok:
            raise SystemExit(f"testimony {item['id']} failed readback")

    report = {
        "schema": "pgp-cleartext-exhibit-report/v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "exhibit": {
            "path": str(EXHIBIT.relative_to(ROOT)),
            "encoding": "utf-8",
            "line_endings": "LF",
            "char_length": len(text),
            "byte_length": len(raw_bytes),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        },
        "indexing": {
            "char_offsets": "0-based, half-open, Unicode code points in the UTF-8-decoded text",
            "byte_offsets": "0-based, half-open, UTF-8 bytes",
            "line_numbers": "1-based, inclusive",
        },
        "public_verification": signature_metadata(public_key, message, verification),
        "composite_verification": {
            "whole_exhibit_parses": True,
            "whole_exhibit_verified": bool(composite_verification),
            "parsed_message_equals_signed_cleartext": composite_message.message == signed_text,
        },
        "scope": {
            **scopes,
            "ordered": ordered,
            "order_statement": "annotation_before.end <= signed_cleartext.start <= signed_cleartext.end <= annotation_after.start",
        },
        "signed_short_text": signed_short_text,
        "paragraphs": paragraphs,
        "testimony": testimony,
        "readback": {
            "all_ok": True,
            "paragraphs": paragraph_readback,
            "testimony": testimony_readback,
        },
    }
    return report


def range_cell(value: dict[str, Any]) -> str:
    return f"[{value['char_start']}, {value['char_end']})"


def line_cell(value: dict[str, Any]) -> str:
    if value["line_start"] == value["line_end"]:
        return str(value["line_start"])
    return f"{value['line_start']}-{value['line_end']}"


def line_number_cell(line_start: int, line_end: int) -> str:
    return str(line_start) if line_start == line_end else f"{line_start}-{line_end}"


def render_markdown(report: dict[str, Any]) -> str:
    scopes = report["scope"]
    paragraphs = report["paragraphs"]
    public = report["public_verification"]
    signed = report["signed_short_text"]

    lines = [
        "# PGP 签署邮件证物复核报告",
        "",
        f"证物：`{report['exhibit']['path']}`（UTF-8 / LF，{report['exhibit']['char_length']} 字符 / {report['exhibit']['byte_length']} 字节）",
        "",
        "## 结论",
        "",
        f"- 公开验证：{'通过' if public['verified'] else '失败'}；仅使用公钥 `{public['public_key_path']}`，未加载私钥。",
        "- 签名生成使用仓库内测试私钥；复核报告只加载公钥。",
        f"- 签署正文范围：字符 `{range_cell(scopes['signed_cleartext'])}`，行 `{line_cell(scopes['signed_cleartext'])}`。",
        f"- 正文前附注范围：字符 `{range_cell(scopes['annotation_before'])}`，行 `{line_cell(scopes['annotation_before'])}`；标记为**未获签**。",
        f"- 正文后附注范围：字符 `{range_cell(scopes['annotation_after'])}`，行 `{line_cell(scopes['annotation_after'])}`；标记为**未获签**。",
        "- 正文外观察均不在实际签署的 cleartext 中，因此不得作为签署证词引用。",
        f"- 证词共 {len(report['testimony'])} 行，全部取自签署正文并可回读。",
        "",
        "## 文本坐标约定",
        "",
        "- 字符范围：UTF-8 解码后文本上的 0 基、半开区间 `[start, end)`。",
        "- 字节范围：同一文本的 UTF-8 字节偏移，0 基、半开区间。",
        "- 行号：1 基、闭区间；范围末行以最后一个字符所在行为准。",
        "- 证词表中的“签署短文本字符”相对于 `report.json` 的 `signed_short_text.text`（dash-unescape 后的 cleartext）。",
        "",
        "## 公开验证",
        "",
        "| 项目 | 值 |",
        "| --- | --- |",
        f"| 公钥指纹 | `{public['public_key_fingerprint']}` |",
        f"| 公钥 Key ID | `{public['public_key_keyid']}` |",
        f"| 算法 | {public['public_key_algorithm']} |",
        f"| 签名类型 | {public['signature']['type']} |",
        f"| 哈希算法 | {public['signature']['hash_algorithm']} |",
        f"| 签名时间 | {public['signature']['created']} |",
        f"| 有效签名数 | {public['good_signature_count']} |",
        f"| 无效签名数 | {public['bad_signature_count']} |",
        f"| 整个证物解析 | {'通过' if report['composite_verification']['whole_exhibit_parses'] else '失败'}；解析后消息等于签署正文：{report['composite_verification']['parsed_message_equals_signed_cleartext']} |",
        "",
        "## 范围与先后",
        "",
        "| 区域 | 状态 | 字符范围 | 字节范围 | 行范围 | SHA-256（截断） |",
        "| --- | --- | --- | --- | --- | --- |",
    ]

    scope_rows = [
        ("正文前附注", "未获签", scopes["annotation_before"]),
        ("签署正文（cleartext）", "获签", scopes["signed_cleartext"]),
        ("正文后附注", "未获签", scopes["annotation_after"]),
        ("armor：正文之前", "未获签", scopes["armor_before_body"]),
        ("armor：签名部分", "未获签", scopes["armor_signature"]),
    ]
    for label, status, scope in scope_rows:
        lines.append(
            f"| {label} | {status} | `{range_cell(scope)}` | `[{scope['byte_start']}, {scope['byte_end']})` | `{line_cell(scope)}` | `{scope['slice_sha256'][:16]}...` |"
        )

    lines += [
        "",
        f"顺序断言：`{scopes['order_statement']}` → `{str(scopes['ordered']).lower()}`。",
        "",
        "## 整段来源",
        "",
        "| ID | 顺序 | 来源 | 获签？ | 字符范围 | 行范围 | SHA-256（截断） |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for paragraph in paragraphs:
        lines.append(
            f"| {paragraph['id']} | {paragraph['order']} | {paragraph['provenance_zh']} | {paragraph['signature_status']} | `{range_cell(paragraph)}` | `{line_cell(paragraph)}` | `{paragraph['sha256'][:16]}...` |"
        )

    lines += ["", "### 各段原文", ""]
    for paragraph in paragraphs:
        lines += [
            f"**{paragraph['id']}**（{paragraph['signature_status']}，字符 `{range_cell(paragraph)}`，行 `{line_cell(paragraph)}`）",
            "",
            "```text",
            paragraph["text"],
            "```",
            "",
        ]

    lines += [
        "## 证词（仅取自签署正文）",
        "",
    ]
    for item in report["testimony"]:
        lines += [
            f"**{item['id']}** ← 段落 `{item['paragraph_id']}`；证物字符 `[{item['exhibit_range']['char_start']}, {item['exhibit_range']['char_end']})`，行 `{line_number_cell(item['exhibit_range']['line_start'], item['exhibit_range']['line_end'])}`；签署短文本字符 `[{item['signed_text_range']['char_start']}, {item['signed_text_range']['char_end']})`；规范 CRLF SHA-256 `{item['sha256_canonical_crlf']}`。",
            "",
            f"> {item['quote']}",
            "",
        ]

    lines += [
        "## 实际签过的短文本",
        "",
        f"- 字符数：{signed['char_length']}；行数：{signed['line_count']}。",
        f"- 原始签署文本（LF）SHA-256：`{signed['sha256_lf']}`。",
        f"- 规范化为 CRLF 后 SHA-256：`{signed['sha256_canonical_crlf']}`。",
        f"- 是否发生 dash-unescape：{str(signed['dash_unescaping_present']).lower()}。",
        "",
        "```text",
        signed["text"].rstrip("\n"),
        "```",
        "",
        "## 正文外观察（未获签）",
        "",
    ]
    for paragraph in (p for p in paragraphs if not p["signed"]):
        lines += [
            f"- `{paragraph['id']}`（字符 `{range_cell(paragraph)}`，行 `{line_cell(paragraph)}`）：**未获签**；位于签署正文之外，且不出现在实际签署文本中。",
            f"  > {paragraph['text'].replace(chr(10), ' ')}",
        ]

    lines += [
        "",
        "## 回读方法",
        "",
        "```python",
        "from pathlib import Path",
        f"text = Path('{report['exhibit']['path']}').read_bytes().decode('utf-8')",
        f"print(text[{scopes['signed_cleartext']['char_start']}:{scopes['signed_cleartext']['char_end']}])",
        "```",
        "",
        "只读公钥复核：",
        "",
        "```python",
        "from pgpy import PGPKey, PGPMessage",
        f"pub, _ = PGPKey.from_file('{public['public_key_path']}')",
        f"msg = PGPMessage.from_blob(Path('{report['exhibit']['path']}').read_bytes())",
        "print('verified:', bool(pub.verify(msg)), 'type:', msg.type)",
        "```",
        "",
        "机器可读版本见 `review/report.json`；重新生成报告：`.venv/bin/python review/verify_exhibit.py`。",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    report = build_report()
    JSON_OUT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    MD_OUT.write_text(render_markdown(report), encoding="utf-8")
    print("public verification: OK")
    print(f"signed cleartext: {range_cell(report['scope']['signed_cleartext'])} (lines {line_cell(report['scope']['signed_cleartext'])})")
    print(f"before annotation: {range_cell(report['scope']['annotation_before'])}")
    print(f"after annotation:  {range_cell(report['scope']['annotation_after'])}")
    print(f"wrote {JSON_OUT.relative_to(ROOT)} and {MD_OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

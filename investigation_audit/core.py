# -*- coding: utf-8 -*-
"""Core offline consistency audit logic.

The auditor compares two copies of a signed JSON document and separates three
independent questions:

1. Carrier layer -- did the bytes/serialization change (indentation, key
   order, Unicode escaping, trailing newline)? JSON semantics may be identical.
2. Canonical layer -- did any field covered by the signature change? Per the
   ``signedjson`` format the signed message is
   ``encode_canonical_json(document without "signatures" and without
   "unsigned")``. A change here breaks signature portability.
3. Material layer -- the protected ``materials`` list declares supporting
   artifacts (relative path + SHA-256). The received bundle must contain every
   declared file with matching bytes.

Values of sensitive/hidden paths are never emitted into results or reports;
they are replaced by a type marker and a short SHA-256 digest.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from canonicaljson import encode_canonical_json

from signedjson.sign import SignatureVerifyException, verify_signed_json

JsonDict = Dict[str, Any]

# Stable classification codes (consumed by the CLI, tests and the report)

CARRIER_IDENTICAL = "CARRIER_IDENTICAL_BYTES"
CARRIER_SERIALIZATION_ONLY = "CARRIER_SERIALIZATION_DIFFERS"
CARRIER_UNSIGNED_DIFFERS = "CARRIER_UNSIGNED_FIELDS_DIFFER"
CARRIER_PROTECTED_PARSE_DIFF = "CARRIER_PROTECTED_CONTENT_DIFFERS"

CANONICAL_IDENTICAL = "CANONICAL_OBJECT_IDENTICAL"
CANONICAL_DIFFERS = "CANONICAL_OBJECT_DIFFERS"

SIG_VALID_BOTH = "SIGNATURE_VALID_FOR_BOTH_COPIES"
SIG_VALID_BASE_ONLY = "SIGNATURE_VALID_FOR_BASE_COPY_ONLY"
SIG_VALID_OTHER_ONLY = "SIGNATURE_VALID_FOR_OTHER_COPY_ONLY"
SIG_INVALID_BOTH = "SIGNATURE_INVALID_FOR_BOTH_COPIES"
SIG_MISSING = "SIGNATURE_BLOCK_MISSING"

MATERIALS_COMPLETE = "DECLARED_MATERIALS_COMPLETE"
MATERIALS_INCOMPLETE = "DECLARED_MATERIALS_INCOMPLETE"
MATERIALS_NONE_DECLARED = "NO_MATERIALS_DECLARED"
MATERIALS_NOT_CHECKED = "MATERIALS_NOT_CHECKED"

VERDICT_SAME_PROOF = "VERDICT_SAME_PROOF_CONSISTENT"
VERDICT_NOT_REUSABLE = "VERDICT_CANONICAL_DIVERGENCE_SIGNATURE_NOT_REUSABLE"
VERDICT_DIFFERENT_SIGNED_OBJECTS = "VERDICT_DIFFERENT_OBJECTS_EACH_SIGNED"
VERDICT_MATERIALS_INCOMPLETE = "VERDICT_DECLARED_MATERIALS_INCOMPLETE"
VERDICT_SIGNATURE_INVALID = "VERDICT_SIGNATURE_INVALID"
VERDICT_INCONCLUSIVE = "VERDICT_INCONCLUSIVE"

DEFAULT_REDACT_PATTERNS: Tuple[str, ...] = (
    r"(?i)(sealed|secret|secrets|hidden|private|token|tokens|password|"
    r"passwd|credential|credentials)",
)

BEIJING_TZ = timezone(timedelta(hours=8))
UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")


# Hashing / parsing helpers

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def short_digest(data: bytes, length: int = 16) -> str:
    return sha256_hex(data)[:length]


def now_beijing_iso() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m-%dT%H:%M:%S+08:00")


def read_json_document(path: Path) -> Tuple[bytes, JsonDict, str]:
    """Read a JSON file as raw bytes, decoded text and parsed object."""
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("JSON top-level value in %s is not an object" % path)
    return raw, obj, text


def signed_projection(obj: JsonDict) -> JsonDict:
    """Return exactly the object that ``signedjson`` signs/verifies."""
    return {key: value for key, value in obj.items()
            if key not in ("signatures", "unsigned")}


def canonical_bytes(obj: JsonDict) -> bytes:
    return encode_canonical_json(signed_projection(obj))


# Carrier profiling

def _object_key_orders(text: str) -> List[Dict[str, Any]]:
    orders: List[Dict[str, Any]] = []

    def pairs_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        keys = [key for key, _value in pairs]
        orders.append({"keys": keys, "sorted": keys == sorted(keys)})
        return dict(pairs)

    json.loads(text, object_pairs_hook=pairs_hook)
    return orders


def detect_indent(text: str) -> str:
    indents = set()
    uses_tab = False
    for line in text.splitlines():
        stripped = line.lstrip(" \t")
        if not stripped:
            continue
        leading = line[: len(line) - len(stripped)]
        if "\t" in leading:
            uses_tab = True
        elif leading:
            indents.add(len(leading))
    if uses_tab:
        return "tab"
    if not indents:
        return "compact"
    return str(min(indents))


def carrier_profile(path: Path, raw: bytes, text: str) -> JsonDict:
    orders = _object_key_orders(text)
    root_keys = orders[-1]["keys"] if orders else []
    return {
        "file_name": Path(path).name,
        "path": str(path),
        "byte_length": len(raw),
        "sha256": sha256_hex(raw),
        "sha256_short": short_digest(raw, 12),
        "trailing_newline": text.endswith("\n"),
        "indent": detect_indent(text),
        "uses_unicode_escapes": bool(UNICODE_ESCAPE_RE.search(text)),
        "contains_raw_utf8": any(byte >= 0x80 for byte in raw),
        "root_key_order": root_keys,
        "total_json_objects": len(orders),
        "objects_with_custom_key_order": sum(
            1 for order in orders if not order["sorted"]),
    }


# Structural diff + redaction

class DiffEntry:
    def __init__(self, path: str, op: str, before: Any, after: Any) -> None:
        self.path = path
        self.op = op
        self.before = before
        self.after = after

    def to_dict(self, patterns: Sequence[re.Pattern] = ()) -> JsonDict:
        if is_sensitive_pointer(self.path, patterns):
            return {
                "path": self.path,
                "op": self.op,
                "before": redact_value(self.before),
                "after": redact_value(self.after),
                "hidden": True,
            }
        return {
            "path": self.path,
            "op": self.op,
            "before": self.before,
            "after": self.after,
            "hidden": False,
        }


def diff_values(before: Any, after: Any, path: str = "") -> List[DiffEntry]:
    entries: List[DiffEntry] = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after)):
            child_path = "%s/%s" % (path, key)
            if key not in before:
                entries.append(DiffEntry(child_path, "added", None, after[key]))
            elif key not in after:
                entries.append(DiffEntry(child_path, "removed", before[key], None))
            else:
                entries.extend(diff_values(before[key], after[key], child_path))
    elif isinstance(before, list) and isinstance(after, list):
        for index in range(max(len(before), len(after))):
            child_path = "%s[%d]" % (path, index)
            if index >= len(before):
                entries.append(DiffEntry(child_path, "added", None, after[index]))
            elif index >= len(after):
                entries.append(DiffEntry(child_path, "removed", before[index], None))
            else:
                entries.extend(diff_values(before[index], after[index], child_path))
    elif before != after or type(before) is not type(after):
        entries.append(DiffEntry(path or "/", "changed", before, after))
    return entries


def compile_redact_patterns(patterns: Sequence[str]) -> List[re.Pattern]:
    compiled = []
    for pattern in patterns:
        try:
            compiled.append(re.compile(pattern))
        except re.error:
            compiled.append(re.compile(re.escape(pattern), re.IGNORECASE))
    return compiled


def pointer_segments(pointer: str) -> List[str]:
    if not pointer or pointer == "/":
        return []
    return pointer.lstrip("/").split("/")


def is_sensitive_pointer(pointer: str, patterns: Sequence[re.Pattern]) -> bool:
    for segment in pointer_segments(pointer):
        for pattern in patterns:
            if pattern.search(segment):
                return True
    return False


def redact_value(value: Any) -> Optional[JsonDict]:
    if value is None:
        return None
    try:
        digest_input = encode_canonical_json(value)
    except Exception:  # pragma: no cover - defensive for odd values
        digest_input = str(value).encode("utf-8", "replace")
    return {
        "redacted": True,
        "value_type": type(value).__name__,
        "sha256_12": short_digest(digest_input, 12),
    }


def find_redacted_subtrees(obj: Any, patterns: Sequence[re.Pattern],
                           prefix: str = "") -> List[JsonDict]:
    found: List[JsonDict] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            pointer = "%s/%s" % (prefix, key)
            if any(pattern.search(str(key)) for pattern in patterns):
                try:
                    digest_input = encode_canonical_json(value)
                except Exception:  # pragma: no cover
                    digest_input = str(value).encode("utf-8", "replace")
                found.append({
                    "path": pointer,
                    "value_type": type(value).__name__,
                    "sha256": sha256_hex(digest_input),
                    "sha256_short": short_digest(digest_input, 12),
                    "report_policy": "path_and_digest_only",
                })
            else:
                found.extend(find_redacted_subtrees(value, patterns, pointer))
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            found.extend(
                find_redacted_subtrees(value, patterns, "%s[%d]" % (prefix, index))
            )
    return found


def serialize_diff(entries: Sequence[DiffEntry],
                   patterns: Sequence[re.Pattern]) -> List[JsonDict]:
    return [entry.to_dict(patterns) for entry in entries]


# Material bundle checks

def check_materials(declared: Any, bundle_dir: Optional[Path]) -> Optional[JsonDict]:
    if not isinstance(declared, list) or not declared:
        return {"classification": MATERIALS_NONE_DECLARED, "items": [],
                "complete": True, "declared_count": 0}
    if bundle_dir is None:
        return {"classification": MATERIALS_NOT_CHECKED, "items": [],
                "complete": None, "declared_count": len(declared),
                "note": "no materials directory supplied"}

    bundle = Path(bundle_dir)
    bundle_resolved = bundle.resolve()
    items: List[JsonDict] = []
    referenced_rel_paths = set()

    for material in declared:
        if not isinstance(material, dict):
            items.append({"status": "invalid_declaration", "declaration": str(material)})
            continue
        material_id = material.get("material_id") or material.get("id")
        rel_path = str(material.get("path", ""))
        expected_hash = material.get("sha256") or material.get("sha256_hex")
        expected_size = material.get("bytes", material.get("size"))
        referenced_rel_paths.add(rel_path)

        item: JsonDict = {
            "material_id": material_id,
            "path": rel_path,
            "declared_sha256_short": (str(expected_hash)[:12] if expected_hash else None),
            "declared_bytes": expected_size,
            "status": "unknown",
            "actual_sha256_short": None,
            "actual_bytes": None,
        }

        target = bundle / rel_path
        try:
            target_resolved = target.resolve()
            inside = (
                target_resolved == bundle_resolved
                or str(target_resolved).startswith(str(bundle_resolved) + "/")
            )
        except OSError:
            inside = False

        if not inside:
            item["status"] = "path_outside_bundle"
        elif not target.is_file():
            item["status"] = "missing"
        else:
            data = target.read_bytes()
            actual_hash = sha256_hex(data)
            item["actual_sha256_short"] = short_digest(data, 12)
            item["actual_bytes"] = len(data)
            if expected_hash and actual_hash.lower() != str(expected_hash).lower():
                item["status"] = "hash_mismatch"
            elif expected_size is not None and len(data) != int(expected_size):
                item["status"] = "size_mismatch"
            else:
                item["status"] = "present_match"
        items.append(item)

    unreferenced: List[str] = []
    if bundle.is_dir():
        for file_path in bundle.rglob("*"):
            if file_path.is_file():
                rel = str(file_path.relative_to(bundle))
                if rel not in referenced_rel_paths:
                    unreferenced.append(rel)

    complete = all(item["status"] == "present_match" for item in items)
    classification = MATERIALS_COMPLETE if complete else MATERIALS_INCOMPLETE
    missing_or_bad = [
        {"material_id": item.get("material_id"), "path": item.get("path"),
         "status": item["status"]}
        for item in items if item["status"] != "present_match"
    ]
    return {
        "classification": classification,
        "complete": complete,
        "declared_count": len(items),
        "bundle_dir": str(bundle),
        "items": items,
        "missing_or_invalid": missing_or_bad,
        "unreferenced_files": sorted(unreferenced),
    }


# Signature verification (delegates to signedjson)

def extract_entity_signatures(obj: JsonDict, entity: str) -> JsonDict:
    signatures = obj.get("signatures")
    if not isinstance(signatures, dict):
        return {}
    entity_sigs = signatures.get(entity)
    return entity_sigs if isinstance(entity_sigs, dict) else {}


def verify_copy(obj: JsonDict, entity: str, verify_key: Any) -> JsonDict:
    key_id = "%s:%s" % (verify_key.alg, verify_key.version)
    try:
        verify_signed_json(obj, entity, verify_key)
        return {"valid": True, "key_id": key_id, "error": None}
    except SignatureVerifyException as exc:
        return {"valid": False, "key_id": key_id, "error": str(exc)}
    except Exception as exc:  # pragma: no cover - defensive
        return {"valid": False, "key_id": key_id,
                "error": "%s: %s" % (type(exc).__name__, exc)}


def signature_fingerprints(entity_sigs: JsonDict) -> JsonDict:
    return {
        key_id: short_digest(str(signature_b64).encode("utf-8"), 16)
        for key_id, signature_b64 in sorted(entity_sigs.items())
    }


# Pair audit + verdict

def _carrier_classification(profile_a: JsonDict, profile_b: JsonDict,
                            protected_diffs: Sequence[DiffEntry],
                            unsigned_diffs: Sequence[DiffEntry],
                            raw_equal: bool) -> Tuple[str, List[str]]:
    findings: List[str] = []
    if raw_equal:
        return CARRIER_IDENTICAL, ["两份文件原始字节完全相同"]

    attr_differences = []
    if profile_a["indent"] != profile_b["indent"]:
        attr_differences.append("缩进 %s -> %s" % (profile_a["indent"], profile_b["indent"]))
    if profile_a["root_key_order"] != profile_b["root_key_order"]:
        attr_differences.append("根对象属性顺序不同")
    if profile_a["uses_unicode_escapes"] != profile_b["uses_unicode_escapes"]:
        attr_differences.append(
            "非 ASCII 编码方式不同（原始 UTF-8 与 \\uXXXX 转义）")
    if profile_a["trailing_newline"] != profile_b["trailing_newline"]:
        attr_differences.append("文件末尾换行不同")
    if profile_a["objects_with_custom_key_order"] != profile_b[
            "objects_with_custom_key_order"]:
        attr_differences.append(
            "键序被重排的对象数 %d -> %d"
            % (profile_a["objects_with_custom_key_order"],
               profile_b["objects_with_custom_key_order"]))
    if profile_a["byte_length"] != profile_b["byte_length"]:
        attr_differences.append(
            "字节长度 %d -> %d"
            % (profile_a["byte_length"], profile_b["byte_length"]))
    findings.extend("载体属性差异：" + item for item in attr_differences)

    if protected_diffs:
        findings.append(
            "解析后的受保护内容存在 %d 处差异（超出纯载体范围）"
            % len(protected_diffs))
        return CARRIER_PROTECTED_PARSE_DIFF, findings
    if unsigned_diffs:
        findings.append(
            "解析后仅 \"unsigned\" 未保护字段存在 %d 处差异；"
            "该字段不参与签名规范对象" % len(unsigned_diffs))
        return CARRIER_UNSIGNED_DIFFERS, findings
    findings.append("解析后的 JSON 语义内容完全一致，差异仅限于外部序列化载体")
    return CARRIER_SERIALIZATION_ONLY, findings


def _derive_verdict(*, canonical_equal: bool,
                    verification_a: JsonDict, verification_b: JsonDict,
                    signature_block_identical: bool,
                    signature_present: bool,
                    materials: Optional[JsonDict]) -> JsonDict:
    valid_a = bool(verification_a["valid"])
    valid_b = bool(verification_b["valid"])

    if not signature_present:
        return {
            "code": VERDICT_INCONCLUSIVE,
            "signature_reuse": "not_evaluable",
            "conclusion_zh": "两份材料均缺少对应签发实体的签名块，无法进行签名沿用判断。",
            "action_zh": "要求补送带签名的原始证明或经信任锚核验的公钥与签名。",
        }

    if not canonical_equal:
        if valid_a and not valid_b:
            return {
                "code": VERDICT_NOT_REUSABLE,
                "signature_reuse": "forbidden",
                "conclusion_zh": (
                    "两份副本的签名适用规范对象不同：受签名覆盖的字段已发生变化，"
                    "第二份材料沿用第一份的签名后验签失败。结论：不能沿用签名；"
                    "原签名只对改动前的规范对象有效，改动后的材料必须由签发方重新签名。"
                ),
                "action_zh": (
                    "不得把原 signatures 块迁移到改后材料；应将改后材料退回签发方，"
                    "由持有对应私钥的实体对新规范对象重新签名，并重新走离线核验。"
                ),
            }
        if not valid_a and valid_b:
            return {
                "code": VERDICT_NOT_REUSABLE,
                "signature_reuse": "forbidden",
                "conclusion_zh": (
                    "规范对象不同且基线副本自身验签失败；签名不能在两份材料间沿用，"
                    "需先确认基线签名与信任锚。"
                ),
                "action_zh": "核对信任公钥与密钥标识，要求签发方重新出具并签名。",
            }
        if valid_a and valid_b:
            return {
                "code": VERDICT_DIFFERENT_SIGNED_OBJECTS,
                "signature_reuse": "distinct_signatures",
                "conclusion_zh": (
                    "两份材料的规范对象不同，但各自签名均能通过同一信任公钥验证；"
                    "它们是对两个不同规范对象的分别签名，不是同一证明的两个载体副本。"
                ),
                "action_zh": "按两份独立证明分别归档与采信，不得相互替代或沿用签名。",
            }
        return {
            "code": VERDICT_SIGNATURE_INVALID,
            "signature_reuse": "forbidden",
            "conclusion_zh": "规范对象不同且两份签名均无法通过信任锚验证，签名不具可沿用性。",
            "action_zh": "排查签名传输损坏、密钥标识不匹配或材料篡改，要求重新签发。",
        }

    if not (valid_a and valid_b):
        return {
            "code": VERDICT_SIGNATURE_INVALID,
            "signature_reuse": "invalid",
            "conclusion_zh": (
                "两份副本的规范对象一致，但至少一份验签失败；"
                "签名与规范对象不匹配，不能作为有效证明沿用。"
            ),
            "action_zh": "核对信任公钥、密钥版本与签名编码，必要时要求签发方重签。",
        }

    if materials is not None and materials["classification"] == MATERIALS_INCOMPLETE:
        missing = ", ".join(
            "%s(%s)" % (item.get("material_id"), item.get("path"))
            for item in materials["missing_or_invalid"]
        )
        return {
            "code": VERDICT_MATERIALS_INCOMPLETE,
            "signature_reuse": "allowed_for_both_carriers",
            "conclusion_zh": (
                "两份副本仅存在外部载体与 unsigned 差异，规范对象一致且双副本验签通过；"
                "但签名声明的材料未全部到位：%s。结论：证明签名本身有效、两副本同源，"
                "惟声明材料不全，材料链暂不完整。" % missing
            ),
            "action_zh": "按声明清单向保存环节补送缺失材料并核对 SHA-256；补齐前不得视为完整证据包。",
        }

    return {
        "code": VERDICT_SAME_PROOF,
        "signature_reuse": "allowed_for_both_carriers",
        "conclusion_zh": (
            "两份文件是同一份签名证明的不同保存载体：差异仅为缩进、属性顺序、"
            "编码与未受保护的 unsigned 字段；签名覆盖的规范对象摘要一致，"
            "两份副本均验签通过，声明材料齐全。一致性成立，签名可在两份副本上沿用。"
        ),
        "action_zh": "可按同一证明归档；建议同时留存两份原始文件及其 SHA-256 作为载体链记录。",
    }


def audit_pair(*, case_id: str, title: str, path_a: Path, path_b: Path,
               entity: str, verify_key: Any,
               materials_dir: Optional[Path] = None,
               redact_patterns: Sequence[str] = DEFAULT_REDACT_PATTERNS,
               expected_verdict: Optional[str] = None) -> JsonDict:
    """Audit two copies and return a JSON-serializable case result."""
    patterns = compile_redact_patterns(redact_patterns)

    raw_a, obj_a, text_a = read_json_document(Path(path_a))
    raw_b, obj_b, text_b = read_json_document(Path(path_b))
    profile_a = carrier_profile(Path(path_a), raw_a, text_a)
    profile_b = carrier_profile(Path(path_b), raw_b, text_b)

    canonical_a = canonical_bytes(obj_a)
    canonical_b = canonical_bytes(obj_b)
    canonical_equal = canonical_a == canonical_b
    canonical_digest_a = sha256_hex(canonical_a)
    canonical_digest_b = sha256_hex(canonical_b)

    protected_diffs = diff_values(signed_projection(obj_a), signed_projection(obj_b))
    unsigned_a = obj_a.get("unsigned") if isinstance(obj_a.get("unsigned"), dict) else {}
    unsigned_b = obj_b.get("unsigned") if isinstance(obj_b.get("unsigned"), dict) else {}
    unsigned_diffs = diff_values(unsigned_a, unsigned_b, "/unsigned")

    carrier_code, carrier_findings = _carrier_classification(
        profile_a, profile_b, protected_diffs, unsigned_diffs, raw_a == raw_b)

    sig_a = extract_entity_signatures(obj_a, entity)
    sig_b = extract_entity_signatures(obj_b, entity)
    signature_present = bool(sig_a or sig_b)
    signature_block_identical = sig_a == sig_b
    verification_a = verify_copy(obj_a, entity, verify_key)
    verification_b = verify_copy(obj_b, entity, verify_key)

    if signature_present:
        if verification_a["valid"] and verification_b["valid"]:
            signature_code = SIG_VALID_BOTH
        elif verification_a["valid"]:
            signature_code = SIG_VALID_BASE_ONLY
        elif verification_b["valid"]:
            signature_code = SIG_VALID_OTHER_ONLY
        else:
            signature_code = SIG_INVALID_BOTH
    else:
        signature_code = SIG_MISSING

    declared_materials = obj_a.get("materials")
    materials = check_materials(
        declared_materials if isinstance(declared_materials, list) else None,
        Path(materials_dir) if materials_dir is not None else None,
    )

    redacted_a = find_redacted_subtrees(obj_a, patterns)
    redacted_b = find_redacted_subtrees(obj_b, patterns)

    verdict = _derive_verdict(
        canonical_equal=canonical_equal,
        verification_a=verification_a,
        verification_b=verification_b,
        signature_block_identical=signature_block_identical,
        signature_present=signature_present,
        materials=materials,
    )

    return {
        "case_id": case_id,
        "title": title,
        "entity": entity,
        "generated_at": now_beijing_iso(),
        "copies": [profile_a, profile_b],
        "carrier": {
            "classification": carrier_code,
            "raw_bytes_equal": raw_a == raw_b,
            "findings": carrier_findings,
        },
        "canonical": {
            "classification": CANONICAL_IDENTICAL if canonical_equal else CANONICAL_DIFFERS,
            "sha256_a": canonical_digest_a,
            "sha256_b": canonical_digest_b,
            "sha256_short_a": canonical_digest_a[:16],
            "sha256_short_b": canonical_digest_b[:16],
            "equal": canonical_equal,
            "protected_diff_count": len(protected_diffs),
            "protected_diffs": serialize_diff(protected_diffs, patterns),
            "unsigned_diff_count": len(unsigned_diffs),
            "unsigned_diffs": serialize_diff(unsigned_diffs, patterns),
        },
        "signature": {
            "classification": signature_code,
            "key_id": verification_a["key_id"],
            "signature_key_ids_a": sorted(sig_a.keys()),
            "signature_key_ids_b": sorted(sig_b.keys()),
            "signature_block_identical": signature_block_identical,
            "signature_fingerprints_a": signature_fingerprints(sig_a),
            "signature_fingerprints_b": signature_fingerprints(sig_b),
            "verification_copy_a": verification_a,
            "verification_copy_b": verification_b,
        },
        "materials": materials,
        "redacted_fields": {"copy_a": redacted_a, "copy_b": redacted_b},
        "verdict": verdict,
        "expected_verdict": expected_verdict,
        "expectation_met": (
            expected_verdict is None or expected_verdict == verdict["code"]),
    }


# Report rendering

def _status_zh(status: str) -> str:
    return {
        "present_match": "到位且摘要匹配",
        "missing": "缺失",
        "hash_mismatch": "摘要不匹配",
        "size_mismatch": "大小不匹配",
        "path_outside_bundle": "路径越界",
        "invalid_declaration": "声明无效",
        "unknown": "未检查",
    }.get(status, status)


def _verdict_badge(code: str) -> str:
    mapping = {
        VERDICT_SAME_PROOF: "一致·可采信",
        VERDICT_NOT_REUSABLE: "不能沿用签名",
        VERDICT_DIFFERENT_SIGNED_OBJECTS: "不同规范对象·分别签名",
        VERDICT_MATERIALS_INCOMPLETE: "声明材料不全",
        VERDICT_SIGNATURE_INVALID: "签名无效",
        VERDICT_INCONCLUSIVE: "无法判定",
    }
    return mapping.get(code, code)


def _format_diff_value(value: Any) -> str:
    if isinstance(value, dict) and value.get("redacted"):
        return "`<redacted>`（%s，摘要 `%s`）" % (
            value.get("value_type"), value.get("sha256_12"))
    text = json.dumps(value, ensure_ascii=False)
    if len(text) > 80:
        text = text[:77] + "..."
    return "`%s`" % text.replace("|", "\\|")


def _render_diff_table(diffs: Sequence[JsonDict]) -> List[str]:
    if not diffs:
        return ["- 无差异。"]
    lines = [
        "| JSON 路径 | 操作 | 变更前 | 变更后 |",
        "| --- | --- | --- | --- |",
    ]
    for diff in diffs:
        lines.append("| `%s` | %s | %s | %s |" % (
            diff["path"], diff["op"],
            _format_diff_value(diff["before"]),
            _format_diff_value(diff["after"])))
    lines.append("")
    lines.append("> 命中隐藏/敏感路径的取值已按脱敏策略替换为类型与摘要，报告不复述原值。")
    return lines


def render_case_section(case: JsonDict) -> List[str]:
    lines: List[str] = []
    verdict = case["verdict"]
    lines.append("### %s" % case["title"])
    lines.append("")
    lines.append("- 案例编号：`%s`" % case["case_id"])
    copies = case["copies"]
    lines.append("- 副本 A：`%s`（%d 字节，原始 SHA-256 `%s…`）" % (
        copies[0]["file_name"], copies[0]["byte_length"],
        copies[0]["sha256_short"]))
    lines.append("- 副本 B：`%s`（%d 字节，原始 SHA-256 `%s…`）" % (
        copies[1]["file_name"], copies[1]["byte_length"],
        copies[1]["sha256_short"]))
    lines.append("- 签发实体：`%s`；签名密钥标识：`%s`" % (
        case["entity"], case["signature"]["key_id"]))
    lines.append("")

    lines.append("**1) 外部载体层** — 判定 `%s`" % case["carrier"]["classification"])
    lines.append("")
    lines.append("| 载体属性 | 副本 A | 副本 B |")
    lines.append("| --- | --- | --- |")
    attr_rows = [
        ("缩进", copies[0]["indent"], copies[1]["indent"]),
        ("根对象属性顺序", ", ".join(copies[0]["root_key_order"]),
         ", ".join(copies[1]["root_key_order"])),
        ("非 ASCII 转义", "是" if copies[0]["uses_unicode_escapes"] else "否",
         "是" if copies[1]["uses_unicode_escapes"] else "否"),
        ("含原始 UTF-8 字符", "是" if copies[0]["contains_raw_utf8"] else "否",
         "是" if copies[1]["contains_raw_utf8"] else "否"),
        ("末尾换行", "是" if copies[0]["trailing_newline"] else "否",
         "是" if copies[1]["trailing_newline"] else "否"),
        ("键序非字典序对象数", str(copies[0]["objects_with_custom_key_order"]),
         str(copies[1]["objects_with_custom_key_order"])),
    ]
    for label, value_a, value_b in attr_rows:
        lines.append("| %s | `%s` | `%s` |" % (
            label, str(value_a).replace("|", "\\|"),
            str(value_b).replace("|", "\\|")))
    lines.append("")
    for finding in case["carrier"]["findings"]:
        lines.append("- %s" % finding)
    lines.append("")

    lines.append("**2) 签名适用的规范对象层** — 判定 `%s`" % case["canonical"]["classification"])
    lines.append("")
    lines.append("- 规范对象 = 文档剔除 `signatures` 与 `unsigned` 后，经 "
                 "`canonicaljson.encode_canonical_json`（键排序、紧凑分隔、UTF-8）编码的字节。")
    lines.append("- 规范对象摘要 A：`%s`" % case["canonical"]["sha256_short_a"])
    lines.append("- 规范对象摘要 B：`%s`" % case["canonical"]["sha256_short_b"])
    lines.append("- 规范对象是否一致：**%s**；受保护字段差异 %d 处，`unsigned` 差异 %d 处。" % (
        "是" if case["canonical"]["equal"] else "否",
        case["canonical"]["protected_diff_count"],
        case["canonical"]["unsigned_diff_count"]))
    lines.append("")
    lines.append("受保护（签名覆盖）字段差异：")
    lines.append("")
    lines.extend(_render_diff_table(case["canonical"]["protected_diffs"]))
    lines.append("")
    lines.append("未保护 `unsigned` 字段差异（不影响签名有效性）：")
    lines.append("")
    lines.extend(_render_diff_table(case["canonical"]["unsigned_diffs"]))
    lines.append("")

    sig = case["signature"]
    lines.append("**3) 签名核验层** — 判定 `%s`" % sig["classification"])
    lines.append("")
    lines.append("- 副本 A 签名键：`%s`；签名块与副本 B %s。" % (
        ", ".join(sig["signature_key_ids_a"]) or "（无）",
        "逐字相同" if sig["signature_block_identical"] else "不同"))
    if sig["signature_fingerprints_a"]:
        fps = ", ".join("%s→`sig:%s`" % (key_id, fp)
                        for key_id, fp in sig["signature_fingerprints_a"].items())
        lines.append("- 签名值指纹（SHA-256 前 16 位，不展开签名原文）：%s" % fps)
    lines.append("")
    va, vb = sig["verification_copy_a"], sig["verification_copy_b"]
    lines.append("| 副本 | 验签结果 | 说明 |")
    lines.append("| --- | --- | --- |")
    lines.append("| A (`%s`) | %s | %s |" % (
        copies[0]["file_name"],
        "通过" if va["valid"] else "失败",
        "Ed25519 签名有效" if va["valid"] else (va["error"] or "验签异常")))
    lines.append("| B (`%s`) | %s | %s |" % (
        copies[1]["file_name"],
        "通过" if vb["valid"] else "失败",
        "Ed25519 签名有效" if vb["valid"] else (vb["error"] or "验签异常")))
    lines.append("")

    materials = case.get("materials")
    if materials is not None:
        lines.append("**4) 声明材料层** — 判定 `%s`" % materials["classification"])
        lines.append("")
        if materials.get("items"):
            lines.append("| 材料 ID | 声明路径 | 状态 | 实际字节 | 摘要核对 |")
            lines.append("| --- | --- | --- | --- | --- |")
            for item in materials["items"]:
                if item["status"] == "present_match":
                    hash_state = "匹配"
                elif item.get("actual_sha256_short"):
                    hash_state = "实际 `%s`" % item["actual_sha256_short"]
                else:
                    hash_state = "—"
                lines.append("| `%s` | `%s` | %s | %s | %s |" % (
                    item.get("material_id"), item.get("path"),
                    _status_zh(item["status"]),
                    item.get("actual_bytes") if item.get("actual_bytes") is not None else "—",
                    hash_state))
            lines.append("")
            if materials.get("unreferenced_files"):
                lines.append("- bundle 中未被声明引用的文件：%s"
                             % ", ".join("`%s`" % p for p in materials["unreferenced_files"]))
        else:
            lines.append("- %s" % materials.get("note", "无材料声明。"))
        lines.append("")

    redacted = case.get("redacted_fields", {})
    hidden_paths = redacted.get("copy_a", []) + redacted.get("copy_b", [])
    if hidden_paths:
        seen_hidden = set()
        unique_hidden = []
        for hidden_item in hidden_paths:
            hidden_marker = (hidden_item.get("path"), hidden_item.get("sha256"))
            if hidden_marker in seen_hidden:
                continue
            seen_hidden.add(hidden_marker)
            unique_hidden.append(hidden_item)
        lines.append("**隐藏字段脱敏记录**（报告不复述原值）：")
        lines.append("")
        for item in unique_hidden:
            lines.append("- 路径 `%s`：类型 `%s`，内容摘要 `%s`，策略：%s" % (
                item["path"], item["value_type"], item["sha256_short"],
                item["report_policy"]))
        lines.append("")

    lines.append("**最终判定：%s**" % _verdict_badge(verdict["code"]))
    lines.append("")
    lines.append("> %s" % verdict["conclusion_zh"])
    lines.append("")
    lines.append("- 签名沿用结论：`%s`" % verdict["signature_reuse"])
    lines.append("- 处置建议：%s" % verdict["action_zh"])
    if case.get("expected_verdict"):
        lines.append("- 自检期望判定 `%s`：%s" % (
            case["expected_verdict"],
            "符合" if case["expectation_met"] else "不符合"))
    lines.append("")
    return lines


def render_markdown_report(bundle: JsonDict) -> str:
    lines: List[str] = []
    trust = bundle.get("trust", {})
    lines.append("# Signed JSON 离线一致性校对报告")
    lines.append("")
    lines.append("- 任务标识：`%s`" % bundle.get("task_id", "ds20261203-myspace-py130-066"))
    lines.append("- 生成时间：%s（Asia/Shanghai）" % bundle.get("generated_at"))
    lines.append("- 运行方式：**纯离线**；仅读取工作区内证据文件与临时测试密钥，未访问网络")
    lines.append("- 校对工具：`investigation_audit`（规范编码与验签复用 `canonicaljson` + `signedjson` + PyNaCl Ed25519）")
    if trust:
        lines.append("- 信任锚：签发实体 `%s`，密钥标识 `%s`，公钥指纹 `sha256:%s`" % (
            trust.get("entity"), trust.get("key_id"),
            str(trust.get("public_fingerprint_sha256", ""))[:32]))
        lines.append("- 密钥性质：%s" % trust.get(
            "key_note", "临时测试密钥，仅用于本次离线演示"))
    lines.append("")

    lines.append("## 一、结论总览")
    lines.append("")
    lines.append("| 案例 | 场景 | 外部载体层 | 规范对象层 | 签名核验 | 声明材料 | 最终判定 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for case in bundle["cases"]:
        materials = case.get("materials") or {}
        lines.append("| %s | %s | `%s` | `%s` | `%s` | `%s` | **%s** |" % (
            case["case_id"], case["title"],
            case["carrier"]["classification"],
            case["canonical"]["classification"],
            case["signature"]["classification"],
            materials.get("classification", MATERIALS_NOT_CHECKED),
            _verdict_badge(case["verdict"]["code"])))
    lines.append("")

    lines.append("## 二、三类差异的区分口径")
    lines.append("")
    lines.append("1. **外部载体不同**：原始文件的缩进、属性顺序、Unicode 转义、末尾换行或字节长度不同；"
                 "若解析后的语义内容一致（差异最多落在不参与签名的 `unsigned`），则不影响签名效力。")
    lines.append("2. **签名适用的规范对象不同**：剔除 `signatures` 与 `unsigned` 后的规范 JSON 摘要不一致，"
                 "说明签名覆盖的受保护字段（如批准字段）被改动；旧签名只绑定旧规范对象，不能迁移到新对象。")
    lines.append("3. **声明材料不全**：签名内 `materials` 声明了材料路径与 SHA-256，"
                 "但随案 bundle 缺少文件、字节不一致或摘要不匹配；该问题与签名是否有效相互独立，需单独补送。")
    lines.append("")
    lines.append("报告对隐藏/敏感字段只记录 JSON 路径、类型与 SHA-256 摘要，**不复述任何字段原值**；"
                 "签名值仅展示指纹前缀，私钥材料不进入报告。")
    lines.append("")

    lines.append("## 三、逐案明细")
    lines.append("")
    for case in bundle["cases"]:
        lines.extend(render_case_section(case))

    lines.append("## 四、总体处置意见")
    lines.append("")
    for case in bundle["cases"]:
        lines.append("- **%s**（`%s`）：%s" % (
            case["case_id"], _verdict_badge(case["verdict"]["code"]),
            case["verdict"]["action_zh"]))
    lines.append("")
    lines.append("---")
    lines.append("本报告由离线校对工具自动生成，可与 `audit_result.json` 中的结构化结果逐项对应；"
                 "技术一致性结论不替代真实调查中的密钥信任链与身份核验。")
    lines.append("")
    return "\n".join(lines)


def build_bundle(cases: Sequence[JsonDict], trust: JsonDict,
                 task_id: str = "ds20261203-myspace-py130-066") -> JsonDict:
    return {
        "task_id": task_id,
        "generated_at": now_beijing_iso(),
        "offline": True,
        "tool": "investigation_audit",
        "trust": trust,
        "case_count": len(cases),
        "cases": list(cases),
        "summary": {
            verdict_code: sum(1 for case in cases
                              if case["verdict"]["code"] == verdict_code)
            for verdict_code in (
                VERDICT_SAME_PROOF,
                VERDICT_NOT_REUSABLE,
                VERDICT_DIFFERENT_SIGNED_OBJECTS,
                VERDICT_MATERIALS_INCOMPLETE,
                VERDICT_SIGNATURE_INVALID,
                VERDICT_INCONCLUSIVE,
            )
        },
    }

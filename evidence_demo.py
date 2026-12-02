#!/usr/bin/env python
"""Offline evidence demo for versioned JSON Patch sign-off receipts.

Runs the two transformations called out in the task against one realistic
configuration-update patch:

* Case A: the same operations are reformatted (pretty printing plus sorted
  dictionary keys, as a compression/formatting pipeline might produce). The
  canonical evidence is unchanged, so the original receipt still applies.
* Case B: two order-dependent operations are swapped. Operation order is part
  of the signed patch (RFC 6902 executes sequentially), the canonical digest
  changes and the swapped patch even fails to apply, so it needs re-review.

The script also shows the outer-field coverage gap of legacy patch-only
receipts and the normalization of equivalent legal ``path``/``from`` forms.

Run: ``python evidence_demo.py``
"""

from __future__ import annotations

import copy
import json

import jsonpatch
from jsonpointer import JsonPointer

import jsonpatch_evidence as evidence


# Base configuration that the approved update is applied to. The two middle
# operations are order-dependent: ``/rate_limit`` must be created before its
# ``/rate_limit/requests`` child is replaced.
BASE_CONFIG = {
    "features": {"new_checkout": False},
    "payments": {"provider": "stripe"},
}

# The approved patch. Member insertion order is deliberately irregular (as
# documents produced by different tools often are) so that key-order
# normalization is visibly exercised.
APPROVED_PATCH = [
    {
        "value": {"dest": "stdout", "level": "info"},
        "path": "/logging",
        "op": "add",
    },
    {
        "op": "add",
        "value": {"window_seconds": 60, "requests": 100},
        "path": "/rate_limit",
    },
    {
        "path": "/rate_limit/requests",
        "op": "replace",
        "value": 200,
    },
    {
        "value": True,
        "op": "add",
        "path": "/features/new_checkout",
    },
]

# Outer/envelope fields carried by the company's approval record. Old sign-offs
# ignored these; the new descriptor covers them explicitly.
OUTER_FIELDS = {
    "change_id": "CFG-2026-117",
    "environment": "production",
    "approver": "ops-lead@example.com",
    "ticket": "OPS-1170",
}

ORIGINAL_PATCH_TEXT = json.dumps(APPROVED_PATCH, ensure_ascii=False)

LEGACY_RECEIPT = {
    "receipt_id": "R-OLD-117",
    "algorithm": "sha256",
    # Old receipt hashed the exact stored bytes; no canonicalization layer.
    "patch_sha256": evidence.digest_text(ORIGINAL_PATCH_TEXT),
    "signer": "approval-bot",
    "signed_at": "2026-12-03T09:00:00+08:00",
}


def reformatted_patch(patch):
    """Return ``(parsed_patch, formatted_text)`` after a formatting pass."""
    text = json.dumps(patch, indent=2, sort_keys=True, ensure_ascii=False)
    return json.loads(text), text


def swapped_patch(patch, first: int = 1, second: int = 2):
    swapped = copy.deepcopy(patch)
    swapped[first], swapped[second] = swapped[second], swapped[first]
    return swapped


def apply_safely(patch):
    """Apply a patch to a fresh copy of the base config; report failures."""
    try:
        result = jsonpatch.apply_patch(copy.deepcopy(BASE_CONFIG), patch)
    except Exception as exc:  # noqa: BLE001 - demo reports any execution error
        return False, None, f"{type(exc).__module__}.{type(exc).__name__}: {exc}"
    return True, result, None


def print_section(title: str) -> None:
    print()
    print("-" * 72)
    print(title)
    print("-" * 72)


def print_json(value) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2))


def build_report() -> dict:
    """Run both scenarios and collect machine-readable results."""
    # New versioned evidence: covers the ordered canonical patch AND the
    # outer envelope fields that the new approval policy wants attested.
    new_evidence = evidence.build_evidence(
        APPROVED_PATCH,
        outer=OUTER_FIELDS,
        voucher={
            "receipt_id": "R-NEW-117",
            "signer": "ops-lead@example.com",
            "signed_at": "2026-12-03T10:30:00+08:00",
        },
    )
    # Migration view of the old patch-only receipt.
    legacy_evidence = evidence.EvidenceDescriptor.from_legacy_receipt(
        LEGACY_RECEIPT, APPROVED_PATCH
    )

    formatted, formatted_text = reformatted_patch(APPROVED_PATCH)
    swapped = swapped_patch(APPROVED_PATCH)
    staging_outer = dict(OUTER_FIELDS, environment="staging")

    fmt_patch_compare = evidence.compare_patches(APPROVED_PATCH, formatted)
    fmt_verdict = new_evidence.compare(formatted, outer=OUTER_FIELDS)
    legacy_fmt_verdict = legacy_evidence.compare(formatted, outer=OUTER_FIELDS)
    legacy_raw_original = evidence.legacy_digest_matches(
        LEGACY_RECEIPT, ORIGINAL_PATCH_TEXT
    )
    legacy_raw_formatted = evidence.legacy_digest_matches(
        LEGACY_RECEIPT, formatted_text
    )

    swap_patch_compare = evidence.compare_patches(APPROVED_PATCH, swapped)
    swap_verdict = new_evidence.compare(swapped, outer=OUTER_FIELDS)
    approved_ok, approved_result, approved_error = apply_safely(APPROVED_PATCH)
    formatted_ok, formatted_result, formatted_error = apply_safely(formatted)
    swapped_ok, swapped_result, swapped_error = apply_safely(swapped)

    outer_change_verdict = new_evidence.compare(APPROVED_PATCH, outer=staging_outer)

    pointer_cases = [
        ("canonical plain pointer", "/config/a~0b"),
        ("URI fragment, literal tilde", "#/config/a~0b"),
        ("URI fragment, percent-encoded", "#/config/a%7E0b"),
        ("JsonPointer instance", JsonPointer("/config/a~0b")),
        ("slash-in-key escaped", "/config/a~1b"),
        ("slash-in-key fragment", "#/config/a~1b"),
    ]
    pointer_rows = [
        {"form": label, "input": str(raw), "normalized": evidence.normalize_pointer(raw)}
        for label, raw in pointer_cases
    ]
    # Equivalent spellings form two equivalence classes (the key ``a~b`` and
    # the key ``a/b``); spellings within each class must share one digest.
    pointer_digest_groups = {}
    for label, raw in pointer_cases:
        normalized = evidence.normalize_pointer(raw)
        digest = evidence.canonicalize_patch(
            [{"op": "test", "path": raw, "value": 1}]
        ).digest
        pointer_digest_groups.setdefault(normalized, set()).add(digest)
    pointer_all_consistent = all(len(digests) == 1 for digests in pointer_digest_groups.values())

    one_op = APPROVED_PATCH[1]
    one_op_pretty = json.dumps(one_op, indent=2, sort_keys=True, ensure_ascii=False)
    one_op_digest = evidence.canonicalize_patch(
        [json.loads(one_op_pretty)]
    ).operation_digests[0]
    one_op_matches_receipt = one_op_digest == new_evidence.operations[1].digest

    return {
        "case_a_format": {
            "patch_comparison_status": fmt_patch_compare.status.value,
            "receipt_verdict_status": fmt_verdict.status.value,
            "receipt_reusable": fmt_verdict.receipt_reusable,
            "fields_requiring_approval": fmt_verdict.fields_requiring_approval,
            "legacy_raw_digest_matches_original_text": legacy_raw_original,
            "legacy_raw_digest_matches_formatted_text": legacy_raw_formatted,
            "legacy_migration_verdict_status": legacy_fmt_verdict.status.value,
            "legacy_patch_canonical_matches": legacy_fmt_verdict.patch.canonical_equal,
            "legacy_uncovered_outer_fields": legacy_fmt_verdict.uncovered_outer_fields,
            "one_operation_digest_matches_receipt": one_op_matches_receipt,
            "apply_approved_ok": approved_ok,
            "apply_formatted_ok": formatted_ok,
            "approved_result": approved_result,
            "formatted_result": formatted_result,
        },
        "case_b_swap": {
            "patch_comparison_status": swap_patch_compare.status.value,
            "order_swapped": swap_patch_compare.order_swapped,
            "changed_indices": swap_patch_compare.changed_indices,
            "receipt_verdict_status": swap_verdict.status.value,
            "receipt_reusable": swap_verdict.receipt_reusable,
            "fields_requiring_approval": swap_verdict.fields_requiring_approval,
            "apply_swapped_ok": swapped_ok,
            "apply_swapped_error": swapped_error,
            "apply_approved_ok": approved_ok,
            "apply_approved_error": approved_error,
        },
        "outer_change": {
            "verdict_status": outer_change_verdict.status.value,
            "changed_outer_fields": outer_change_verdict.changed_outer_fields,
            "receipt_reusable": outer_change_verdict.receipt_reusable,
        },
        "pointer_normalization": {
            "rows": pointer_rows,
            "all_canonical_digests_equal": pointer_all_consistent,
        },
        "descriptor": new_evidence.to_dict(),
    }


def print_demo(report: dict) -> None:
    print("=" * 72)
    print("python-json-patch 版本化离线证据描述 —— 签收回执对照演示")
    print("=" * 72)

    print_section("[1] 人工批准的 JSON Patch（执行顺序即审批顺序）")
    print_json(APPROVED_PATCH)
    print("外层字段（旧签收未覆盖）:")
    print_json(OUTER_FIELDS)
    print("旧签收凭证（只保存了原始字节摘要）:")
    print_json(LEGACY_RECEIPT)

    print_section("[2] 新版本化证据描述 v1（节选结构，完整 JSON 见报告 descriptor）")
    descriptor = report["descriptor"]
    print(
        f"schema={descriptor['schema']} version={descriptor['version']} "
        f"canonicalization={descriptor['canonicalization']} "
        f"algorithm={descriptor['digest_algorithm']}"
    )
    print(f"patch_digest={descriptor['patch_digest']}")
    for op in descriptor["operations"]:
        print(
            f"  op#{op['index']} {op['op']:<7} {op['path']:<28} "
            f"digest={op['digest'][:16]}..."
        )
    print("covered outer fields:", ", ".join(descriptor["outer_fields"]))

    case_a = report["case_a_format"]
    print_section("情形 A：格式化一份操作 + 整份文档重排键序/缩进")
    one_op = APPROVED_PATCH[1]
    print("被格式化的操作 #1（原样，键序不规整）:")
    print(json.dumps(one_op, ensure_ascii=False))
    print("格式化后（indent=2, sort_keys=True）:")
    print(json.dumps(one_op, indent=2, sort_keys=True, ensure_ascii=False))
    print(
        "该操作规范化指纹与回执记录一致: "
        f"{case_a['one_operation_digest_matches_receipt']}"
    )
    print(
        f"compare_patches(P0, P_formatted) = {case_a['patch_comparison_status']}"
    )
    print(
        f"新回执 compare(P_formatted, outer) = {case_a['receipt_verdict_status']} "
        f"| receipt_reusable={case_a['receipt_reusable']} "
        f"| 需新批准={case_a['fields_requiring_approval']}"
    )
    print(
        "旧回执的原始字节 SHA-256 校验: 原始文本="
        f"{case_a['legacy_raw_digest_matches_original_text']}, "
        f"格式化文本={case_a['legacy_raw_digest_matches_formatted_text']}"
    )
    print(
        f"旧回执迁移为 v1 描述后比较格式化补丁: status="
        f"{case_a['legacy_migration_verdict_status']}, "
        f"补丁规范化匹配={case_a['legacy_patch_canonical_matches']}, "
        f"未覆盖外层字段={case_a['legacy_uncovered_outer_fields']}"
    )
    print(
        f"执行结果: 原补丁 apply_ok={case_a['apply_approved_ok']}, "
        f"格式化补丁 apply_ok={case_a['apply_formatted_ok']}, "
        f"两者结果相同={case_a['approved_result'] == case_a['formatted_result']}"
    )

    case_b = report["case_b_swap"]
    print_section("情形 B：交换其中两项（op#1 add /rate_limit 与 op#2 replace 其子键）")
    print("交换后的操作顺序:")
    print_json(swapped_patch(APPROVED_PATCH))
    print(
        f"compare_patches(P0, P_swap) = {case_b['patch_comparison_status']} "
        f"| order_swapped={case_b['order_swapped']} "
        f"| changed_indices={case_b['changed_indices']}"
    )
    print(
        f"新回执 compare(P_swap, outer) = {case_b['receipt_verdict_status']} "
        f"| receipt_reusable={case_b['receipt_reusable']} "
        f"| 需新批准={case_b['fields_requiring_approval']}"
    )
    print(f"原补丁执行: ok={case_b['apply_approved_ok']} error={case_b['apply_approved_error']}")
    print(f"交换补丁执行: ok={case_b['apply_swapped_ok']}")
    print(f"  执行失败原因: {case_b['apply_swapped_error']}")

    outer = report["outer_change"]
    print_section("附：外层字段变化与旧签收覆盖范围")
    print(
        f"补丁不变、environment 由 production 改为 staging -> "
        f"status={outer['verdict_status']}, changed={outer['changed_outer_fields']}, "
        f"receipt_reusable={outer['receipt_reusable']}"
    )
    print("旧签收只覆盖补丁数组；change_id/environment/approver/ticket 均为")
    print("uncovered，按新流程必须显式批准并绑定到新的证据描述。")

    pointers = report["pointer_normalization"]
    print_section("附：稳定合法的 path/from 表示兼容性（全部归一到同一指纹）")
    for row in pointers["rows"]:
        print(f"  {row['form']:<24} input={row['input']:<22} -> {row['normalized']}")
    print(f"同一指针的各种合法写法摘要一致: {pointers['all_canonical_digests_equal']}")

    print_section("结论：为什么 A 沿用原回执，B 必须重审")
    print(
        "A（格式化/键序变化）: 证据描述对补丁做规范化——对象键排序、紧凑 JSON、"
        "path/from 按 RFC 6901 转义归一，而操作数组顺序原样保留。"
    )
    print(
        "  因此压缩传输/格式化造成的字典顺序与空白差异只改变表现层，"
        "规范化摘要与逐操作指纹完全一致，compare 状态为 match/format_equivalent，"
    )
    print(
        "  既有签收覆盖的规范化部分仍然成立，原回执可继续沿用；"
        "应用结果也逐字节等价。旧的原始字节哈希会因格式化失配，"
    )
    print(
        "  这正是引入版本化规范化证据的原因。")
    print(
        "B（交换两项操作）: 证据把操作序列顺序纳入 patch_digest，逐操作指纹虽"
        "集合不变，但位置序列不同 -> order_changed；RFC 6902 按顺序执行，"
    )
    print(
        "  本例中先 replace 尚未创建的 /rate_limit/requests 会直接执行失败，"
        "说明交换改变了补丁语义。即使交换的是互不依赖的操作，"
    )
    print(
        "  被批准的也是『这一有序序列』，因此回执不可复用，必须重新人工批准。")
    print(
        "外层字段: 新描述用 outer_fields 逐字段指纹并显式声明覆盖范围；"
        "旧回执未覆盖的字段为 uncovered，变更/缺失为 outer_changed，"
    )
    print("  这些字段需要新批准；补丁本体与外层覆盖范围分别给出证据状态。")
    print()
    print("机器可读报告 JSON:")
    print_json(report)


def main() -> int:
    report = build_report()
    print_demo(report)
    case_a = report["case_a_format"]
    case_b = report["case_b_swap"]
    success = (
        case_a["receipt_reusable"]
        and case_a["receipt_verdict_status"] == "match"
        and case_a["one_operation_digest_matches_receipt"]
        and case_b["receipt_reusable"] is False
        and case_b["receipt_verdict_status"] == "order_changed"
        and case_b["apply_swapped_ok"] is False
        and report["pointer_normalization"]["all_canonical_digests_equal"]
    )
    print(f"DEMO_ASSERTIONS_PASSED={success}")
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())

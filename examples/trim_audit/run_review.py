#!/usr/bin/env python3
"""End-to-end driver for the offline trimming review demonstration.

Run from the repository root:

    .venv/bin/python examples/trim_audit/run_review.py

It (re)builds the deterministic before/after fixture pair and the caller
trimming declaration, runs dnfile.trim_review, writes the text memo and
JSON evidence under examples/trim_audit/out, and self-checks the scenario
invariants required by the audit brief.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SRC = REPO_ROOT / "src"
# Force the workspace src tree ahead of any installed dnfile copy (the
# worker venv ships dnfile 0.18.0 in site-packages plus a trailing .pth
# pointing at src).
sys.path.insert(0, str(SRC))
sys.path.insert(0, str(HERE))

import dnfile.trim_review as trim_review  # noqa: E402
import trim_fixtures  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    no_build = "--no-build" in args
    fixtures_dir = HERE / "fixtures"
    out_dir = HERE / "out"
    out_dir.mkdir(parents=True, exist_ok=True)

    if not no_build:
        paths = trim_fixtures.build_all(fixtures_dir)
    else:
        paths = {
            "before": fixtures_dir / "Publisher.Metrics.Before.dll",
            "after": fixtures_dir / "Publisher.Metrics.After.dll",
            "contract": fixtures_dir / "refs" / "TrimAudit.Contracts.dll",
            "declaration": fixtures_dir / "caller-trim-declaration.json",
        }

    report = trim_review.review_pair(
        paths["before"],
        paths["after"],
        declaration_path=paths["declaration"],
        ref_paths=[paths["contract"]],
    )
    text = trim_review.render_text_report(report)
    (out_dir / "review_report.txt").write_text(text, encoding="utf-8")
    (out_dir / "review_evidence.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + chr(10), encoding="utf-8"
    )

    verdict = report["verdict"]
    print("== 离线裁剪元数据复核 ==")
    print("判定:", verdict["headline"])
    print(verdict["answer"])
    print("公开类型 before/after:", verdict["public_type_counts"])
    print("token 重排证据条数:", len(report["token_renumbering_evidence"]))
    print("token 复用条目:", len(report["token_reuse"]))
    print("真实删去: 类型", len(verdict["deleted_types"]), "成员", len(verdict["real_member_deletions"]))
    print("泛型语义比较:", len(verdict["generic_signature_semantic_comparisons"]),
          "其中 blob 字节不同但语义相等:",
          sum(1 for g in verdict["generic_signature_semantic_comparisons"] if g["blob_bytes_differ"]))
    print("已解析引用链:", len(verdict["resolved_reference_chains"]))
    print("未证外部成员:", len(verdict["unproven_external_members"]))
    print("报告: examples/trim_audit/out/review_report.txt")
    print("证据: examples/trim_audit/out/review_evidence.json")

    checks = {
        "public_types_unchanged": verdict["headline"] == "public_types_semantically_unchanged_token_renumbered",
        "token_renumber_present": verdict["co_occurrence"]["token_rearrangement_present"],
        "real_deletion_present": verdict["co_occurrence"]["real_member_deletion_present"],
        "format_legacy_deleted_with_declaration": any(
            d["name"] == "FormatLegacy" and (d.get("declaration") or {}).get("status") == "declared_removal_observed"
            for d in verdict["real_member_deletions"]
        ),
        "helper_type_deleted_with_declaration": any(
            d["name"].endswith("LegacyHelper") and (d.get("declaration") or {}).get("status") == "declared_removal_observed"
            for d in verdict["deleted_types"]
        ),
        "generic_blob_diff_semantic_equal": any(
            g["blob_bytes_differ"] and g["semantic_equal"] for g in verdict["generic_signature_semantic_comparisons"]
        ),
        "contract_chain_resolved": any(
            c["resolution"]["status"] == "resolved_to_role_assembly"
            and c["resolution"].get("match_basis") == "semantic_signature"
            for c in verdict["resolved_reference_chains"]
        ),
        "vendor_external_unproven": any(
            u["resolution"].get("disposition") == "unproven"
            and "Vendor.Legacy" in (u.get("class_identity") or "")
            for u in verdict["unproven_external_members"]
        ),
        "no_parse_errors": not report["errors"],
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        print("SELF_CHECK_FAILED:", ", ".join(failed))
        return 1
    print("SELF_CHECK_OK: 全部场景不变量成立")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

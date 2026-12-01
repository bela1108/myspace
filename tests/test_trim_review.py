"""Focused tests for the offline trimming metadata review.

The tests rebuild the deterministic before/after fixture pair (real PE/CLI
assemblies emitted by examples/trim_audit/trim_fixtures.py) into tmp_path and
exercise the semantic pairing, token-renumber evidence, real deletion
cross-checks, semantic generic comparison, role-based reference resolution
and the unproven-external rule.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
EXAMPLE_DIR = REPO_ROOT / "examples" / "trim_audit"

sys.path.insert(0, str(SRC))
sys.path.insert(0, str(EXAMPLE_DIR))

import dnfile  # noqa: E402
import dnfile.trim_review as trim_review  # noqa: E402
import trim_fixtures  # noqa: E402


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    base = tmp_path_factory.mktemp("trim-bundle") / "fixtures"
    paths = trim_fixtures.build_all(base)
    report = trim_review.review_pair(
        paths["before"],
        paths["after"],
        declaration_path=paths["declaration"],
        ref_paths=[paths["contract"]],
    )
    text = trim_review.render_text_report(report)
    return {"paths": paths, "report": report, "text": text, "base": base}


def test_workspace_dnfile_is_used():
    assert str(SRC / "dnfile" / "__init__.py") == dnfile.__file__ or dnfile.__file__.startswith(str(SRC))


def test_fixtures_parse_as_clean_dotnet_assemblies(bundle):
    for key in ("before", "after", "contract"):
        model = trim_review.AssemblyModel(bundle["paths"][key], label=key)
        try:
            assert model.errors == []
            assert model.table_counts.get("GenericParam", 0) >= 1
            assert model.assembly_name in ("Publisher.Metrics", "TrimAudit.Contracts")
        finally:
            model.close()
    after = trim_review.AssemblyModel(bundle["paths"]["after"], label="after")
    try:
        assert after.table_counts["GenericParam"] == 2
        assert after.assembly_refs[2]["name"] == "Vendor.Legacy"
        assert after.assembly_refs[3]["name"] == "TrimAudit.Contracts"
    finally:
        after.close()


def test_public_types_semantically_unchanged_only_renumbered(bundle):
    verdict = bundle["report"]["verdict"]
    assert verdict["headline"] == "public_types_semantically_unchanged_token_renumbered"
    assert verdict["public_type_counts"] == {"before": 3, "after": 3}
    names = {item["semantic_name"]: item for item in verdict["public_type_mappings"]}
    assert set(names) == {
        "Publisher.Metrics.MetricCollector",
        "Publisher.Metrics.MetricOptions",
        "Publisher.Metrics.Bucket",
    }
    for item in verdict["public_type_mappings"]:
        assert item["status"] == "matched_token_renumbered"
        assert item["token_changed"] is True
    assert names["Publisher.Metrics.MetricCollector"]["before"]["token"] == "0x02000002"
    assert names["Publisher.Metrics.MetricCollector"]["after"]["token"] == "0x02000004"
    assert names["Publisher.Metrics.MetricOptions"]["before"]["token"] == "0x02000003"
    assert names["Publisher.Metrics.MetricOptions"]["after"]["token"] == "0x02000002"
    assert names["Publisher.Metrics.Bucket"]["before"]["token"] == "0x02000004"
    assert names["Publisher.Metrics.Bucket"]["after"]["token"] == "0x02000003"


def test_token_reuse_marks_same_token_different_identity(bundle):
    reuse = {item["token"]: item for item in bundle["report"]["token_reuse"]}
    assert "0x06000004" in reuse
    item = reuse["0x06000004"]
    assert item["before_identity"]["semantic"].endswith("MetricCollector::FormatLegacy")
    assert item["after_identity"]["semantic"].endswith("MetricOptions::get_RetryCount")
    mr_swap = reuse["0x0A000001"]
    assert "IReportSink::Emit" in mr_swap["before_identity"]["semantic"]
    assert "LegacyClient::Send" in mr_swap["after_identity"]["semantic"]


def test_real_member_and_type_deletions_match_declaration(bundle):
    verdict = bundle["report"]["verdict"]
    deletions = {(d["owner"], d["name"]): d for d in verdict["real_member_deletions"]}
    legacy = deletions[("Publisher.Metrics.MetricCollector", "FormatLegacy")]
    assert legacy["before"]["table"] == "MethodDef"
    assert legacy["before"]["token"] == "0x06000004"
    assert legacy["canonical_signature"] == "instance string(float64)"
    assert legacy["declaration"]["status"] == "declared_removal_observed"
    assert "declared_removals/0" in legacy["declaration"]["declaration_source"]

    deleted_types = {d["name"]: d for d in verdict["deleted_types"]}
    helper = deleted_types["Publisher.Metrics.Internal.LegacyHelper"]
    assert helper["public"] is False
    assert helper["before"]["token"] == "0x02000005"
    assert helper["declaration"]["status"] == "declared_removal_observed"
    assert "declared_removals/1" in helper["declaration"]["declaration_source"]

    removal_checks = [c for c in bundle["report"]["declaration_checks"] if c.get("kind") == "declared_removal"]
    assert all(c["status"] == "declared_removal_observed" for c in removal_checks)
    root_checks = [c for c in bundle["report"]["declaration_checks"] if c.get("kind") == "root"]
    assert {c["type"] for c in root_checks} == {
        "Publisher.Metrics.MetricCollector",
        "Publisher.Metrics.MetricOptions",
    }
    collector_root = next(c for c in root_checks if c["type"] == "Publisher.Metrics.MetricCollector")
    assert all(mc["status"] == "root_present" for mc in collector_root["members"])
    assert {mc["member"] for mc in collector_root["members"]} == {".ctor", "Emit", "Record", "Flush", "Wrap"}


def test_shared_generic_signatures_compared_semantically(bundle):
    gens = {(g["owner"], g["name"]): g for g in bundle["report"]["verdict"]["generic_signature_semantic_comparisons"]}
    wrap = gens[("Publisher.Metrics.MetricCollector", "Wrap")]
    assert wrap["semantic_equal"] is True
    assert wrap["blob_bytes_differ"] is True
    assert wrap["raw_blob_before"] == "300115120d011e001e00"
    assert wrap["raw_blob_after"] == "3001151211011e001e00"
    assert "TrimAudit.Contracts.Envelope<M#0>" in wrap["canonical_signature"]
    add = gens[("Publisher.Metrics.Bucket", "Add")]
    assert add["semantic_equal"] is True
    assert add["canonical_signature"] == "instance void(T#0)"
    get_value = gens[("Publisher.Metrics.Bucket", "GetValue")]
    assert get_value["canonical_signature"] == "instance T#0()"


def test_contract_reference_chain_resolved_by_role(bundle):
    chains = bundle["report"]["verdict"]["resolved_reference_chains"]
    assert len(chains) == 1
    chain = chains[0]
    assert "TrimAudit.Contracts.IReportSink" in chain["class_identity"]
    resolution = chain["resolution"]
    assert resolution["status"] == "resolved_to_role_assembly"
    assert resolution["disposition"] == "proven"
    assert resolution["role"] == "contract"
    assert resolution["match_basis"] == "semantic_signature"
    assert resolution["target_member"]["token"] == "0x06000001"
    assert resolution["target_owner"]["token"] == "0x02000002"
    assert chain["member_ref"]["token"] == "0x0A000002"
    assert chain["call_sites"] and chain["call_sites"][0]["opcode"] == "callvirt"
    assert chain["call_sites"][0]["caller_method"]["token"] == "0x0600000B"


def test_unresolved_external_member_remains_unproven(bundle):
    unproven = bundle["report"]["verdict"]["unproven_external_members"]
    assert len(unproven) == 1
    item = unproven[0]
    assert "Vendor.Legacy" in item["class_identity"]
    assert item["class_identity"].endswith("Vendor.Legacy.Telemetry.LegacyClient")
    assert item["signature"] == "static void(string)"
    assert item["resolution"]["status"] == "unresolved_external"
    assert item["resolution"]["disposition"] == "unproven"
    assert item["member_ref"]["token"] == "0x0A000001"
    assert item["call_sites"] and item["call_sites"][0]["opcode"] == "call"
    assert item["call_sites"][0]["caller_method"]["token"] == "0x0600000C"


def test_illink_xml_roots_parse(bundle):
    roots = trim_review.load_illink_roots(bundle["paths"]["roots_xml"])
    assert len(roots) == 2
    collector = next(r for r in roots if r["type"] == "Publisher.Metrics.MetricCollector")
    assert set(collector["members"]) == {".ctor", "Emit", "Record", "Flush", "Wrap"}
    options = next(r for r in roots if r["type"] == "Publisher.Metrics.MetricOptions")
    assert options["preserve"] == "all"


def test_text_report_carries_both_provenance_chains(bundle):
    text = bundle["text"]
    assert "出处 A：token 重排" in text
    assert "出处 B：真实删去" in text
    assert "MetricCollector::FormatLegacy" in text
    assert "0x06000004" in text
    assert "declared_removals/0" in text
    assert "semantic_equal=True" in text
    assert "unproven" in text
    assert "Vendor.Legacy" in text
    assert "SELF" not in text


def test_evidence_json_is_serializable_and_has_no_errors(bundle):
    encoded = json.dumps(bundle["report"], ensure_ascii=False)
    assert "trim_review" in encoded
    assert bundle["report"]["errors"] == []

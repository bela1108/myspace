import hashlib
import json
import os
import subprocess
import sys

from minidump.minidumpfile import MinidumpFile
from minidump.read_route import (
    AddressRange,
    CallPathStatus,
    CustodyGrant,
    ExternalEvidence,
    StepStatus,
    build_read_route,
    subtract_ranges,
)

from synthetic_minidump import (
    CASE_ID,
    COLLECTION_ID,
    EXTERNAL_BASE,
    EXTERNAL_SIZE,
    EXTERNAL_SOURCE_ID,
    EXCEPTION_ADDRESS,
    INSTRUCTION_BYTES,
    MODULE_BASE,
    MODULE_NAME,
    RETURN_A,
    RETURN_B,
    RSP,
    STACK_START,
    THREAD_ID,
    build_minidump,
    make_context,
    make_external_stack_bytes,
    make_stack_bytes,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXED_TIME = "2026-12-07T03:30:00+08:00"


def _parse(data):
    return MinidumpFile.parse_bytes(data)


def _grant_for(ext_data, source_id=EXTERNAL_SOURCE_ID, start=EXTERNAL_BASE, end=EXTERNAL_BASE + EXTERNAL_SIZE,
                hash_value=None, grant_id="GRANT-070"):
    return CustodyGrant(
        grant_id=grant_id,
        authorized_by="保全组-测试",
        issued_at="2026-12-07T03:00:00+08:00",
        source_ids=[source_id],
        ranges=[AddressRange(start, end)],
        preservation_hashes={source_id: hash_value or hashlib.sha256(ext_data).hexdigest()},
    )


def _full_report(**kwargs):
    dump = build_minidump()
    mf = _parse(dump)
    ext_data = make_external_stack_bytes()
    ext = ExternalEvidence(
        source_id=EXTERNAL_SOURCE_ID,
        base_address=EXTERNAL_BASE,
        data=ext_data,
        label="另一块证物：栈段落",
        collection_id=COLLECTION_ID,
        thread_id=THREAD_ID,
        captured_at="2026-12-06T21:05:00+08:00",
    )
    grant = _grant_for(ext_data)
    options = dict(
        external=[ext], grant=grant, collection_id=COLLECTION_ID,
        case_id=CASE_ID, generated_at=FIXED_TIME,
    )
    options.update(kwargs)
    return mf, ext, grant, build_read_route(mf, **options)


def test_empty_board_only_delivers_location_slots_and_completion_scope():
    report = build_read_route(case_id=CASE_ID, collection_id=COLLECTION_ID, generated_at=FIXED_TIME)
    data = report.to_dict()

    assert data["board_present"] is False
    assert data["known_exception"] is None
    assert data["call_path"]["status"] == CallPathStatus.NOT_ESTABLISHED
    assert data["call_path"]["cited_fragments"] == []
    assert data["call_path"]["return_address_candidates"] == []

    needed = " ".join(gap["needed_for"] + gap["reason"] for gap in data["gaps"])
    assert "ExceptionStream" in needed
    assert "栈段落另一块证物" in needed
    assert "保全许可" in needed
    assert "同源关系" in needed

    markdown = report.render_markdown()
    assert "待补槽位" in markdown
    assert "不输出任何完整调用路径" in markdown
    assert "7ff6" not in markdown.lower()
    json.dumps(data, ensure_ascii=False)


def test_full_route_binds_exception_context_instruction_and_overlap():
    mf, ext, grant, report = _full_report()
    data = report.to_dict()

    known = data["known_exception"]
    assert known["thread_id"] == THREAD_ID
    assert known["code_raw"] == 0xC0000005
    assert "ACCESS_VIOLATION" in known["code_name"]
    assert known["exception_address"] == EXCEPTION_ADDRESS
    assert known["context_crosscheck"] == "match"
    assert known["context"]["rip"] == EXCEPTION_ADDRESS
    assert known["context"]["rsp"] == RSP
    assert known["thread_context"]["rip"] == EXCEPTION_ADDRESS
    assert known["module"]["name"] == MODULE_NAME
    assert known["module"]["relative_offset"] == 0x1234
    assert known["module"]["module_source"] == "ModuleListStream"
    assert known["record_file_offset"] == known["stream_rva"] + 8

    steps = {step["stage"]: step for step in data["steps"]}
    assert steps["instruction_bytes"]["status"] == StepStatus.SUPPORTED
    instruction_fragment = steps["instruction_bytes"]["fragments"][0]
    assert instruction_fragment["hex"] == INSTRUCTION_BYTES.hex()
    assert instruction_fragment["source_id"].startswith("dump:memory-list:")
    assert instruction_fragment["sha256"] == hashlib.sha256(INSTRUCTION_BYTES).hexdigest()

    call_path = data["call_path"]
    assert call_path["status"] == CallPathStatus.FRAGMENTS_AVAILABLE
    assert call_path["complete_call_path"] is None
    candidate_values = {candidate["value"] for candidate in call_path["return_address_candidates"]}
    assert RETURN_A in candidate_values
    assert RETURN_B in candidate_values
    assert 0xDEADBEEFCAFEBABE not in candidate_values
    return_a = next(c for c in call_path["return_address_candidates"] if c["value"] == RETURN_A)
    assert return_a["module_name"] == MODULE_NAME
    assert return_a["relative_offset"] == 0x1890
    assert return_a["confidence"] == "raw_candidate_not_unwound"

    stack_groups = [group for group in data["overlaps"]
                    if group["start"] <= RSP and group["end"] >= RSP + 8]
    assert len(stack_groups) == 1
    group = stack_groups[0]
    assert group["agreement"] == "identical"
    assert group["independent_sources"] is True
    assert EXTERNAL_SOURCE_ID in group["source_ids"]
    assert len(group["source_ids"]) == 3
    assert {attestation["source_id"] for attestation in group["attestations"]} == set(group["source_ids"])

    source_ids = [source["source_id"] for source in data["sources"]]
    assert len(source_ids) == len(set(source_ids))
    assert any(source["source_id"] == EXTERNAL_SOURCE_ID and source["preserved"] is True
               for source in data["sources"])

    markdown = report.render_markdown()
    assert "48 89 5c 24" in markdown.lower()
    assert "0x7ff640001890" in markdown.lower()
    assert hashlib.sha256(ext.data).hexdigest() in markdown
    assert EXTERNAL_SOURCE_ID in markdown


def test_grant_scope_outside_range_denies_external_bytes():
    dump = build_minidump()
    mf = _parse(dump)
    ext_data = make_external_stack_bytes()
    ext = ExternalEvidence(EXTERNAL_SOURCE_ID, EXTERNAL_BASE, ext_data,
                           collection_id=COLLECTION_ID)
    narrow_grant = _grant_for(
        ext_data, start=STACK_START, end=STACK_START + 0x100,
        hash_value=hashlib.sha256(ext_data).hexdigest())
    report = build_read_route(mf, external=[ext], grant=narrow_grant,
                               collection_id=COLLECTION_ID, case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()

    assert any(gap["reason"] == "outside_granted_ranges" for gap in data["gaps"])
    custody = next(step for step in data["steps"] if step["stage"] == "custody_grant")
    assert custody["status"] == StepStatus.DENIED
    external_fragments = [
        fragment for step in data["steps"] for fragment in step["fragments"]
        if fragment["source_id"] == EXTERNAL_SOURCE_ID
    ]
    assert external_fragments == []
    overlap_group = next(group for group in data["overlaps"]
                         if group["start"] <= RSP and group["end"] >= RSP + 8)
    assert EXTERNAL_SOURCE_ID not in overlap_group["source_ids"]
    assert len(overlap_group["source_ids"]) == 2
    assert data["call_path"]["status"] == CallPathStatus.FRAGMENTS_AVAILABLE


def test_external_evidence_without_grant_is_not_read():
    dump = build_minidump()
    mf = _parse(dump)
    ext = ExternalEvidence(EXTERNAL_SOURCE_ID, EXTERNAL_BASE, make_external_stack_bytes(),
                           collection_id=COLLECTION_ID)
    report = build_read_route(mf, external=[ext], collection_id=COLLECTION_ID,
                               case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()
    assert any(gap["reason"] == "missing_custody_grant" for gap in data["gaps"])
    custody = next(step for step in data["steps"] if step["stage"] == "custody_grant")
    assert custody["status"] == StepStatus.DENIED
    assert not [f for f in data["call_path"]["cited_fragments"]
                 if f["source_id"] == EXTERNAL_SOURCE_ID]


def test_unrelated_external_stack_stays_independent_and_blocks_call_path():
    dump = build_minidump(include_thread_stack=False, include_memory_stack=False)
    mf = _parse(dump)
    ext_data = make_external_stack_bytes()
    ext = ExternalEvidence(EXTERNAL_SOURCE_ID, EXTERNAL_BASE, ext_data,
                           label="另一块证物：栈段落", collection_id="COL-OTHER-CASE")
    grant = _grant_for(ext_data)
    report = build_read_route(mf, external=[ext], grant=grant, collection_id=COLLECTION_ID,
                               case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()

    assert data["call_path"]["status"] == CallPathStatus.NOT_ESTABLISHED
    assert data["call_path"]["cited_fragments"] == []
    assert data["call_path"]["return_address_candidates"] == []
    assert data["overlaps"] == []
    stack_step = next(step for step in data["steps"] if step["stage"] == "stack_route")
    assert any(fragment["source_id"] == EXTERNAL_SOURCE_ID for fragment in stack_step["fragments"])
    markdown = report.render_markdown()
    assert "collection_id_mismatch" in markdown or "未通过同源闸门" in markdown
    assert "不输出任何完整调用路径" in markdown


def test_same_source_external_stack_can_supplement_exact_fragments():
    dump = build_minidump(include_thread_stack=False, include_memory_stack=False)
    mf = _parse(dump)
    ext_data = make_external_stack_bytes()
    ext = ExternalEvidence(EXTERNAL_SOURCE_ID, EXTERNAL_BASE, ext_data,
                           label="另一块证物：栈段落", collection_id=COLLECTION_ID,
                           thread_id=THREAD_ID)
    grant = _grant_for(ext_data)
    report = build_read_route(mf, external=[ext], grant=grant, collection_id=COLLECTION_ID,
                               case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()

    call_path = data["call_path"]
    assert call_path["status"] == CallPathStatus.FRAGMENTS_AVAILABLE
    cited_sources = {fragment["source_id"] for fragment in call_path["cited_fragments"]}
    assert cited_sources == {EXTERNAL_SOURCE_ID}
    candidates = call_path["return_address_candidates"]
    assert {candidate["value"] for candidate in candidates} >= {RETURN_A, RETURN_B}
    assert all(candidate["source_id"] == EXTERNAL_SOURCE_ID for candidate in candidates)
    markdown = report.render_markdown()
    assert "0x7ff640001890" in markdown.lower()
    assert hashlib.sha256(ext_data).hexdigest() in markdown


def test_preservation_hash_mismatch_blocks_same_source_citation():
    dump = build_minidump()
    mf = _parse(dump)
    ext_data = make_external_stack_bytes()
    ext = ExternalEvidence(EXTERNAL_SOURCE_ID, EXTERNAL_BASE, ext_data,
                           collection_id=COLLECTION_ID)
    bad_grant = _grant_for(ext_data, hash_value="0" * 64)
    report = build_read_route(mf, external=[ext], grant=bad_grant,
                               collection_id=COLLECTION_ID, case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()
    assert any(gap["reason"] == "preservation_hash_mismatch" for gap in data["gaps"])
    custody = next(step for step in data["steps"] if step["stage"] == "custody_grant")
    assert custody["status"] == StepStatus.CONFLICT
    ext_source = next(source for source in data["sources"] if source["source_id"] == EXTERNAL_SOURCE_ID)
    assert ext_source["preserved"] is False
    assert not [f for f in data["call_path"]["cited_fragments"]
                 if f["source_id"] == EXTERNAL_SOURCE_ID]
    assert data["call_path"]["status"] == CallPathStatus.FRAGMENTS_AVAILABLE


def test_context_divergence_kept_as_conflict_not_silently_merged():
    divergent_context = make_context(rip=EXCEPTION_ADDRESS + 0x10)
    dump = build_minidump(exception_context=divergent_context)
    mf = _parse(dump)
    report = build_read_route(mf, collection_id=COLLECTION_ID, case_id=CASE_ID, generated_at=FIXED_TIME)
    data = report.to_dict()
    known = data["known_exception"]
    assert known["context"]["rip"] == EXCEPTION_ADDRESS + 0x10
    assert known["thread_context"]["rip"] == EXCEPTION_ADDRESS
    assert known["context_crosscheck"] == "diverge"
    context_step = next(step for step in data["steps"] if step["stage"] == "thread_context")
    assert context_step["status"] == StepStatus.CONFLICT
    instruction_step = next(step for step in data["steps"] if step["stage"] == "instruction_bytes")
    assert instruction_step["status"] == StepStatus.SUPPORTED


def test_minidumpfile_exposes_build_read_route():
    mf = _parse(build_minidump())
    report = mf.build_read_route(collection_id=COLLECTION_ID, case_id=CASE_ID, generated_at=FIXED_TIME)
    assert report.board_present is True
    assert report.known_exception is not None
    assert report.known_exception.thread_id == THREAD_ID


def test_range_helpers_and_subtraction():
    requested = AddressRange(0x1000, 0x2000)
    accounted = [AddressRange(0x1200, 0x1800)]
    remaining = subtract_ranges(requested, accounted)
    assert remaining == [AddressRange(0x1000, 0x1200), AddressRange(0x1800, 0x2000)]
    assert AddressRange(0x10, 0x20).intersect(AddressRange(0x18, 0x30)) == AddressRange(0x18, 0x20)


def test_cli_manifest_route_and_empty_board(tmp_path):
    dump_path = tmp_path / "service.dmp"
    dump_path.write_bytes(build_minidump())
    ext_data = make_external_stack_bytes()
    artifact_path = tmp_path / "stack_other.bin"
    artifact_path.write_bytes(ext_data)

    manifest = {
        "case_id": CASE_ID,
        "collection_id": COLLECTION_ID,
        "artifacts": [
            {
                "source_id": EXTERNAL_SOURCE_ID,
                "path": "stack_other.bin",
                "base_address": "0x20f000",
                "label": "另一块证物：栈段落",
                "collection_id": COLLECTION_ID,
                "thread_id": THREAD_ID,
            }
        ],
    }
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    grant = _grant_for(ext_data)
    grant_path = tmp_path / "grant.json"
    grant_path.write_text(json.dumps(grant.to_dict() if hasattr(grant, "to_dict") else grant.summary(),
                                     ensure_ascii=False), encoding="utf-8")
    json_path = tmp_path / "route.json"
    md_path = tmp_path / "route.md"

    env = os.environ.copy()
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(
        [sys.executable, "-m", "minidump", str(dump_path),
         "--read-route", "--route-manifest", str(manifest_path),
         "--route-grant", str(grant_path), "--route-case-id", CASE_ID,
         "--route-collection-id", COLLECTION_ID,
         "--route-json", str(json_path), "--route-out", str(md_path)],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["board_present"] is True
    assert payload["known_exception"]["exception_address"] == EXCEPTION_ADDRESS
    assert payload["call_path"]["status"] == CallPathStatus.FRAGMENTS_AVAILABLE
    markdown = md_path.read_text(encoding="utf-8")
    assert "可证读取路线报告" in markdown
    assert EXTERNAL_SOURCE_ID in markdown

    empty_md = tmp_path / "empty_board.md"
    empty_result = subprocess.run(
        [sys.executable, "-m", "minidump", "--read-route",
         "--route-case-id", CASE_ID, "--route-out", str(empty_md)],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=180)
    assert empty_result.returncode == 0, empty_result.stdout + empty_result.stderr
    empty_text = empty_md.read_text(encoding="utf-8")
    assert "待补槽位" in empty_text
    assert "不输出任何完整调用路径" in empty_text

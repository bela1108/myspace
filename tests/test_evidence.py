import json
import os
import shutil
import sqlite3

import pytest

from Evtx.evidence import (
    SheetIntegrityError,
    SourceIndex,
    build_merged_evidence_view,
    format_text_report,
    load_sampling_sheet,
    main,
    query_evidence_view,
    restore_evidence,
    write_sqlite_view,
)

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
EVIDENCE = os.path.join(DATA, "evidence")
SECURITY = os.path.join(DATA, "security.evtx")
SHEET_A = os.path.join(EVIDENCE, "audit-a.sampling.json")
SHEET_B = os.path.join(EVIDENCE, "audit-b.sampling.json")
RULE = {"id": "test-rule", "version": 1, "period": "2016-07-08"}


def make_sheet(sheet_id, group, source, records, rule=None):
    return {
        "schema": "evtx-sampling-sheet/v1",
        "sheet_id": sheet_id,
        "group": group,
        "sampling_rule": rule or RULE,
        "selections": [
            {
                "selection_id": "{}-{:03d}".format(group, index),
                "source": source,
                "record_number": record,
                "responsibility": {"group": group, "auditor": group.lower()},
            }
            for index, record in enumerate(records, 1)
        ],
    }


def test_sealed_sampling_sheets_and_acceptance_report():
    sheet_a = load_sampling_sheet(SHEET_A)
    sheet_b = load_sampling_sheet(SHEET_B)
    assert sheet_a.sealed and sheet_a.seal_valid is True
    assert sheet_b.sealed and sheet_b.seal_valid is True
    assert [selection["record_number"] for selection in sheet_a.selections()] == [22, 121]
    assert [selection["record_number"] for selection in sheet_b.selections()] == [22, 122]

    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["sampling_rule"]["consistent"] is True
    assert report["counts"]["selections"] == 4
    assert report["counts"]["unresolved_selections"] == 0
    assert report["counts"]["reliable_intersection_groups"] == 1
    assert report["counts"]["potential_duplicate_groups"] == 1

    intersection = report["reliable_intersection"][0]
    assert intersection["relationship"] == "same_record_multi_group"
    assert intersection["same_original_record"] is True
    assert intersection["record"]["number"] == 22
    assert intersection["groups"] == ["A", "B"]
    assert intersection["selection_count"] == 2
    assert all(selection["chunk"]["confirmed"] for selection in intersection["selections"])

    duplicate = report["potential_duplicates"][0]
    assert duplicate["relationship"] == "similar_distinct_records"
    assert duplicate["same_original_record"] is False
    assert duplicate["reliable"] is False
    assert duplicate["record_count"] == 2
    assert duplicate["groups"] == ["A", "B"]
    numbers = {instance["record"]["number"] for instance in duplicate["instances"]}
    assert numbers == {121, 122}
    assert duplicate["similarity"]["min"] >= 0.98
    assert report["unique_selections"] == []

    text = format_text_report(report)
    assert "RELIABLE INTERSECTION" in text
    assert "POTENTIAL DUPLICATES" in text
    assert "record 22" in text
    assert "record 121" in text and "record 122" in text


def test_tampered_sealed_sheet_is_rejected(tmp_path):
    with open(SHEET_A, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    document["payload"]["selections"][0]["record_number"] = 23
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(SheetIntegrityError):
        load_sampling_sheet(str(tampered))


def test_similar_but_distinct_records_are_potential_duplicates():
    sheet_a = make_sheet("A", "A", SECURITY, [121])
    sheet_b = make_sheet("B", "B", SECURITY, [123])
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["reliable_intersection"] == []
    assert report["counts"]["potential_duplicate_groups"] == 1
    duplicate = report["potential_duplicates"][0]
    assert duplicate["similarity"]["mean"] >= 0.98
    assert "highly similar" in duplicate["reason"]
    assert {instance["record"]["number"] for instance in duplicate["instances"]} == {121, 123}


def test_same_record_in_two_copies_is_reliable(tmp_path):
    copied = tmp_path / "security-copy.evtx"
    shutil.copyfile(SECURITY, copied)
    sheet_a = make_sheet("A", "A", SECURITY, [22])
    sheet_b = make_sheet("B", "B", str(copied), [22])
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["counts"]["reliable_intersection_groups"] == 1
    assert report["counts"]["potential_duplicate_groups"] == 0
    intersection = report["reliable_intersection"][0]
    paths = {provenance["source"]["path"] for provenance in intersection["provenances"]}
    assert paths == {os.path.abspath(SECURITY), str(copied)}


def test_repeat_within_one_group_is_not_an_intersection():
    sheet_a = make_sheet("A", "A", SECURITY, [22, 22])
    sheet_b = make_sheet("B", "B", SECURITY, [121])
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["reliable_intersection"] == []
    assert report["counts"]["within_group_repeat_groups"] == 1
    assert report["within_group_repeats"][0]["selection_count"] == 2


def test_bad_chunk_checksum_prevents_reliable_intersection(tmp_path):
    copied = tmp_path / "security-bad-chunk.evtx"
    shutil.copyfile(SECURITY, copied)
    with open(copied, "r+b") as handle:
        handle.seek(0x1000 + 0x34)
        original = handle.read(1)
        handle.seek(0x1000 + 0x34)
        handle.write(bytes([original[0] ^ 0xFF]))
    sheet_a = make_sheet("A", "A", str(copied), [22])
    sheet_b = make_sheet("B", "B", str(copied), [22])
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["reliable_intersection"] == []
    assert report["counts"]["unconfirmed_intersection_groups"] == 1
    entry = report["unconfirmed_intersection"][0]
    assert entry["same_original_record"] is True
    assert entry["reliable"] is False
    assert any("checksum" in warning for warning in entry["warnings"])


def test_restore_preserves_both_group_references(tmp_path):
    report = build_merged_evidence_view([SHEET_A, SHEET_B])
    manifest = restore_evidence(report, str(tmp_path / "restore"))
    assert manifest["counts"]["restored_records"] == 3
    assert manifest["counts"]["selection_references"] == 4
    assert os.path.isfile(manifest["manifest_path"])
    by_number = {item["record"]["number"]: item for item in manifest["items"]}
    assert set(by_number) == {22, 121, 122}
    assert {selection["group"] for selection in by_number[22]["selections"]} == {"A", "B"}
    for item in manifest["items"]:
        with open(item["path"], "rb") as handle:
            import hashlib

            assert hashlib.sha256(handle.read()).hexdigest() == item["record"]["sha256"]


def test_query_and_sqlite_surfaces(tmp_path):
    report = build_merged_evidence_view([SHEET_A, SHEET_B])
    assert len(query_evidence_view(report, classification="reliable", group="B")) == 1
    assert len(query_evidence_view(report, classification="potential", record_number=122)) == 1
    assert query_evidence_view(report, classification="unique") == []

    database = tmp_path / "evidence.sqlite"
    write_sqlite_view(report, str(database))
    connection = sqlite3.connect(str(database))
    try:
        assert connection.execute("select count(*) from merged_evidence").fetchone()[0] == 4
        rows = connection.execute(
            "select distinct entry_id from merged_evidence where section = 'potential_duplicates'"
        ).fetchall()
        assert rows == [("D-0001",)]
    finally:
        connection.close()


def test_sampling_rule_mismatch_is_reported():
    sheet_a = make_sheet("A", "A", SECURITY, [22], rule={"id": "A-rule"})
    sheet_b = make_sheet("B", "B", SECURITY, [22], rule={"id": "B-rule"})
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["sampling_rule"]["consistent"] is False
    assert any("sampling rules differ" in warning for warning in report["warnings"])
    assert report["counts"]["reliable_intersection_groups"] == 1


def test_compatibility_alias_returns_same_view():
    from Evtx.merge import merge_sampling_sheets

    first = merge_sampling_sheets([SHEET_A, SHEET_B], generated_at="fixed")
    second = build_merged_evidence_view([SHEET_A, SHEET_B], generated_at="fixed")
    assert first == second


def test_alias_fields_and_top_level_chunk_metadata():
    sheet_a = {
        "sheet_id": "alias-a",
        "team": "A",
        "evtx": SECURITY,
        "rule": RULE,
        "samples": [
            {"record_id": 22, "chunk_index": 0, "chunk_offset": 4096, "chunk_confirmed": True},
        ],
    }
    sheet_b = {
        "sheet_id": "alias-b",
        "team": "B",
        "provenance": {"source": SECURITY},
        "rule": RULE,
        "samples": [
            {"provenance": {"record": {"number": 22}, "chunk": {"index": 0, "confirmed": True}}},
        ],
    }
    report = build_merged_evidence_view([sheet_a, sheet_b])
    assert report["counts"]["reliable_intersection_groups"] == 1
    assert report["reliable_intersection"][0]["record"]["number"] == 22


def test_source_index_marks_all_fixture_chunks_confirmed():
    index = SourceIndex(SECURITY)
    assert index.summary()["confirmed_chunk_count"] == 26
    assert index.summary()["unconfirmed_chunk_count"] == 0
    assert index.get(22) is not None


def test_cli_requires_seals_and_restores_references(tmp_path, capsys):
    restore_dir = tmp_path / "cli-restore"
    code = main(
        [
            "--require-sealed",
            "--restore-dir",
            str(restore_dir),
            SHEET_A,
            SHEET_B,
        ]
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "RELIABLE INTERSECTION" in output
    assert "POTENTIAL DUPLICATES" in output
    assert (restore_dir / "restore-manifest.json").is_file()

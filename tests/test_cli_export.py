"""CLI end-to-end: report + slice artifacts, export fidelity and concat."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from forensic_slice.cli import main
from forensic_slice.pcap_source import load_physical_capture


def test_cli_build_samples(tmp_path: Path) -> None:
    out = tmp_path / "samples"
    assert main(["build-samples", "--out", str(out)]) == 0
    assert (out / "collection_manifest.json").is_file()
    assert (out / "pcaps" / "segment_alpha_cpA.pcap").is_file()


def test_cli_query_writes_report_pcaps_and_provenance(
    scenario_root: Path, tmp_path: Path
) -> None:
    out = tmp_path / "cli_out"
    rc = main(
        [
            "query",
            "--manifest",
            str(scenario_root / "collection_manifest.json"),
            "--session",
            "SES-FIC-0001",
            "--sample",
            "systematic:3",
            "--out",
            str(out),
        ]
    )
    assert rc == 0

    report = json.loads((out / "slice_report.json").read_text(encoding="utf-8"))
    assert report["schema"] == "forensic-slice-report/1"
    assert len(report["slices"]) == 3

    for slice_data in report["slices"]:
        identity = slice_data["identity"]
        slice_id = identity["slice_id"]
        pcap_path = out / "slices" / f"{slice_id}.pcap"
        map_path = out / "slices" / f"{slice_id}.provenance.json"
        assert pcap_path.is_file() and map_path.is_file()

        provenance = json.loads(map_path.read_text(encoding="utf-8"))
        exported = load_physical_capture(pcap_path)
        expected_count = identity["boundary"]["selected_record_count"]
        assert len(exported.records) == expected_count
        assert len(provenance["records"]) == expected_count

        for output_index, entry in enumerate(provenance["records"]):
            location = entry["location"]
            source_capture = load_physical_capture(location["source_path"])
            source_record = source_capture.records[location["record_index"] - 1]
            assert exported.records[output_index].frame == source_record.frame
            assert location["record_offset"] == source_record.record_offset
            exported_sha = hashlib.sha256(
                exported.records[output_index].frame
            ).hexdigest()
            assert entry["frame_sha256"] == exported_sha


def test_cli_fail_on_ambiguity_returns_3(scenario_root: Path, tmp_path: Path) -> None:
    report_path = tmp_path / "report.json"
    rc = main(
        [
            "query",
            "--manifest",
            str(scenario_root / "collection_manifest.json"),
            "--session",
            "SES-FIC-0001",
            "--report",
            str(report_path),
            "--fail-on-ambiguity",
        ]
    )
    assert rc == 3
    assert report_path.is_file()


def test_cli_explicit_point_query_no_ambiguity_exit(scenario_root: Path, tmp_path: Path) -> None:
    rc = main(
        [
            "query",
            "--manifest",
            str(scenario_root / "collection_manifest.json"),
            "--session",
            "SES-FIC-0002",
            "--point",
            "CP-ALPHA",
            "--report",
            str(tmp_path / "alpha.json"),
            "--fail-on-ambiguity",
        ]
    )
    assert rc == 0


def test_cli_concat_merges_with_provenance_map(scenario_root: Path, tmp_path: Path) -> None:
    alpha = scenario_root / "pcaps" / "segment_alpha_cpA.pcap"
    bravo = scenario_root / "pcaps" / "segment_bravo_cpB.pcap"
    merged = tmp_path / "merged.pcap"
    provenance = tmp_path / "concat_provenance.json"
    rc = main(
        [
            "concat",
            str(alpha),
            str(bravo),
            "--out",
            str(merged),
            "--provenance",
            str(provenance),
        ]
    )
    assert rc == 0

    merged_capture = load_physical_capture(merged)
    assert len(merged_capture.records) == 22
    mapping = json.loads(provenance.read_text(encoding="utf-8"))
    assert len(mapping["records"]) == 22

    alpha_capture = load_physical_capture(alpha)
    bravo_capture = load_physical_capture(bravo)
    expected_frames = [r.frame for r in alpha_capture.records] + [
        r.frame for r in bravo_capture.records
    ]
    assert [r.frame for r in merged_capture.records] == expected_frames
    assert mapping["records"][0]["output_index"] == 1
    assert mapping["records"][0]["location"]["record_index"] == 1


def test_cli_verify_reports_all_hashes_ok(scenario_root: Path) -> None:
    rc = main(
        [
            "verify",
            "--manifest",
            str(scenario_root / "collection_manifest.json"),
        ]
    )
    assert rc == 0

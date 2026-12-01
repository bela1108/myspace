"""CLI and end-to-end subprocess tests."""

import json
import subprocess
import sys

from pathlib import Path

import pytest

from session_merge.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_cli_generate_and_analyze_via_main(tmp_path, capsys):
    out = tmp_path / "fixture"
    assert main(["generate", "--out", str(out)]) == 0
    assert (out / "cp_lan.pcap").exists()
    assert (out / "cp_wan.pcap").exists()
    assert (out / "mapping_events.jsonl").exists()

    json_path = tmp_path / "report.json"
    md_path = tmp_path / "report.md"
    rc = main([
        "analyze",
        "--point", f"cp-lan={out / 'cp_lan.pcap'}",
        "--point", f"cp-wan={out / 'cp_wan.pcap'}",
        "--mappings", str(out / "mapping_events.jsonl"),
        "--json", str(json_path),
        "--markdown", str(md_path),
    ])
    assert rc == 0
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["summary"]["evidence_sessions"]["proven"] == 4
    assert report["summary"]["correlation_decisions"]["rejected"] == 1
    markdown = md_path.read_text(encoding="utf-8")
    assert "双点会话合并证据报告" in markdown
    assert "no_mapping_proof" in markdown
    captured = capsys.readouterr()
    assert "negative-control rejections: 1" in captured.out


def test_cli_analyze_missing_point_errors(tmp_path):
    with pytest.raises(SystemExit):
        main(["analyze", "--mappings", str(tmp_path / "missing.jsonl")])


def test_subprocess_module_runs_on_shipped_fixture(tmp_path):
    json_out = tmp_path / "shipped_report.json"
    md_out = tmp_path / "shipped_report.md"
    proc = subprocess.run(
        [
            sys.executable, "-m", "session_merge.cli", "analyze",
            "--point", f"cp-lan={ROOT / 'fixtures/dual_point/cp_lan.pcap'}",
            "--point", f"cp-wan={ROOT / 'fixtures/dual_point/cp_wan.pcap'}",
            "--mappings", str(ROOT / "fixtures/dual_point/mapping_events.jsonl"),
            "--json", str(json_out),
            "--markdown", str(md_out),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["summary"]["evidence_sessions"]["proven"] == 4
    assert report["summary"]["correlation_decisions"]["rejected"] == 1
    assert md_out.exists()

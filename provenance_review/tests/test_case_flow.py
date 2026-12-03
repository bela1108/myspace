"""端到端集成测试：真实 detect-secrets 扫描 + baseline + 清单 + 失效重审 + CLI。"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from detect_secrets.core import baseline as ds_baseline

from provenance_review import cli
from provenance_review.fingerprints import sha256_file
from provenance_review.hygiene import find_plaintext_leaks
from provenance_review.ingest import scan_paths_to_baseline
from provenance_review.review import review_case
from provenance_review.store import add_supplement
from provenance_review.store import build_case
from provenance_review.store import load_case


AWS_FAKE = "AKIAIOSFODNN7EXAMPLE"


class CaseFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(
            tempfile.mkdtemp(prefix="pr_flow_", dir=os.environ.get("TMPDIR"))
        )
        self.root = self.tmp / "case_root"
        (self.root / "sources").mkdir(parents=True)
        (self.root / "dist").mkdir(parents=True)
        (self.root / "materials").mkdir(parents=True)
        (self.root / "sources" / "config.py").write_text(
            f'AWS_KEY = "{AWS_FAKE}"\n', encoding="utf-8"
        )
        (self.root / "dist" / "bundle.js").write_text(
            f'const k = "{AWS_FAKE}";\n', encoding="utf-8"
        )
        manifest = {
            "schema": "provenance-build-manifest/v1",
            "manifest_id": "M-TEST",
            "artifacts": [
                {
                    "artifact_id": "A1",
                    "path": "dist/bundle.js",
                    "kind": "bundle",
                    "build_step": "bundle",
                    "sha256": sha256_file(self.root / "dist" / "bundle.js"),
                    "size": (self.root / "dist" / "bundle.js").stat().st_size,
                    "inputs": [
                        {
                            "path": "sources/config.py",
                            "role": "source",
                            "sha256": sha256_file(
                                self.root / "sources" / "config.py"
                            ),
                            "size": (self.root / "sources" / "config.py").stat().st_size,
                        }
                    ],
                }
            ],
        }
        (self.root / "manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
        self.baseline = self.root / "baseline.json"
        scan_paths_to_baseline(
            self.root,
            ["sources/config.py", "dist/bundle.js"],
            self.baseline,
        )
        self.cdir = self.root / "store" / "T-CASE"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build_review_invalidation_supplement_hygiene_cli(self):
        case = build_case(
            case_id="T-CASE",
            root=self.root,
            manifest_path="manifest.json",
            baseline_paths=["baseline.json"],
            case_store_root=self.root / "store",
        )
        self.assertEqual(len(case.occurrences), 2)

        report_a = review_case(self.cdir, note="首次重审")
        case_a = load_case(self.cdir)
        self.assertEqual(len(case_a.findings), 1)
        finding_a = case_a.findings[0]
        self.assertEqual(finding_a.grade, "L4")
        self.assertTrue(finding_a.multi_source)

        # 案件写出的 baseline 是合法 detect-secrets baseline，可被官方 API 读回。
        case_baseline_path = self.cdir / "baselines" / "case-baseline.json"
        raw = ds_baseline.load_from_file(str(case_baseline_path))
        collection = ds_baseline.load(raw)
        self.assertEqual(len(list(collection)), 2)

        # 记录中绝不出现明文密钥。
        leaks = find_plaintext_leaks(self.cdir, [AWS_FAKE])
        self.assertEqual(leaks, [])
        case_json_text = (self.cdir / "case.json").read_text(encoding="utf-8")
        self.assertNotIn(AWS_FAKE, case_json_text)
        self.assertIn("hashed_secret", case_json_text)

        # 源路径失效后重审：案件仍可加载，等级降为 L3，工件侧仍复验一致。
        os.rename(self.root / "sources", self.root / "sources_GONE")
        report_b = review_case(self.cdir, note="源失效后重审")
        self.assertTrue(report_b.summary["re_reviewable"])
        case_b = load_case(self.cdir)
        finding_b = case_b.findings[0]
        self.assertEqual(finding_b.grade, "L3")
        self.assertIn("source_path_unavailable", finding_b.gap_codes)
        source_check = next(
            c for c in report_b.occurrence_checks
            if c["state"] == "missing"
        )
        self.assertEqual(source_check["state"], "missing")
        artifact_checks = [
            c for c in report_b.occurrence_checks
            if c["state"] == "rescan_confirmed"
        ]
        self.assertEqual(len(artifact_checks), 1)

        # 补录一份哈希钉住的材料并再次重审，流程不报错且材料核验通过。
        material = self.root / "materials" / "chain-note.json"
        material.write_text(
            json.dumps({"note": "补录的构建链说明（无密钥内容）"}),
            encoding="utf-8",
        )
        supplement = add_supplement(
            self.cdir,
            target_type="finding",
            target_id=finding_b.finding_id,
            kind="chain_note",
            title="构建链说明补录",
            material_path="materials/chain-note.json",
            provided_by="reviewer",
            note="测试补录",
            attests_chain=True,
        )
        report_c = review_case(self.cdir, note="补录后重审")
        sup_check = next(
            c for c in report_c.supplement_checks
            if c["supplement_id"] == supplement.supplement_id
        )
        self.assertEqual(sup_check["state"], "verified")
        case_c = load_case(self.cdir)
        self.assertEqual(len(case_c.review_history), 3)

        # CLI 子命令在同进程内也能工作（等效于新进程加载案件）。
        self.assertEqual(
            cli.main(["show", "--case-store", str(self.cdir)]), 0
        )
        self.assertEqual(
            cli.main(["review", "--case-store", str(self.cdir)]), 0
        )
        self.assertEqual(
            cli.main([
                "check-hygiene",
                "--case-store", str(self.cdir),
                "--forbidden-value", AWS_FAKE,
            ]),
            0,
        )

    def test_add_supplement_requires_material_or_digest(self):
        build_case(
            case_id="T-CASE",
            root=self.root,
            manifest_path="manifest.json",
            baseline_paths=["baseline.json"],
            case_store_root=self.root / "store",
        )
        with self.assertRaises(Exception):
            add_supplement(
                self.cdir,
                target_type="chain",
                target_id="ART-9",
                kind="att",
                title="无材料",
                material_path="materials/does-not-exist.json",
                provided_by="t",
            )


if __name__ == "__main__":
    unittest.main()

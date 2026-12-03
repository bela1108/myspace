"""验证随包交付的三件虚拟工件、清单与端到端失效重审弧线。"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path

from provenance_review.demo import run_verification
from provenance_review.manifest import load_manifest
from provenance_review.fingerprints import sha256_file


PKG_DIR = Path(__file__).resolve().parents[1]
FIXTURES = PKG_DIR / "fixtures"


class ShippedFixturesTests(unittest.TestCase):
    def test_three_artifacts_and_manifest_digests_match(self):
        raw, links = load_manifest(FIXTURES / "build_manifest.json")
        self.assertEqual(raw["schema"], "provenance-build-manifest/v1")
        self.assertEqual(len(links), 3)
        artifact_paths = [link.path for link in links]
        self.assertEqual(
            artifact_paths,
            [
                "artifacts/gsb-service-1.0.0.bundle.js",
                "artifacts/generated/runtime.config.json",
                "artifacts/legacy_hotfix_2025q1.txt",
            ],
        )
        for link in links:
            artifact_file = FIXTURES / link.path
            self.assertTrue(artifact_file.is_file(), link.path)
            self.assertEqual(sha256_file(artifact_file), link.sha256)
            self.assertEqual(artifact_file.stat().st_size, link.size)
            for item in link.inputs:
                input_file = FIXTURES / item.path
                self.assertTrue(input_file.is_file(), item.path)
                self.assertEqual(sha256_file(input_file), item.sha256)

    def test_demo_verification_passes_in_temp_stage(self):
        tmp = Path(
            tempfile.mkdtemp(prefix="pr_demo_test_", dir=os.environ.get("TMPDIR"))
        )
        try:
            result = run_verification(stage=tmp / "runtime", write_canonical=False)
            failed = [
                f"{step.name}: {step.detail}"
                for step in result.steps
                if not step.ok
            ]
            self.assertTrue(result.ok, msg="\n".join(failed))
            self.assertEqual(
                result.timeline["aws"], {"A": "L4", "B": "L3", "C": "L3"}
            )
            self.assertEqual(
                result.timeline["slack"], {"A": "L4", "B": "L3", "C": "L3"}
            )
            self.assertEqual(
                result.timeline["github"], {"A": "L1", "B": "L1", "C": "L2"}
            )
            self.assertEqual(result.leaks, [])
            self.assertTrue((result.stage / "sources_INVALIDATED").is_dir())
            self.assertFalse((result.stage / "sources").exists())
            latest_md = result.case_dir / "reports" / "latest.md"
            self.assertTrue(latest_md.is_file())
            report_text = latest_md.read_text(encoding="utf-8")
            self.assertIn("L3", report_text)
            self.assertIn("LEAD-HIST-2024-0719", report_text)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

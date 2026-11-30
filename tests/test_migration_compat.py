#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import os
import unittest

from migration import check_compat


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestMigrationCompat(unittest.TestCase):

    def manifest_path(self, name):
        return os.path.join(REPO_ROOT, "migration", name)

    def load_manifest(self, name):
        import json
        with open(self.manifest_path(name), "r") as handle:
            return json.load(handle)

    def test_signed_manifest_is_accepted(self):
        manifest = self.load_manifest("manifest.json")
        registry = check_compat.registry_by_code()
        findings = []
        for retirement in manifest["retirements"]:
            findings.extend(check_compat.check_retirement(retirement, registry))

        self.assertEqual(findings, [])

    def test_split_capability_hits_each_successor_on_its_own_fixture(self):
        manifest = self.load_manifest("manifest.json")
        retirement = next(
            item for item in manifest["retirements"]
            if item["old_code"] == "DUO103"
        )
        registry = check_compat.registry_by_code()
        old_class, _ = check_compat.check_identities(retirement, registry)

        observed = {}
        for guarantee in retirement["guarantees"]:
            source = check_compat.read_fixture(guarantee["fixture"])
            old_hits = check_compat.run_linter(old_class, source)
            new_hits = check_compat.run_linter(
                registry[guarantee["successor_code"]], source
            )
            observed[guarantee["id"]] = (old_hits, new_hits)

        self.assertEqual(
            observed["DUO103-G1"], ({"DUO103"}, {"DUO2031"})
        )
        self.assertEqual(
            observed["DUO103-G2"], ({"DUO103"}, {"DUO2032"})
        )
        self.assertEqual(
            observed["DUO103-G3"], ({"DUO103"}, {"DUO2033"})
        )

    def test_missing_fixture_receipt_names_fixture_and_successor(self):
        manifest_path = self.manifest_path("demo_broken_manifest.json")
        import json
        with open(manifest_path, "r") as handle:
            manifest = json.load(handle)

        registry = check_compat.registry_by_code()
        retirement = manifest["retirements"][0]
        findings = check_compat.check_retirement(retirement, registry)

        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.kind, "fixture-missing")
        self.assertEqual(finding.guarantee_id, "DUO103-G3")
        self.assertEqual(
            finding.fixture,
            "migration/fixtures/duo103/g3_pickle_unpickler_DELETED.py",
        )
        self.assertEqual(finding.successor_code, "DUO2033")

        receipt = check_compat.build_receipt(manifest_path, manifest, findings)
        self.assertIn("DUO103-G3: FAIL [fixture-missing]", receipt)
        self.assertIn(
            "migration/fixtures/duo103/g3_pickle_unpickler_DELETED.py",
            receipt,
        )
        self.assertIn("successor rule:   DUO2033", receipt)
        self.assertIn("RESULT: REJECTED", receipt)

    def test_main_returns_nonzero_for_broken_manifest(self):
        try:
            import sys
            from io import StringIO
            saved_stdout = sys.stdout
            sys.stdout = StringIO()
            exit_code = check_compat.main([
                "--manifest", self.manifest_path("demo_broken_manifest.json")
            ])
        finally:
            sys.stdout = saved_stdout
        self.assertEqual(exit_code, 1)

    def test_silent_successor_is_rejected_even_when_fixture_exists(self):
        manifest = self.load_manifest("manifest.json")
        retirement = next(
            item for item in manifest["retirements"]
            if item["old_code"] == "DUO103"
        )
        registry = check_compat.registry_by_code()

        original_read = check_compat.read_fixture
        benign_source = "x = 1\n"
        check_compat.read_fixture = lambda _path: benign_source
        try:
            findings = check_compat.check_retirement(retirement, registry)
        finally:
            check_compat.read_fixture = original_read

        kinds = {finding.kind for finding in findings}
        self.assertEqual(
            kinds, {"old-silent", "successor-silent"}
        )
        for finding in findings:
            self.assertIn(finding.successor_code,
                          {"DUO2031", "DUO2032", "DUO2033"})


if __name__ == "__main__":
    unittest.main()

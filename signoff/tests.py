"""Tests for the migration sign-off record.

All tests work on temporary copies of the config and samples, so the
checked-in record is never touched.  Changes are simulated by editing the
temporary inputs, which is sufficient to exercise the reset semantics.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

from signoff import core

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


class SignoffTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="signoff-test-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.config_path = os.path.join(self.tmp, "config.json")
        self.record_path = os.path.join(self.tmp, "record.json")
        shutil.copy(os.path.join(HERE, "config.json"), self.config_path)
        shutil.copytree(
            os.path.join(HERE, "samples"), os.path.join(self.tmp, "samples")
        )

    def run_signoff(self, now=1000):
        return core.run(self.config_path, self.record_path, now=now)

    def verify(self):
        return core.verify(self.config_path, self.record_path)

    def load_record(self):
        return core.load_record(self.record_path)

    def edit_sample(self, sample_id, transform):
        with open(self.config_path, encoding="utf-8") as f:
            config = json.load(f)
        path = os.path.join(self.tmp, config["samples"][sample_id]["path"])
        with open(path, "rb") as f:
            data = f.read()
        with open(path, "wb") as f:
            f.write(transform(data))

    def test_initial_run_signs_everything(self):
        record, summary = self.run_signoff()
        self.assertEqual(sorted(summary["reset"]), sorted(record["conditions"]))
        for entry in record["conditions"].values():
            self.assertEqual(entry["status"], "signed")
            for source in entry["sources"].values():
                self.assertEqual(source["result"], "pass")
                self.assertEqual(source["fingerprint"], entry["fingerprint"])

    def test_verify_replays_offline(self):
        self.run_signoff()
        self.assertEqual(self.verify(), [])

    def test_second_run_keeps_all_signoffs(self):
        self.run_signoff(now=1000)
        before = self.load_record()
        _, summary = self.run_signoff(now=2000)
        after = self.load_record()
        self.assertEqual(summary["reset"], [])
        self.assertEqual(len(summary["kept"]), 4)
        self.assertEqual(before["conditions"], after["conditions"])

    def test_format_change_resets_only_affected(self):
        """A simulated format-team change resets only that format."""
        self.run_signoff(now=1000)
        before = self.load_record()["conditions"]
        self.edit_sample(
            "doc_v2",
            lambda data: data.replace(b'issued="2026-11"', b'issued="2026-12"'),
        )
        _, summary = self.run_signoff(now=2000)
        after = self.load_record()["conditions"]
        self.assertEqual(
            sorted(summary["reset"]), ["etree-invoice-v2", "minidom-invoice-v2"]
        )
        self.assertEqual(sorted(summary["kept"]), ["etree-invoice-v1", "minidom-invoice-v1"])
        for name in summary["kept"]:
            self.assertEqual(before[name], after[name])
        for name in summary["reset"]:
            self.assertNotEqual(before[name]["fingerprint"], after[name]["fingerprint"])
            self.assertEqual(after[name]["status"], "signed")
            self.assertEqual(len(after[name]["superseded"]), 1)
        self.assertEqual(self.verify(), [])

    def test_attack_sample_change_resets_everything(self):
        """Attack samples are shared inputs, so all conditions reset."""
        self.run_signoff(now=1000)
        self.edit_sample(
            "attack_dtd",
            lambda data: data.replace(b"ANY", b"ANY2"),
        )
        _, summary = self.run_signoff(now=2000)
        self.assertEqual(len(summary["reset"]), 4)
        self.assertEqual(self.verify(), [])

    def test_backend_change_resets_only_that_backend(self):
        """A simulated backend-swap change resets only that backend."""
        pkg_copy = os.path.join(self.tmp, "pkg")
        shutil.copytree(os.path.join(REPO, "defusedxml"), os.path.join(pkg_copy, "defusedxml"))
        with open(os.path.join(pkg_copy, "defusedxml", "ElementTree.py"), "a") as f:
            f.write("\n# simulated backend swap\n")
        self.run_signoff(now=1000)
        before = self.load_record()["conditions"]
        saved_path = list(sys.path)
        saved_modules = {k: v for k, v in sys.modules.items() if k.startswith("defusedxml")}
        sys.path.insert(0, pkg_copy)
        for key in saved_modules:
            del sys.modules[key]
        try:
            _, summary = self.run_signoff(now=2000)
        finally:
            sys.path[:] = saved_path
            for key in list(sys.modules):
                if key.startswith("defusedxml"):
                    del sys.modules[key]
            sys.modules.update(saved_modules)
        after = self.load_record()["conditions"]
        self.assertEqual(
            sorted(summary["reset"]), ["etree-invoice-v1", "etree-invoice-v2"]
        )
        for name in summary["kept"]:
            self.assertEqual(before[name], after[name])

    def test_failed_probe_blocks_signoff(self):
        """If a defense stops firing, the condition is not signed."""
        self.edit_sample(
            "attack_entity",
            lambda data: data.replace(b"<!ENTITY boom \"boom\">", b""),
        )
        record, _ = self.run_signoff()
        for entry in record["conditions"].values():
            self.assertEqual(entry["status"], "failed")
        problems = self.verify()
        self.assertEqual(len([p for p in problems if "not signed" in p]), 4)

    def test_verify_detects_tampered_record(self):
        self.run_signoff()
        record = self.load_record()
        probe = record["conditions"]["etree-invoice-v1"]["sources"]["backend"]["probes"][0]
        probe["observed"] = "ok"
        with open(self.record_path, "w", encoding="utf-8") as f:
            json.dump(record, f)
        problems = self.verify()
        self.assertTrue(any("do not replay offline" in p for p in problems))

    def test_verify_rejects_mixed_fingerprints(self):
        """Two sources from different runs must never sign one condition."""
        self.run_signoff()
        record = self.load_record()
        entry = record["conditions"]["etree-invoice-v1"]
        entry["sources"]["format"]["fingerprint"] = "0" * 64
        with open(self.record_path, "w", encoding="utf-8") as f:
            json.dump(record, f)
        problems = self.verify()
        self.assertTrue(any("mixed sign-off" in p for p in problems))

    def test_removed_condition_is_archived(self):
        self.run_signoff()
        with open(self.config_path, encoding="utf-8") as f:
            config = json.load(f)
        config["conditions"] = config["conditions"][:1]
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(config, f)
        record, _ = self.run_signoff(now=2000)
        self.assertEqual(len(record["conditions"]), 1)
        self.assertEqual(len(record["archive"]), 3)
        self.assertEqual(self.verify(), [])

    def test_status_reports_reset_required(self):
        self.run_signoff()
        self.edit_sample("doc_v1", lambda data: data + b"<!-- v1.1 -->")
        rows = {row["name"]: row["state"] for row in core.status(self.config_path, self.record_path)}
        self.assertEqual(rows["etree-invoice-v1"], "reset-required")
        self.assertEqual(rows["minidom-invoice-v2"], "signed")


if __name__ == "__main__":
    unittest.main()

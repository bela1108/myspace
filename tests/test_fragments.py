"""Unit tests for read-only YARA rule fragment manifests.

These tests exercise the approved-subset workflow described for downstream
delivery: byte-accurate boundaries and provenance, separation of complete
and incomplete fragments, provenance survival across reordering and comment
handling, and the private-dependency sign-off gate.
"""

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

import plyara.fragments as fragments

FIXTURE_DIR = pathlib.Path(__file__).resolve().parent / "data" / "fragments"
ORDINARY_RULES = FIXTURE_DIR / "ordinary_rules.yar"
PRIVATE_DEP_RULES = FIXTURE_DIR / "private_dependency_rules.yar"
PRIVATE_MODULE_RULES = FIXTURE_DIR / "private_module_rules.yar"
BROKEN_RULES = FIXTURE_DIR / "broken_fragment_rules.yar"
APPROVAL_FIXTURE = FIXTURE_DIR / "approval_subset.json"
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ALL_FIXTURES = [
    "ordinary_rules.yar",
    "private_dependency_rules.yar",
    "private_module_rules.yar",
    "broken_fragment_rules.yar",
]


def build_fixture_manifest(file_names, approval=None):
    """Build a manifest from fragment fixture files by name."""
    sources = [
        fragments.source_from_path(FIXTURE_DIR / file_name)
        for file_name in file_names
    ]
    return fragments.build_manifest(sources, approval, detect_git=False)


def rule_map(manifest):
    """Map rule names to their manifest fragment records."""
    return {
        fragment["name"]: fragment
        for fragment in manifest["fragments"]
        if fragment["kind"] == fragments.RULE_KIND
    }


class TestFragmentBoundaries(unittest.TestCase):
    """Verify fragment spans are exact UTF-8 byte slices of the sources."""

    def test_every_fragment_slice_matches_source_bytes(self):
        """Every recorded span hashes and decodes to its exact source bytes."""
        for file_name in ALL_FIXTURES:
            source_path = FIXTURE_DIR / file_name
            source_bytes = source_path.read_bytes()
            manifest = build_fixture_manifest([file_name])
            with self.subTest(file=file_name):
                for fragment in manifest["fragments"]:
                    span = source_bytes[fragment["byte_start"]:fragment["byte_end"]]
                    self.assertEqual(
                        hashlib.sha256(span).hexdigest(), fragment["sha256"],
                        msg=f"hash mismatch for {fragment['fragment_id']}",
                    )
                    self.assertEqual(span.decode("utf-8"), fragment["text"])
                    self.assertLessEqual(
                        len(fragment["text"].encode("utf-8")),
                        fragment["byte_end"] - fragment["byte_start"] + 1,
                    )
                    self.assertGreaterEqual(fragment["start_line"], 1)
                    self.assertGreaterEqual(fragment["stop_line"], fragment["start_line"])

    def test_byte_offsets_count_utf8_bytes_not_characters(self):
        """Offsets stay byte-accurate when a fragment contains non-ASCII text."""
        manifest = build_fixture_manifest(["broken_fragment_rules.yar"])
        for fragment in manifest["fragments"]:
            encoded_length = len(fragment["text"].encode("utf-8"))
            self.assertEqual(
                encoded_length,
                fragment["byte_end"] - fragment["byte_start"],
                msg=fragment["fragment_id"],
            )

    def test_comments_are_kept_inside_original_boundaries(self):
        """Line, block and trailing comments retain their exact bytes."""
        manifest = build_fixture_manifest(["ordinary_rules.yar"])
        source_bytes = ORDINARY_RULES.read_bytes()
        comments = [
            fragment for fragment in manifest["fragments"]
            if fragment["kind"] == fragments.COMMENT_KIND
        ]
        comment_texts = [comment["text"] for comment in comments]
        self.assertIn(
            "// Leading line comment attached to the beta rule boundary.\n",
            comment_texts,
        )
        block_comment = next(text for text in comment_texts if text.startswith("/*"))
        self.assertIn("License-style block comment", block_comment)
        self.assertTrue(block_comment.rstrip().endswith("*/"))

        gamma = rule_map(manifest)["Plain_Gamma_086"]
        self.assertTrue(
            gamma["text"].endswith(
                "} // trailing comment stays inside the gamma fragment boundary\n"
            )
        )
        gamma_span = source_bytes[gamma["byte_start"]:gamma["byte_end"]].decode("utf-8")
        self.assertEqual(gamma_span, gamma["text"])

    def test_rule_names_and_visibility_are_recorded(self):
        """Rule names and private/public scope survive segmentation."""
        ordinary = rule_map(build_fixture_manifest(["ordinary_rules.yar"]))
        self.assertEqual(
            set(ordinary),
            {"Plain_Alpha_086", "Plain_Beta_086", "Plain_Gamma_086"},
        )
        self.assertIsNone(ordinary["Plain_Alpha_086"]["visibility"])

        private = rule_map(build_fixture_manifest(["private_dependency_rules.yar"]))
        self.assertEqual(private["Internal_Helper_086"]["visibility"], "private")
        self.assertIsNone(private["Public_Standalone_086"]["visibility"])

    def test_source_version_fingerprint_records_current_bytes(self):
        """The source record carries the exact current-file content hash."""
        manifest = build_fixture_manifest(["ordinary_rules.yar"])
        source_record = manifest["sources"][0]
        self.assertEqual(
            source_record["sha256"],
            hashlib.sha256(ORDINARY_RULES.read_bytes()).hexdigest(),
        )
        self.assertEqual(source_record["byte_length"], ORDINARY_RULES.stat().st_size)
        self.assertIn("version", source_record)


class TestClassificationAndReadOnly(unittest.TestCase):
    """Check complete/incomplete separation and read-only operation."""

    def test_complete_and_incomplete_fragments_are_separated(self):
        """A malformed rule is isolated while neighboring rules stay publishable."""
        manifest = build_fixture_manifest(["broken_fragment_rules.yar"])
        rules = rule_map(manifest)
        before = rules["Fragment_Good_Before_086"]
        broken = rules["Fragment_Broken_Regex_086"]
        after = rules["Fragment_Good_After_086"]

        self.assertEqual(before["parse_status"], fragments.COMPLETE)
        self.assertEqual(after["parse_status"], fragments.COMPLETE)
        self.assertEqual(broken["parse_status"], fragments.INCOMPLETE)
        self.assertEqual(broken["parse_error"]["type"], "ParseTypeError")
        self.assertIn("🔥", broken["parse_error"]["message"])
        self.assertEqual(broken["signoff"]["state"], fragments.INCOMPLETE)
        self.assertEqual(broken["signoff"]["blockers"][0]["kind"], "parse_error")

        self.assertIn(broken["fragment_id"], manifest["groups"]["incomplete"])
        self.assertIn(before["fragment_id"], manifest["groups"]["publishable"])
        self.assertIn(after["fragment_id"], manifest["groups"]["publishable"])
        self.assertNotIn(broken["fragment_id"], manifest["groups"]["publishable"])
        self.assertEqual(manifest["summary"]["incomplete"], 1)
        self.assertEqual(manifest["summary"]["publishable"], 2)

    def test_manifest_workflow_does_not_modify_sources(self):
        """Building, delivering and verifying leaves fixture bytes untouched."""
        before = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in FIXTURE_DIR.glob("*.yar")
        }
        manifest = build_fixture_manifest(ALL_FIXTURES)
        delivery = fragments.build_delivery(manifest)
        fragments.attach_delivery(manifest, delivery)
        report = fragments.verify_delivery(manifest, bundle=delivery["bundle_text"])
        self.assertTrue(report["verified"])
        after = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in FIXTURE_DIR.glob("*.yar")
        }
        self.assertEqual(before, after)
        self.assertEqual(manifest["mode"], "read-only")


class TestApprovalAndProvenance(unittest.TestCase):
    """Approval subset selection and provenance across reordering."""

    def test_approval_selects_only_named_subset(self):
        """Only approved rule names are marked selected and publishable."""
        approval = fragments.ApprovalSpec(
            approved_rules=["Plain_Alpha_086", "Plain_Beta_086"],
        )
        manifest = build_fixture_manifest(["ordinary_rules.yar"], approval)
        rules = rule_map(manifest)
        self.assertTrue(rules["Plain_Alpha_086"]["selected"])
        self.assertTrue(rules["Plain_Beta_086"]["selected"])
        self.assertFalse(rules["Plain_Gamma_086"]["selected"])
        self.assertEqual(
            set(manifest["groups"]["publishable"]),
            {
                rules["Plain_Alpha_086"]["fragment_id"],
                rules["Plain_Beta_086"]["fragment_id"],
            },
        )
        self.assertIn(rules["Plain_Gamma_086"]["fragment_id"],
                      manifest["groups"]["not_approved"])

    def test_reordered_bundle_and_comments_keep_provenance(self):
        """A shuffled bundle verifies every byte back to current source spans."""
        manifest = build_fixture_manifest(["ordinary_rules.yar"])
        rules = rule_map(manifest)
        block_comment = next(
            fragment["fragment_id"]
            for fragment in manifest["fragments"]
            if fragment["kind"] == fragments.COMMENT_KIND
            and fragment["text"].startswith("/*")
        )
        order = [
            rules["Plain_Gamma_086"]["fragment_id"],
            block_comment,
            rules["Plain_Alpha_086"]["fragment_id"],
            rules["Plain_Beta_086"]["fragment_id"],
        ]
        delivery = fragments.build_delivery(manifest, sequence=order)
        fragments.attach_delivery(manifest, delivery)

        self.assertEqual(delivery["order"], order)
        gamma_position = order.index(rules["Plain_Gamma_086"]["fragment_id"])
        alpha_position = order.index(rules["Plain_Alpha_086"]["fragment_id"])
        self.assertLess(gamma_position, alpha_position)

        bundle_bytes = delivery["bundle_text"].encode("utf-8")
        self.assertEqual(
            hashlib.sha256(bundle_bytes).hexdigest(), delivery["bundle_sha256"]
        )
        self.assertIn("trailing comment stays inside the gamma fragment",
                      delivery["bundle_text"])
        self.assertIn("License-style block comment", delivery["bundle_text"])

        report = fragments.verify_delivery(manifest, bundle=bundle_bytes)
        self.assertTrue(report["verified"], msg=json.dumps(report["mismatches"], indent=2))
        for check in report["checks"]:
            self.assertTrue(check["ok"], msg=check)

    def test_source_version_drift_is_detected(self):
        """Changed current source bytes fail the provenance verification."""
        with tempfile.TemporaryDirectory() as temp_dir:
            drifted = pathlib.Path(temp_dir) / "ordinary_rules.yar"
            shutil.copyfile(ORDINARY_RULES, drifted)
            manifest = fragments.build_manifest(
                [fragments.source_from_path(drifted)], detect_git=False
            )
            delivery = fragments.build_delivery(manifest)
            fragments.attach_delivery(manifest, delivery)
            self.assertTrue(
                fragments.verify_delivery(manifest,
                                          bundle=delivery["bundle_text"])["verified"]
            )

            with drifted.open("a", encoding="utf-8") as handle:
                handle.write("\n// added after delivery\n")
            report = fragments.verify_delivery(
                manifest, bundle=delivery["bundle_text"]
            )
            self.assertFalse(report["verified"])
            self.assertTrue(
                any(
                    check["check"] == "source_version_sha256" and not check["ok"]
                    for check in report["checks"]
                )
            )

        with tempfile.TemporaryDirectory() as temp_dir:
            tampered = pathlib.Path(temp_dir) / "ordinary_rules.yar"
            shutil.copyfile(ORDINARY_RULES, tampered)
            manifest = fragments.build_manifest(
                [fragments.source_from_path(tampered)], detect_git=False
            )
            delivery = fragments.build_delivery(manifest)
            fragments.attach_delivery(manifest, delivery)
            self.assertTrue(
                fragments.verify_delivery(manifest,
                                          bundle=delivery["bundle_text"])["verified"]
            )

            tampered.write_bytes(
                ORDINARY_RULES.read_bytes().replace(
                    b"alpha-marker-086", b"alpha-marker-08X"
                )
            )
            report = fragments.verify_delivery(
                manifest, bundle=delivery["bundle_text"]
            )
            self.assertFalse(report["verified"])
            self.assertTrue(
                any(
                    check["check"] == "fragment_boundary_sha256" and not check["ok"]
                    for check in report["checks"]
                )
            )


class TestDependencySignOff(unittest.TestCase):
    """Dependency closure and the private-dependency sign-off gate."""

    def test_missing_private_rule_blocks_public_signoff(self):
        """A public rule referencing a withheld private rule cannot be signed."""
        approval = fragments.ApprovalSpec(
            approved_rules=[
                "Public_With_Private_Rule_086",
                "Public_Standalone_086",
            ],
        )
        manifest = build_fixture_manifest(["private_dependency_rules.yar"], approval)
        rules = rule_map(manifest)
        public_dependent = rules["Public_With_Private_Rule_086"]
        helper = rules["Internal_Helper_086"]
        standalone = rules["Public_Standalone_086"]

        self.assertFalse(helper["selected"])
        self.assertEqual(public_dependent["signoff"]["state"], fragments.BLOCKED)
        self.assertFalse(public_dependent["signoff"]["signable"])
        blocker = public_dependent["signoff"]["blockers"][0]
        self.assertEqual(blocker["kind"], "private_rule")
        self.assertEqual(blocker["name"], "Internal_Helper_086")
        self.assertTrue(blocker["private"])

        self.assertEqual(standalone["signoff"]["state"], fragments.SIGNABLE)
        self.assertIn(public_dependent["fragment_id"], manifest["groups"]["blocked"])
        self.assertIn(standalone["fragment_id"], manifest["groups"]["publishable"])

        delivery = fragments.build_delivery(manifest)
        receipt = fragments.sign_delivery(manifest, delivery)
        self.assertFalse(receipt["signed"])
        self.assertEqual(receipt["blockers"][0]["fragment_id"],
                         public_dependent["fragment_id"])
        self.assertIn("Public_With_Private_Rule_086", delivery["bundle_text"])

    def test_included_private_dependency_allows_signoff_in_dependency_order(self):
        """Approving the private helper closes the dependency and signs."""
        approval = fragments.ApprovalSpec(
            approved_rules=[
                "Public_With_Private_Rule_086",
                "Internal_Helper_086",
                "Public_Standalone_086",
            ],
        )
        manifest = build_fixture_manifest(["private_dependency_rules.yar"], approval)
        rules = rule_map(manifest)
        delivery = fragments.build_delivery(manifest, order="dependency")
        receipt = fragments.sign_delivery(manifest, delivery)

        self.assertTrue(receipt["signed"], msg=json.dumps(receipt["blockers"], indent=2))
        order = delivery["order"]
        self.assertLess(
            order.index(rules["Internal_Helper_086"]["fragment_id"]),
            order.index(rules["Public_With_Private_Rule_086"]["fragment_id"]),
        )
        fragments.attach_delivery(manifest, delivery)
        self.assertTrue(fragments.verify_delivery(manifest,
                                                  bundle=delivery["bundle_text"])["verified"])

    def test_private_module_dependency_gate(self):
        """A private module must be explicitly supplied before sign-off."""
        approval_without_provider = fragments.ApprovalSpec(
            approved_rules=["Public_With_Private_Module_086"],
            private_modules=["internal_private_086"],
        )
        blocked_manifest = build_fixture_manifest(
            ["private_module_rules.yar"], approval_without_provider
        )
        blocked_rule = rule_map(blocked_manifest)["Public_With_Private_Module_086"]
        self.assertEqual(blocked_rule["signoff"]["state"], fragments.BLOCKED)
        self.assertEqual(
            [(b["kind"], b["name"], b["private"])
             for b in blocked_rule["signoff"]["blockers"]],
            [("private_module", "internal_private_086", True)],
        )

        approval_with_provider = fragments.ApprovalSpec(
            approved_rules=["Public_With_Private_Module_086"],
            private_modules=["internal_private_086"],
            provided_private_modules=["internal_private_086"],
        )
        ready_manifest = build_fixture_manifest(
            ["private_module_rules.yar"], approval_with_provider
        )
        ready_rule = rule_map(ready_manifest)["Public_With_Private_Module_086"]
        self.assertEqual(ready_rule["signoff"]["state"], fragments.SIGNABLE)

        delivery = fragments.build_delivery(ready_manifest)
        receipt = fragments.sign_delivery(ready_manifest, delivery)
        self.assertTrue(receipt["signed"])
        self.assertIn('import "internal_private_086"', delivery["bundle_text"])
        directive_position = next(
            index for index, fragment_id in enumerate(delivery["order"])
            if ready_manifest["fragments"][0]["fragment_id"] != fragment_id
            and next(
                fragment for fragment in ready_manifest["fragments"]
                if fragment["fragment_id"] == fragment_id
            )["kind"] == fragments.DIRECTIVE_KIND
        )
        rule_position = delivery["order"].index(ready_rule["fragment_id"])
        self.assertLess(directive_position, rule_position)

    def test_committed_approval_fixture_drives_the_full_gate(self):
        """The shipped approval JSON separates ready, blocked and broken rules."""
        approval = fragments.ApprovalSpec.load(APPROVAL_FIXTURE)
        sources = [
            fragments.source_from_path(FIXTURE_DIR / name)
            for name in ALL_FIXTURES
        ]
        manifest, delivery = fragments.create_delivery(sources, approval)
        rules = rule_map(manifest)

        self.assertTrue(rules["Plain_Alpha_086"]["signoff"]["signable"])
        self.assertTrue(rules["Public_Standalone_086"]["signoff"]["signable"])
        self.assertFalse(rules["Public_With_Private_Rule_086"]["signoff"]["signable"])
        self.assertFalse(rules["Public_With_Private_Module_086"]["signoff"]["signable"])
        self.assertEqual(
            rules["Fragment_Broken_Regex_086"]["parse_status"], fragments.INCOMPLETE
        )
        self.assertFalse(manifest["signoff"]["signed"])
        self.assertEqual(len(manifest["groups"]["blocked"]), 2)
        self.assertEqual(len(manifest["groups"]["incomplete"]), 1)


class TestFragmentCLI(unittest.TestCase):
    """Command-line build and verify behavior."""

    def test_build_and_verify_happy_path(self):
        """CLI build writes a signed manifest and bundle; verify exits zero."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = pathlib.Path(temp_dir)
            approval_path = temp_path / "approval.json"
            approval_path.write_text(json.dumps({
                "approved_rules": [
                    "Plain_Alpha_086",
                    "Plain_Beta_086",
                    "Plain_Gamma_086",
                ],
                "include_comment_fragments": True,
            }), encoding="utf-8")
            manifest_path = temp_path / "manifest.json"
            bundle_path = temp_path / "bundle.yar"

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                return_code = fragments.main([
                    "build", str(ORDINARY_RULES),
                    "--approval", str(approval_path),
                    "--manifest", str(manifest_path),
                    "--bundle", str(bundle_path),
                    "--verify",
                ])
            self.assertEqual(return_code, 0, msg=stderr.getvalue())
            self.assertTrue(manifest_path.exists())
            self.assertTrue(bundle_path.exists())

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["summary"]["publishable"], 3)
            self.assertEqual(manifest["summary"]["blocked"], 0)
            self.assertTrue(manifest["verification"]["verified"])

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                verify_code = fragments.main([
                    "verify",
                    "--manifest", str(manifest_path),
                    "--bundle", str(bundle_path),
                ])
            self.assertEqual(verify_code, 0, msg=stdout.getvalue())
            report = json.loads(stdout.getvalue())
            self.assertTrue(report["verified"])

    def test_build_returns_denied_code_when_private_dependency_missing(self):
        """CLI exits 3 on sign-off denial but verify still proves byte origin."""
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = pathlib.Path(temp_dir)
            approval_path = temp_path / "approval.json"
            approval_path.write_text(json.dumps({
                "approved_rules": [
                    "Public_With_Private_Rule_086",
                    "Public_Standalone_086",
                ],
            }), encoding="utf-8")
            manifest_path = temp_path / "manifest.json"
            bundle_path = temp_path / "bundle.yar"

            with contextlib.redirect_stderr(io.StringIO()):
                return_code = fragments.main([
                    "build", str(PRIVATE_DEP_RULES),
                    "--approval", str(approval_path),
                    "--manifest", str(manifest_path),
                    "--bundle", str(bundle_path),
                ])
            self.assertEqual(return_code, 3)

            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            rules = rule_map(manifest)
            self.assertIn(
                rules["Public_With_Private_Rule_086"]["fragment_id"],
                manifest["groups"]["blocked"],
            )
            bundle_bytes = bundle_path.read_bytes()
            self.assertIn(b"Public_With_Private_Rule_086", bundle_bytes)
            self.assertIn(b"Public_Standalone_086", bundle_bytes)
            self.assertNotIn(b"private rule Internal_Helper_086", bundle_bytes)

            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
                verify_code = fragments.main([
                    "verify",
                    "--manifest", str(manifest_path),
                    "--bundle", str(bundle_path),
                ])
            self.assertEqual(verify_code, 0, msg=stdout.getvalue())

    def test_module_entry_point_emits_json_manifest(self):
        """The module can be invoked as ``python -m plyara.fragments``."""
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(REPO_ROOT / "src") + os.pathsep + environment.get("PYTHONPATH", "")
        completed = subprocess.run(
            [
                sys.executable, "-c",
                "from plyara.fragments import main; raise SystemExit(main())",
                "build", str(ORDINARY_RULES), "--manifest", "-",
            ],
            cwd=str(REPO_ROOT),
            env=environment,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, msg=completed.stderr)
        manifest = json.loads(completed.stdout)
        self.assertEqual(manifest["schema"], fragments.MANIFEST_SCHEMA)
        self.assertEqual(manifest["summary"]["rules"], 3)


if __name__ == "__main__":
    unittest.main()

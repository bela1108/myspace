# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for the read-only omission assessment."""

import hashlib
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from securesystemslib.signer import CryptoSigner

from in_toto.in_toto_assess_omissions import main
from in_toto.models._signer import load_public_key_from_file
from in_toto.models.layout import Inspection, Layout, Step
from in_toto.models.link import Link
from in_toto.models.metadata import Metablock, Metadata
from in_toto.omission import (
    AssessmentError,
    OmissionPolicy,
    RequiredDuty,
    assess,
)

TEST_DIR = Path(__file__).parent
FIXTURE_DIR = TEST_DIR / "omission_files"


def _artifact(value):
    """Return a deterministic artifact hash dictionary."""
    return {"sha256": hashlib.sha256(value.encode("utf8")).hexdigest()}


def _public_key_dict(signer):
    """Return the in-toto dictionary representation of a signer's key."""
    return {**signer.public_key.to_dict(), "keyid": signer.public_key.keyid}


def _build_scenario(directory, checks):
    """Build a signed layout and one signed link per check."""
    signer = CryptoSigner.generate_ed25519()
    public_key = _public_key_dict(signer)

    steps = [
        Step(
            name=name,
            pubkeys=[public_key["keyid"]],
            expected_materials=[],
            expected_products=[],
            expected_command=["review", name],
            threshold=1,
        )
        for name in checks
    ]

    layout = Layout(
        steps=steps,
        inspect=[],
        keys={public_key["keyid"]: public_key},
        expires="2035-01-01T00:00:00Z",
        readme="test scenario",
    )
    layout_metadata = Metablock(signed=layout)
    layout_metadata.create_signature(signer)
    layout_metadata.dump(directory / "root.layout")

    for name, check in checks.items():
        link = Link(
            name=name,
            materials={
                material: _artifact(material) for material in check["materials"]
            },
            products={},
            byproducts={
                "return-value": 0,
                "stdout": "",
                "stderr": "",
                "review_duties": [
                    {"material": material, "duty": duty}
                    for material, duty in check["duties"]
                ],
            },
            command=["review", name],
        )
        link_metadata = Metablock(signed=link)
        link_metadata.create_signature(signer)
        link_metadata.dump(directory / f"{name}.{public_key['keyid'][:8]}.link")

    return {public_key["keyid"]: public_key}


class TestOmissionFixture(unittest.TestCase):
    """Test the checked-in layout, receipts, and contrast policy."""

    def setUp(self):
        self.layout_key = load_public_key_from_file(FIXTURE_DIR / "layout.pub")
        self.key_dict = {self.layout_key["keyid"]: self.layout_key}
        self.policy = OmissionPolicy.from_json_file(FIXTURE_DIR / "policy.json")

    def test_deletes_two_cheaper_checks_but_not_expensive_sole_source(self):
        """The 90-cost audit is mandatory while 13 + 11 are removable."""
        result = assess(
            FIXTURE_DIR / "root.layout",
            FIXTURE_DIR,
            self.key_dict,
            self.policy,
        )

        self.assertEqual(result.status, "ok")
        self.assertTrue(result.verified)
        self.assertEqual(
            {decision.step for decision in result.deletions},
            {"license-a", "license-b"},
        )
        self.assertEqual(result.deleted_cost, 24)
        self.assertEqual(result.retained_cost, 92)
        self.assertEqual(result.total_omittable_cost, 116)

        retained = {decision.step: decision for decision in result.retentions}
        self.assertIn("full-release-audit", retained)
        self.assertIn(
            "dist/pkg.whl::signature",
            " ".join(retained["full-release-audit"].reasons),
        )
        self.assertIn("baseline-review", retained)

    def test_assessment_is_read_only(self):
        """The assessor does not rewrite or add evidence files."""
        before = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in FIXTURE_DIR.iterdir()
        }

        assess(
            FIXTURE_DIR / "root.layout",
            FIXTURE_DIR,
            self.key_dict,
            self.policy,
        )

        after = {
            path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in FIXTURE_DIR.iterdir()
        }
        self.assertEqual(before, after)

    def test_missing_release_coverage_retains_everything(self):
        """A release duty with no verified receipt blocks all omissions."""
        policy = OmissionPolicy.from_dict(
            {
                "omittable": dict(self.policy.omittable),
                "required_coverage": [
                    duty.token for duty in self.policy.required_coverage
                ]
                + ["dist/pkg.whl::provenance"],
            }
        )

        result = assess(
            FIXTURE_DIR / "root.layout",
            FIXTURE_DIR,
            self.key_dict,
            policy,
        )

        self.assertEqual(result.status, "evidence_insufficient")
        self.assertTrue(result.verified)
        self.assertEqual(result.deletions, ())
        self.assertEqual(result.missing_coverage, ("dist/pkg.whl::provenance",))
        self.assertEqual(result.deleted_cost, 0)
        self.assertEqual(result.retained_cost, 116)
        self.assertIn(
            "evidence gap",
            " ".join(
                reason
                for decision in result.retentions
                for reason in decision.reasons
            ),
        )

    def test_broken_link_blocks_all_omissions(self):
        """A missing receipt fails verification and forces retention."""
        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            for path in FIXTURE_DIR.iterdir():
                (temp_dir / path.name).write_bytes(path.read_bytes())
            (temp_dir / "baseline-review.c6d8bf2e.link").unlink()

            result = assess(
                temp_dir / "root.layout",
                temp_dir,
                self.key_dict,
                self.policy,
            )

        self.assertEqual(result.status, "verification_failed")
        self.assertFalse(result.verified)
        self.assertEqual(result.deletions, ())
        self.assertIn("baseline-review", " ".join(result.diagnostics))


class TestNonShareableDuties(unittest.TestCase):
    """Ensure a duty name cannot be shared across different materials."""

    def test_same_duty_name_for_other_material_is_not_a_duplicate(self):
        """The B license receipt cannot replace the A license receipt."""
        checks = {
            "a-full": {
                "materials": ["dist/a.whl"],
                "duties": [
                    ("dist/a.whl", "license"),
                    ("dist/a.whl", "sbom"),
                ],
            },
            "a-copy": {
                "materials": ["dist/a.whl"],
                "duties": [
                    ("dist/a.whl", "license"),
                    ("dist/a.whl", "sbom"),
                ],
            },
            "b-license": {
                "materials": ["dist/b.whl"],
                "duties": [("dist/b.whl", "license")],
            },
        }
        policy = OmissionPolicy.from_dict(
            {
                "omittable": {"a-full": 8, "a-copy": 6, "b-license": 4},
                "required_coverage": [
                    "dist/a.whl::license",
                    "dist/a.whl::sbom",
                    "dist/b.whl::license",
                ],
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            temp_dir = Path(tmp)
            key_dict = _build_scenario(temp_dir, checks)
            result = assess(
                temp_dir / "root.layout", temp_dir, key_dict, policy
            )

        self.assertEqual(result.status, "ok")
        self.assertEqual(
            {decision.step for decision in result.deletions}, {"a-full"}
        )
        self.assertEqual(result.deleted_cost, 8)
        retained = {decision.step: decision for decision in result.retentions}
        self.assertIn(
            "dist/b.whl::license", " ".join(retained["b-license"].reasons)
        )


class TestPolicyAndCli(unittest.TestCase):
    """Validate policy parsing and the command line wrapper."""

    def test_policy_rejects_unknown_step(self):
        """Caller cost registrations may only name layout steps."""
        key = load_public_key_from_file(FIXTURE_DIR / "layout.pub")
        policy = OmissionPolicy.from_dict(
            {"omittable": {"does-not-exist": 1}, "required_coverage": []}
        )
        with self.assertRaises(AssessmentError):
            assess(
                FIXTURE_DIR / "root.layout",
                FIXTURE_DIR,
                {key["keyid"]: key},
                policy,
            )

    def test_policy_rejects_negative_and_malformed_values(self):
        """Costs must be non-negative and duties must be material-bound."""
        with self.assertRaises(AssessmentError):
            OmissionPolicy.from_dict({"omittable": {"x": -1}})
        with self.assertRaises(AssessmentError):
            RequiredDuty.from_value("not-a-token")

    def test_dynamic_inspections_are_rejected_before_execution(self):
        """Read-only assessment must never execute layout inspections."""
        metadata = Metadata.load(FIXTURE_DIR / "root.layout")
        layout = metadata.get_payload()
        layout.inspect.append(
            Inspection(
                name="dynamic-check",
                run=["true"],
                expected_materials=[],
                expected_products=[],
            )
        )
        key = load_public_key_from_file(FIXTURE_DIR / "layout.pub")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "root.layout"
            metadata.dump(path)
            with self.assertRaises(AssessmentError):
                assess(
                    path,
                    FIXTURE_DIR,
                    {key["keyid"]: key},
                    OmissionPolicy.from_dict(
                        {"omittable": {}, "required_coverage": []}
                    ),
                )

    def test_cli_json_output(self):
        """The CLI emits parseable JSON and exits zero on success."""
        argv = [
            "--layout",
            str(FIXTURE_DIR / "root.layout"),
            "--layout-key",
            str(FIXTURE_DIR / "layout.pub"),
            "--link-dir",
            str(FIXTURE_DIR),
            "--policy",
            str(FIXTURE_DIR / "policy.json"),
            "--json",
        ]
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch.object(sys, "argv", ["in-toto-assess-omissions", *argv]),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
            self.assertRaises(SystemExit) as exit_context,
        ):
            main()

        self.assertEqual(exit_context.exception.code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["costs"]["deleted"], 24)


if __name__ == "__main__":
    unittest.main()

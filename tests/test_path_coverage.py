# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for optional path coverage review and synthetic build chains."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import attr
import securesystemslib.exceptions
import securesystemslib.formats

from in_toto.in_toto_path_review import main as path_review_main
from in_toto.in_toto_verify import main as in_toto_verify_main
from in_toto.models.layout import SUBLAYOUT_LINK_DIR_FORMAT, Layout, Step
from in_toto.models.link import FILENAME_FORMAT, Link
from in_toto.models.metadata import Metablock
from in_toto.path_coverage import (
    STATUS_ALLOWED,
    STATUS_BLOCKED,
    STATUS_NOT_SELECTED,
    STATUS_PENDING,
    review_path_coverage,
)
from in_toto.verifylib import in_toto_verify
from tests.common import SignerStore
from tests.path_coverage_scenario import (
    ACCEPTANCE_STEP,
    BUILD_STEP,
    RELEASE_STEP,
    TARGET_ARTIFACT,
    VENDOR_STEP,
    add_late_evidence,
    build_three_chains,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RSA_PRIVATE = SignerStore.rsa
RSA_PUBLIC = SignerStore.rsa_pub
RSA_KEYID = RSA_PUBLIC["keyid"]


def hash_dict(value: bytes) -> dict[str, str]:
    return {"sha256": hashlib.sha256(value).hexdigest()}


def signed_link(
    directory: Path,
    name: str,
    materials: dict[str, dict[str, str]],
    products: dict[str, dict[str, str]],
    path_coverage: dict | None = None,
) -> Link:
    """Create and persist a signed conventional link file."""
    link = Link(
        name=name,
        materials=materials,
        products=products,
        path_coverage=path_coverage,
    )
    metadata = Metablock(signed=link)
    metadata.create_signature(RSA_PRIVATE)
    filename = FILENAME_FORMAT.format(step_name=name, keyid=RSA_KEYID)
    metadata.dump(str(directory / filename))
    return link


class TestThreeSyntheticChains(unittest.TestCase):
    """Verify the requested blocked/allowed/pending chain outcomes."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.scenario = build_three_chains(self.root)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_chain_statuses_and_trace_reasons(self) -> None:
        blocked = self.scenario.blocked
        allowed = self.scenario.allowed
        pending = self.scenario.pending

        self.assertEqual(blocked.report.status, STATUS_BLOCKED)
        blocked_route = blocked.report.targets[0]["routes"][0]
        self.assertEqual(
            blocked_route["path"],
            [BUILD_STEP, VENDOR_STEP, ACCEPTANCE_STEP, RELEASE_STEP],
        )
        self.assertIn(
            "missing_internal_acceptance", blocked_route["reasons"][0]
        )
        self.assertEqual(
            [edge["to"] for edge in blocked_route["lineage_edges"]],
            [VENDOR_STEP, RELEASE_STEP],
        )

        self.assertEqual(allowed.report.status, STATUS_ALLOWED)
        allowed_route = allowed.report.targets[0]["routes"][0]
        self.assertEqual(allowed_route["status"], STATUS_ALLOWED)
        self.assertEqual(len(allowed_route["lineage_edges"]), 3)
        self.assertEqual(allowed.report.targets[0]["artifact"], TARGET_ARTIFACT)

        self.assertEqual(pending.report.status, STATUS_PENDING)
        pending_route = pending.report.targets[0]["routes"][0]
        self.assertIn(ACCEPTANCE_STEP, pending_route["missing_steps"])
        self.assertIn(RELEASE_STEP, pending_route["missing_steps"])
        self.assertTrue(
            any(
                reason.startswith("awaiting_internal_acceptance")
                for reason in pending_route["reasons"]
            )
        )

    def test_late_evidence_transitions_pending_to_allowed(self) -> None:
        pending = self.scenario.pending
        self.assertEqual(pending.report.status, STATUS_PENDING)

        late_report = add_late_evidence(pending)

        self.assertEqual(late_report.status, STATUS_ALLOWED)
        route = late_report.targets[0]["routes"][0]
        self.assertEqual(route["missing_steps"], [])
        self.assertEqual(len(route["lineage_edges"]), 3)

    def test_path_review_cli_reports_three_states(self) -> None:
        expectations = [
            (self.scenario.blocked, 1, STATUS_BLOCKED),
            (self.scenario.allowed, 0, STATUS_ALLOWED),
            (self.scenario.pending, 3, STATUS_PENDING),
        ]
        for chain, expected_exit, expected_status in expectations:
            report_path = chain.directory / "cli-report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = path_review_main(
                    [
                        "--layout",
                        str(chain.directory / "root.layout"),
                        "--link-dir",
                        str(chain.directory),
                        "--report",
                        str(report_path),
                    ]
                )

            self.assertEqual(exit_code, expected_exit, stdout.getvalue())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], expected_status)

    def test_complete_chain_passes_full_in_toto_verify_and_cli_report(
        self,
    ) -> None:
        chain = self.scenario.allowed
        summary = in_toto_verify(
            chain.layout_metadata,
            {RSA_KEYID: RSA_PUBLIC},
            link_dir_path=str(chain.directory),
            persist_inspection_links=False,
        )

        report = summary.path_coverage["path_review"]
        self.assertEqual(report["status"], STATUS_ALLOWED)
        self.assertEqual(
            report["targets"][0]["routes"][0]["status"], STATUS_ALLOWED
        )

        report_path = chain.directory / "verify-cli-report.json"
        argv = [
            "in-toto-verify",
            "--layout",
            str(chain.directory / "root.layout"),
            "--verification-keys",
            str(REPOSITORY_ROOT / "tests" / "pems" / "rsa_public.pem"),
            "--link-dir",
            str(chain.directory),
            "--path-coverage-report",
            str(report_path),
            "--quiet",
        ]
        with (
            patch.object(sys, "argv", argv),
            self.assertRaises(SystemExit) as exit_context,
        ):
            in_toto_verify_main()

        self.assertEqual(exit_context.exception.code, 0)
        cli_report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(cli_report["status"], STATUS_ALLOWED)


class TestPathCoverageGateStates(unittest.TestCase):
    """Gate state distinctions for present-but-pending acceptance evidence."""

    def test_pending_acceptance_decision_stays_pending_until_approved(
        self,
    ) -> None:
        policy = {
            "version": 1,
            "targets": [
                {
                    "artifact": TARGET_ARTIFACT,
                    "terminal_step": RELEASE_STEP,
                    "routes": [
                        {
                            "name": "third-party-reviewed",
                            "steps": [
                                BUILD_STEP,
                                VENDOR_STEP,
                                ACCEPTANCE_STEP,
                                RELEASE_STEP,
                            ],
                            "third_party_steps": [VENDOR_STEP],
                            "acceptance_steps": [ACCEPTANCE_STEP],
                        }
                    ],
                }
            ],
        }
        layout = Layout(
            steps=[
                Step(name=name)
                for name in (
                    BUILD_STEP,
                    VENDOR_STEP,
                    ACCEPTANCE_STEP,
                    RELEASE_STEP,
                )
            ],
            path_coverage=policy,
        )
        core_hash = hash_dict(b"core")
        vendor_hash = hash_dict(b"vendor")
        accepted_hash = hash_dict(b"accepted")
        app_hash = hash_dict(b"app")

        def acceptance_link(decision: str) -> Link:
            return Link(
                name=ACCEPTANCE_STEP,
                materials={"vendor/pkg.bin": vendor_hash},
                products={"accepted/pkg.bin": accepted_hash},
                path_coverage={"decision": decision},
            )

        links = {
            BUILD_STEP: Link(
                name=BUILD_STEP, products={"build/core.bin": core_hash}
            ),
            VENDOR_STEP: Link(
                name=VENDOR_STEP,
                materials={"build/core.bin": core_hash},
                products={"vendor/pkg.bin": vendor_hash},
            ),
            ACCEPTANCE_STEP: acceptance_link("pending"),
            RELEASE_STEP: Link(
                name=RELEASE_STEP,
                materials={"accepted/pkg.bin": accepted_hash},
                products={TARGET_ARTIFACT: app_hash},
            ),
        }

        pending_report = review_path_coverage(layout, links)
        self.assertEqual(pending_report.status, STATUS_PENDING)
        pending_route = pending_report.targets[0]["routes"][0]
        self.assertEqual(pending_route["missing_steps"], [])
        self.assertEqual(pending_route["pending_steps"], [ACCEPTANCE_STEP])

        links[ACCEPTANCE_STEP] = acceptance_link("approved")
        approved_report = review_path_coverage(layout, links)
        self.assertEqual(approved_report.status, STATUS_ALLOWED)


class TestOptionalBranchesAndConvergence(unittest.TestCase):
    """Verify unselected optional routes and artifact-lineage convergence."""

    def test_selected_third_party_route_ignores_unselected_internal_route(
        self,
    ) -> None:
        policy = {
            "version": 1,
            "targets": [
                {
                    "artifact": "dist/final.bin",
                    "terminal_step": "release",
                    "routes": [
                        {
                            "name": "internal-direct",
                            "steps": [
                                "source-merge",
                                "internal-pack",
                                "release",
                            ],
                            "branch": "internal",
                            "optional": True,
                        },
                        {
                            "name": "third-party-gated",
                            "steps": [
                                "source-merge",
                                "vendor-pack",
                                "internal-accept",
                                "release",
                            ],
                            "branch": "third_party",
                            "optional": True,
                            "third_party_steps": ["vendor-pack"],
                            "acceptance_steps": ["internal-accept"],
                        },
                    ],
                }
            ],
        }
        step_names = [
            "build-core",
            "build-adapter",
            "source-merge",
            "internal-pack",
            "vendor-pack",
            "internal-accept",
            "release",
        ]
        layout = Layout(
            steps=[Step(name=name) for name in step_names],
            path_coverage=policy,
        )

        core_hash = hash_dict(b"core")
        adapter_hash = hash_dict(b"adapter")
        bundle_hash = hash_dict(b"bundle")
        vendor_hash = hash_dict(b"vendor")
        accepted_hash = hash_dict(b"accepted")
        final_hash = hash_dict(b"final")

        links = {
            "build-core": Link(
                name="build-core", products={"build/core.bin": core_hash}
            ),
            "build-adapter": Link(
                name="build-adapter",
                products={"build/adapter.bin": adapter_hash},
            ),
            "source-merge": Link(
                name="source-merge",
                materials={
                    "build/core.bin": core_hash,
                    "build/adapter.bin": adapter_hash,
                },
                products={"bundle.tar": bundle_hash},
            ),
            "vendor-pack": Link(
                name="vendor-pack",
                materials={"bundle.tar": bundle_hash},
                products={"vendor/pkg.bin": vendor_hash},
            ),
            "internal-accept": Link(
                name="internal-accept",
                materials={"vendor/pkg.bin": vendor_hash},
                products={"accepted/pkg.bin": accepted_hash},
                path_coverage={"decision": "approved"},
            ),
            "release": Link(
                name="release",
                materials={"accepted/pkg.bin": accepted_hash},
                products={"dist/final.bin": final_hash},
            ),
        }

        report = review_path_coverage(layout, links)
        self.assertEqual(report.status, STATUS_ALLOWED)
        target = report.targets[0]
        routes = {route["name"]: route for route in target["routes"]}
        self.assertFalse(routes["internal-direct"]["selected"])
        self.assertEqual(
            routes["internal-direct"]["status"], STATUS_NOT_SELECTED
        )
        self.assertTrue(routes["third-party-gated"]["selected"])
        self.assertEqual(routes["third-party-gated"]["status"], STATUS_ALLOWED)

        lineage_convergence = [
            item
            for item in report.convergence
            if item["kind"] == "artifact_lineage"
        ]
        self.assertTrue(lineage_convergence)
        merge = next(
            item
            for item in lineage_convergence
            if item["merge_step"] == "source-merge"
        )
        self.assertEqual(
            merge["upstream_steps"], ["build-adapter", "build-core"]
        )


class TestSublayoutPathCoverage(unittest.TestCase):
    """Ensure nested path reports propagate through sublayout verification."""

    def test_sublayout_report_is_included_in_parent_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            sublayout_dir = root / SUBLAYOUT_LINK_DIR_FORMAT.format(
                name="delegate", keyid=RSA_KEYID
            )
            sublayout_dir.mkdir()

            child_policy = {
                "version": 1,
                "targets": [
                    {
                        "artifact": "out/app.bin",
                        "terminal_step": "child-accept",
                        "routes": [
                            {
                                "name": "child-route",
                                "steps": ["child-build", "child-accept"],
                            }
                        ],
                    }
                ],
            }
            child_layout = Layout(
                keys={RSA_KEYID: RSA_PUBLIC},
                steps=[
                    Step(name="child-build", pubkeys=[RSA_KEYID]),
                    Step(name="child-accept", pubkeys=[RSA_KEYID]),
                ],
                path_coverage=child_policy,
            )
            child_metadata = Metablock(signed=child_layout)
            child_metadata.create_signature(RSA_PRIVATE)
            child_layout_path = root / FILENAME_FORMAT.format(
                step_name="delegate", keyid=RSA_KEYID
            )
            child_metadata.dump(str(child_layout_path))

            input_hash = hash_dict(b"child-input")
            output_hash = hash_dict(b"child-output")
            signed_link(
                sublayout_dir,
                "child-build",
                materials={},
                products={"out/input.bin": input_hash},
            )
            signed_link(
                sublayout_dir,
                "child-accept",
                materials={"out/input.bin": input_hash},
                products={"out/app.bin": output_hash},
                path_coverage={"decision": "approved"},
            )

            root_policy = {
                "version": 1,
                "targets": [
                    {
                        "artifact": "out/app.bin",
                        "terminal_step": "delegate",
                        "routes": [
                            {"name": "root-route", "steps": ["delegate"]}
                        ],
                    }
                ],
            }
            root_layout = Layout(
                keys={RSA_KEYID: RSA_PUBLIC},
                steps=[Step(name="delegate", pubkeys=[RSA_KEYID])],
                path_coverage=root_policy,
            )
            root_metadata = Metablock(signed=root_layout)
            root_metadata.create_signature(RSA_PRIVATE)

            summary = in_toto_verify(
                root_metadata,
                {RSA_KEYID: RSA_PUBLIC},
                link_dir_path=str(root),
                persist_inspection_links=False,
            )

            parent_report = summary.path_coverage["path_review"]
            self.assertEqual(parent_report["status"], STATUS_ALLOWED)
            self.assertEqual(len(parent_report["sublayout_reports"]), 1)
            child_report = parent_report["sublayout_reports"][0]
            self.assertEqual(child_report["status"], STATUS_ALLOWED)
            delegate_node = parent_report["targets"][0]["routes"][0]["nodes"][0]
            self.assertEqual(delegate_node["state"], "covered")
            self.assertIn("child_report", delegate_node)


class TestPathCoverageModelCompatibility(unittest.TestCase):
    """Validate optional fields and legacy canonical signing bytes."""

    def test_policy_round_trip_and_invalid_route_reference(self) -> None:
        policy = {
            "version": 1,
            "targets": [
                {
                    "artifact": "app.bin",
                    "routes": [
                        {"name": "route", "steps": ["build"]},
                    ],
                }
            ],
        }
        layout = Layout.read(
            {
                "_type": "layout",
                "steps": [{"name": "build"}],
                "inspect": [],
                "keys": {},
                "path_coverage": policy,
            }
        )
        self.assertEqual(layout.path_coverage, policy)

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            Layout(
                steps=[Step(name="build")],
                path_coverage={
                    "version": 1,
                    "targets": [
                        {
                            "artifact": "app.bin",
                            "routes": [{"name": "bad", "steps": ["missing"]}],
                        }
                    ],
                },
            )

    def test_link_decision_validation(self) -> None:
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            Link(name="build", path_coverage={"decision": "maybe"})

    def test_unset_path_coverage_does_not_change_legacy_signable_bytes(
        self,
    ) -> None:
        link = Link(
            name="build",
            products={"app.bin": {"sha256": "a" * 64}},
        )
        legacy_data = attr.asdict(link)
        legacy_data.pop("path_coverage")
        expected = securesystemslib.formats.encode_canonical(
            legacy_data
        ).encode()
        self.assertEqual(link.signable_bytes, expected)


if __name__ == "__main__":
    unittest.main()

# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for in_toto.approval_scope approval-sharing scope review.

The tests reproduce the acceptance story: one change is built first on a
prerelease line and then on a formal/release line, both reusing the same
approval.  The review must identify the approver and the approved
materials/layout set, share only explicitly permitted facts across lines
and name the release package item whose same-named source file changed
digest and therefore lacks usable attestation.
"""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from in_toto.approval_scope import (
    CODE_ITEM_WITHOUT_PROOF,
    CODE_LAYOUT_OUT_OF_SCOPE,
    CODE_SIGNATURE_INVALID,
    ITEM_SHARED_PERMITTED,
    ITEM_USABLE,
    ITEM_WITHOUT_PROOF,
    digest_match,
    fact_covers,
    facts_from_link,
    layout_fact_from_layout,
    render_text,
    review_approval_sharing,
    sign_approval,
)
from in_toto.approval_scope import (
    main as approval_scope_main,
)
from in_toto.exceptions import ApprovalScopeError
from in_toto.models._signer import load_public_key_from_file
from in_toto.models.layout import Layout
from in_toto.models.link import Link
from tests.common import PEMS, SignerStore

APP_PRE_SHA = "a" * 64
APP_REL_SHA = "b" * 64
LICENSE_SHA = "c" * 64
LAYOUT_PRE_SHA = "d" * 64
LAYOUT_REL_SHA = "e" * 64

APPROVAL_ID = "APR-2026-009"
CHANGE_ID = "CHG-20261202-42"
APPROVER = "alice@example.com"
LICENSE_PERMIT_ID = "SHR-LICENSE"

RSA_PUBKEY = SignerStore.rsa_pub
RSA_KEYID = RSA_PUBKEY["keyid"]


def make_approval(
    materials=None,
    layouts=None,
    declared_lines=("prerelease",),
    approver=APPROVER,
):
    """Build the shared approval record used by the dual-line story."""
    return {
        "approval_id": APPROVAL_ID,
        "change_id": CHANGE_ID,
        "approver": approver,
        "approver_keyid": "alice-signing-key",
        "issued_at": "2026-12-02T00:30:00Z",
        "summary": "Approval for change 42 prerelease and release inputs",
        "lines": list(declared_lines),
        "materials": materials
        if materials is not None
        else [
            {"path": "src/app.py", "hashes": {"sha256": APP_PRE_SHA}},
            {"path": "src/license.txt", "hashes": {"sha256": LICENSE_SHA}},
        ],
        "layouts": layouts
        if layouts is not None
        else [
            {
                "layout_id": "layout-prerelease-v1",
                "hashes": {"sha256": LAYOUT_PRE_SHA},
            }
        ],
    }


def make_policy(include_license_permit=True):
    """Build the offline cross-line sharing policy."""
    permits = []
    if include_license_permit:
        permits.append(
            {
                "permit_id": LICENSE_PERMIT_ID,
                "kind": "material",
                "path": "src/license.txt",
                "hashes": {"sha256": LICENSE_SHA},
                "from_line": "prerelease",
                "to_line": "release",
                "granted_by": "compliance@example.com",
                "reason": "Unchanged third-party license file is shared",
            }
        )
    return {"policy_id": "SHARE-POLICY-1", "permits": permits}


def make_line(  # noqa: PLR0913
    line_id, role, layout_id, layout_sha, items, approval_ids=None
):
    """Build one normalized-ish build line document."""
    return {
        "line_id": line_id,
        "role": role,
        "label": line_id,
        "layout": {"layout_id": layout_id, "hashes": {"sha256": layout_sha}},
        "approval_ids": approval_ids
        if approval_ids is not None
        else [APPROVAL_ID],
        "items": items,
    }


def app_item(package, digest, item_name="src/app.py"):
    return {
        "item_id": f"{package}::{item_name}",
        "package": package,
        "name": item_name,
        "path": item_name,
        "hashes": {"sha256": digest},
    }


def license_item(package):
    return {
        "item_id": f"{package}::src/license.txt",
        "package": package,
        "name": "src/license.txt",
        "path": "src/license.txt",
        "hashes": {"sha256": LICENSE_SHA},
    }


def make_bundle(
    approval=None,
    policy=None,
    release_approval_ids=None,
):
    """Build the flagship prerelease + release bundle."""
    prerelease_package = "dist/myapp-1.4.0-rc1.tar.gz"
    release_package = "dist/myapp-1.4.0.tar.gz"
    lines = [
        make_line(
            "prerelease",
            "prerelease",
            "layout-prerelease-v1",
            LAYOUT_PRE_SHA,
            [
                app_item(prerelease_package, APP_PRE_SHA),
                license_item(prerelease_package),
            ],
        ),
        make_line(
            "release",
            "release",
            "layout-release-v1",
            LAYOUT_REL_SHA,
            [
                app_item(release_package, APP_REL_SHA),
                license_item(release_package),
            ],
            approval_ids=release_approval_ids,
        ),
    ]
    return {
        "change_id": CHANGE_ID,
        "approvals": [approval if approval is not None else make_approval()],
        "sharing_policy": policy if policy is not None else make_policy(),
        "lines": lines,
    }


def line_report(report, line_id):
    return next(line for line in report["lines"] if line["line_id"] == line_id)


def item_report(line, name):
    return next(item for item in line["items"] if item["name"] == name)


def finding_codes(report):
    return [finding["code"] for finding in report["findings"]]


class TestApprovalScopeFlagship(unittest.TestCase):
    """The dual-line same-approval story and the key digest conflict."""

    def test_flagship_release_app_item_lacks_usable_attestation(self):
        report = review_approval_sharing(make_bundle())

        self.assertEqual(report["status"], "fail")
        summary = report["summary"]
        self.assertEqual(summary["lines"], 2)
        self.assertEqual(summary["lines_passed"], 1)
        self.assertEqual(summary["lines_failed"], 1)
        self.assertEqual(summary["items_usable"], 2)
        self.assertEqual(summary["items_shared_permitted"], 1)
        self.assertEqual(summary["items_without_attestation"], 1)
        self.assertEqual(summary["name_digest_conflicts"], 1)

        prerelease = line_report(report, "prerelease")
        release = line_report(report, "release")
        self.assertEqual(prerelease["status"], "pass")
        self.assertEqual(release["status"], "fail")

        pre_app = item_report(prerelease, "src/app.py")
        self.assertEqual(pre_app["status"], ITEM_USABLE)
        self.assertEqual(pre_app["approval_id"], APPROVAL_ID)

        rel_app = item_report(release, "src/app.py")
        self.assertEqual(rel_app["status"], ITEM_WITHOUT_PROOF)
        self.assertEqual(rel_app["reasons"], ["same_name_different_digest"])
        self.assertEqual(
            rel_app["item_id"], "dist/myapp-1.4.0.tar.gz::src/app.py"
        )

        message = rel_app["message"]
        self.assertIn("dist/myapp-1.4.0.tar.gz", message)
        self.assertIn("src/app.py", message)
        self.assertIn(APP_REL_SHA, message)
        self.assertIn(APP_PRE_SHA, message)
        self.assertIn("different source digest", message)
        self.assertIn(APPROVER, message)

        rel_license = item_report(release, "src/license.txt")
        self.assertEqual(rel_license["status"], ITEM_SHARED_PERMITTED)
        self.assertEqual(rel_license["permit_id"], LICENSE_PERMIT_ID)

        codes = finding_codes(report)
        self.assertIn(CODE_ITEM_WITHOUT_PROOF, codes)
        self.assertIn(CODE_LAYOUT_OUT_OF_SCOPE, codes)
        item_findings = [
            finding
            for finding in report["findings"]
            if finding["code"] == CODE_ITEM_WITHOUT_PROOF
        ]
        self.assertEqual(len(item_findings), 1)
        self.assertEqual(item_findings[0]["line_id"], "release")
        self.assertEqual(
            item_findings[0]["item_id"],
            "dist/myapp-1.4.0.tar.gz::src/app.py",
        )

        conflict = report["name_digest_conflicts"][0]
        self.assertEqual(conflict["ref"], "src/app.py")
        digest_by_line = {
            occurrence["line_id"]: occurrence["digest"]
            for occurrence in conflict["occurrences"]
        }
        self.assertIn(APP_PRE_SHA, digest_by_line["prerelease"])
        self.assertIn(APP_REL_SHA, digest_by_line["release"])

        self.assertIn("dist/myapp-1.4.0.tar.gz::src/app.py", report["verdict"])
        text = render_text(report)
        self.assertIn("MISSING USABLE ATTESTATION", text)
        self.assertIn("dist/myapp-1.4.0.tar.gz::src/app.py", text)
        self.assertIn("APR-2026-009: approver=alice@example.com", text)
        self.assertIn("layout-prerelease-v1", text)
        self.assertIn("layout-release-v1", text)

    def test_no_explicit_permit_blocks_shared_license_fact(self):
        bundle = make_bundle(policy=make_policy(include_license_permit=False))
        report = review_approval_sharing(bundle)

        self.assertEqual(report["status"], "fail")
        release = line_report(report, "release")
        rel_license = item_report(release, "src/license.txt")
        self.assertEqual(rel_license["status"], ITEM_WITHOUT_PROOF)
        self.assertIn("cross_line_fact_not_permitted", rel_license["reasons"])
        self.assertIn("no explicit sharing permit", rel_license["message"])

        rel_app = item_report(release, "src/app.py")
        self.assertEqual(rel_app["status"], ITEM_WITHOUT_PROOF)
        self.assertEqual(report["summary"]["items_without_attestation"], 2)

        license_ledger = [
            entry
            for entry in report["sharing_ledger"]
            if entry["fact"]["ref"] == "src/license.txt"
            and entry["to_line"] == "release"
        ]
        self.assertTrue(license_ledger)
        self.assertFalse(license_ledger[0]["permitted"])
        self.assertIsNone(license_ledger[0]["permit_id"])

    def test_approval_covering_both_layouts_and_digests_passes(self):
        approval = make_approval(
            declared_lines=("prerelease", "release"),
            materials=[
                {"path": "src/app.py", "hashes": {"sha256": APP_PRE_SHA}},
                {"path": "src/app.py", "hashes": {"sha256": APP_REL_SHA}},
                {"path": "src/license.txt", "hashes": {"sha256": LICENSE_SHA}},
            ],
            layouts=[
                {
                    "layout_id": "layout-prerelease-v1",
                    "hashes": {"sha256": LAYOUT_PRE_SHA},
                },
                {
                    "layout_id": "layout-release-v1",
                    "hashes": {"sha256": LAYOUT_REL_SHA},
                },
            ],
        )
        report = review_approval_sharing(make_bundle(approval=approval))

        self.assertEqual(report["status"], "pass", report["verdict"])
        self.assertEqual(report["summary"]["findings_error"], 0)
        self.assertEqual(report["summary"]["items_without_attestation"], 0)
        for line_id in ("prerelease", "release"):
            line = line_report(report, line_id)
            self.assertEqual(line["status"], "pass")
            for item in line["items"]:
                self.assertEqual(item["status"], ITEM_USABLE, item["message"])
        release_app = item_report(line_report(report, "release"), "src/app.py")
        self.assertEqual(release_app["approval_id"], APPROVAL_ID)
        self.assertIn("approval-scope", release_app["match_basis"])
        self.assertTrue(
            any(entry["permitted"] for entry in report["sharing_ledger"])
        )

    def test_signed_approval_identifies_approver_and_tamper_fails(self):
        approval = make_approval()
        sign_approval(approval, SignerStore.rsa)
        bundle = make_bundle(approval=approval)

        report = review_approval_sharing(bundle, {RSA_KEYID: RSA_PUBKEY})
        approval_report = report["approvals"][0]
        self.assertEqual(approval_report["signature_status"], "verified")
        self.assertEqual(approval_report["signature_keyid"], RSA_KEYID)
        self.assertEqual(approval_report["approver"], APPROVER)
        self.assertNotIn(CODE_SIGNATURE_INVALID, finding_codes(report))

        tampered = make_approval()
        sign_approval(tampered, SignerStore.rsa)
        tampered["materials"][0]["hashes"]["sha256"] = "0" * 64
        tampered_report = review_approval_sharing(
            make_bundle(approval=tampered), {RSA_KEYID: RSA_PUBKEY}
        )
        self.assertIn(CODE_SIGNATURE_INVALID, finding_codes(tampered_report))
        self.assertEqual(tampered_report["status"], "fail")

    def test_unsigned_review_reports_not_checked_without_keys(self):
        report = review_approval_sharing(make_bundle())
        self.assertEqual(
            report["approvals"][0]["signature_status"], "not_checked"
        )
        self.assertIn("APPROVAL_SIGNATURE_NOT_CHECKED", finding_codes(report))

    def test_unknown_approval_reference_is_error(self):
        bundle = make_bundle(release_approval_ids=["APR-UNKNOWN"])
        report = review_approval_sharing(bundle)
        self.assertIn("UNKNOWN_APPROVAL_REFERENCE", finding_codes(report))
        self.assertEqual(report["status"], "fail")

    def test_bundle_validation(self):
        with self.assertRaises(ApprovalScopeError):
            review_approval_sharing({"lines": []})
        with self.assertRaises(ApprovalScopeError):
            review_approval_sharing({"lines": [{}]})
        with self.assertRaises(ApprovalScopeError):
            review_approval_sharing(
                {"lines": [{"line_id": "x", "items": []}], "approvals": [{}]}
            )

    def test_digest_comparison_uses_shared_algorithm(self):
        self.assertTrue(
            digest_match(
                {"sha256": APP_PRE_SHA},
                {"sha256": APP_PRE_SHA, "sha1": "0" * 40},
            )
        )
        self.assertFalse(
            digest_match({"sha256": APP_PRE_SHA}, {"sha256": APP_REL_SHA})
        )
        covered, basis = fact_covers(
            {
                "kind": "material",
                "ref": "a.py",
                "hashes": {"sha256": APP_PRE_SHA},
            },
            {
                "kind": "material",
                "ref": "a.py",
                "hashes": {"sha256": APP_REL_SHA},
            },
        )
        self.assertFalse(covered)
        self.assertEqual(basis, "digest-mismatch")


class TestApprovalScopeCliAndAdapters(unittest.TestCase):
    """CLI file workflow and native in-toto object adapters."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="approval-scope-test-")
        self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
        self.tmp = Path(self.tmpdir)

    def _write_json(self, name, data):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return path

    def test_cli_negative_bundle_exit_one_and_json_report(self):
        bundle_path = self._write_json("negative.json", make_bundle())
        output = io.StringIO()
        with redirect_stdout(output):
            rc = approval_scope_main(
                ["--bundle", str(bundle_path), "--format", "json"]
            )
        self.assertEqual(rc, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "fail")
        self.assertEqual(
            report["lines"][1]["items"][0]["item_id"],
            "dist/myapp-1.4.0.tar.gz::src/app.py",
        )

    def test_cli_positive_bundle_writes_report_and_exit_zero(self):
        approval = make_approval(
            declared_lines=("prerelease", "release"),
            materials=[
                {"path": "src/app.py", "hashes": {"sha256": APP_PRE_SHA}},
                {"path": "src/app.py", "hashes": {"sha256": APP_REL_SHA}},
                {"path": "src/license.txt", "hashes": {"sha256": LICENSE_SHA}},
            ],
            layouts=[
                {
                    "layout_id": "layout-prerelease-v1",
                    "hashes": {"sha256": LAYOUT_PRE_SHA},
                },
                {
                    "layout_id": "layout-release-v1",
                    "hashes": {"sha256": LAYOUT_REL_SHA},
                },
            ],
        )
        bundle_path = self._write_json(
            "positive.json", make_bundle(approval=approval)
        )
        report_path = self.tmp / "report.json"
        output = io.StringIO()
        with redirect_stdout(output):
            rc = approval_scope_main(
                [
                    "--bundle",
                    str(bundle_path),
                    "--output",
                    str(report_path),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertTrue(report_path.exists())
        written = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(written["status"], "pass")
        self.assertIn("PASS", output.getvalue())

    def test_cli_resolves_relative_refs_and_verifies_key(self):
        approval = make_approval()
        sign_approval(approval, SignerStore.rsa)
        approval_path = self._write_json("approvals/APR-009.json", approval)
        policy_path = self._write_json("policy.json", make_policy())
        manifest = {
            "change_id": CHANGE_ID,
            "approvals": ["approvals/APR-009.json"],
            "sharing_policy": "policy.json",
            "lines": make_bundle()["lines"],
        }
        manifest_path = self._write_json("bundle-refs.json", manifest)
        pubkey_path = PEMS / "rsa_public.pem"
        self.assertTrue(pubkey_path.exists())

        output = io.StringIO()
        with redirect_stdout(output):
            rc = approval_scope_main(
                [
                    "--bundle",
                    str(manifest_path),
                    "--key",
                    str(pubkey_path),
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report["approvals"][0]["signature_status"], "verified")
        self.assertEqual(report["approvals"][0]["signature_keyid"], RSA_KEYID)
        self.assertEqual(approval_path.parent, self.tmp / "approvals")
        self.assertTrue(policy_path.exists())

    def test_native_link_and_layout_adapters_feed_review(self):
        link = Link(
            name="build",
            materials={"src/app.py": {"sha256": APP_PRE_SHA}},
            products={"dist/myapp.tar.gz": {"sha256": "f" * 64}},
        )
        material_facts = facts_from_link(link)
        self.assertEqual(len(material_facts), 1)
        self.assertEqual(material_facts[0]["ref"], "src/app.py")
        self.assertEqual(material_facts[0]["hashes"]["sha256"], APP_PRE_SHA)

        layout = Layout(steps=[], inspect=[], keys={})
        layout_fact = layout_fact_from_layout(
            layout, layout_id="layout-native-v1"
        )
        self.assertEqual(layout_fact["ref"], "layout-native-v1")
        self.assertEqual(len(layout_fact["hashes"]["sha256"]), 64)

        approval = make_approval(
            materials=[
                {"path": "src/app.py", "hashes": {"sha256": APP_PRE_SHA}}
            ],
            layouts=[
                {
                    "layout_id": "layout-native-v1",
                    "hashes": {"sha256": layout_fact["hashes"]["sha256"]},
                }
            ],
        )
        bundle = {
            "change_id": CHANGE_ID,
            "approvals": [approval],
            "sharing_policy": {"permits": []},
            "lines": [
                {
                    "line_id": "native-line",
                    "role": "release",
                    "layout": {
                        "layout_id": "layout-native-v1",
                        "hashes": {"sha256": layout_fact["hashes"]["sha256"]},
                    },
                    "items": [
                        {
                            "item_id": "dist/myapp.tar.gz::src/app.py",
                            "package": "dist/myapp.tar.gz",
                            "name": "src/app.py",
                            "path": "src/app.py",
                            "hashes": {"sha256": APP_PRE_SHA},
                        }
                    ],
                }
            ],
        }
        report = review_approval_sharing(bundle)
        self.assertEqual(report["status"], "pass", report["verdict"])
        self.assertEqual(report["lines"][0]["items"][0]["status"], ITEM_USABLE)

    def test_load_public_key_helper_matches_signer_store(self):
        key = load_public_key_from_file(str(PEMS / "rsa_public.pem"))
        self.assertEqual(key["keyid"], RSA_KEYID)


if __name__ == "__main__":
    unittest.main()

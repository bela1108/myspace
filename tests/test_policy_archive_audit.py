# -*- coding: utf-8 -*-
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import policy_archive_audit as pa
import policy_archive_demo as demo

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_ROOT = REPOSITORY_ROOT / "tests" / "fixtures"

P_TARGET_A = demo.OID_ARCHIVE_A
P_PARTNER_B = demo.OID_ARCHIVE_B
P_OFFICE_LOCAL = demo.OID_OFFICE_LOCAL
P_ARCHIVE_EKU = demo.OID_ARCHIVE_EKU


def pem_bytes(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def add_certificate_record(
    store: pa.CertificateStore, certificate: x509.Certificate, source: str
) -> pa.CertificateRecord:
    records = pa.parse_certificate_bytes(pem_bytes(certificate), source)
    assert len(records) == 1
    return store.add(records[0])


def build_constraint_chain(
    output_dir: Path,
    *,
    include_constraint: bool = True,
    inhibit_limit: int = 0,
    add_unknown_critical: bool = False,
) -> Tuple[pa.AuditReport, Dict[str, pa.CertificateRecord]]:
    root_key = demo.make_rsa_key()
    mapping_key = demo.make_rsa_key()
    leaf_key = demo.make_rsa_key()

    root_name = demo.make_name("Constraint Test Root", "Constraint Test PKI")
    mapping_name = demo.make_name("Policy Mapping CA", "Mapping Test CA")
    leaf_name = demo.make_name("Constraint Test Leaf", "Constraint Test Terminal")

    target_oid = "1.2.3.4.140.56.201"
    subject_oid = "1.2.3.4.140.56.202"
    unknown_oid = "1.2.3.4.140.56.299"

    root_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), False),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            False,
        ),
    ]
    if include_constraint:
        root_extensions.append(
            (
                x509.PolicyConstraints(
                    require_explicit_policy=None,
                    inhibit_policy_mapping=inhibit_limit,
                ),
                True,
            )
        )
    root_cert = demo.build_certificate(root_name, root_name, root_key, root_key, 4001, root_extensions)

    mapping_extension = demo.build_policy_mappings_extension([(target_oid, subject_oid)])
    mapping_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(mapping_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            False,
        ),
        (demo.key_usage_for_ca(), True),
        (
            x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(target_oid), None)]),
            False,
        ),
        (mapping_extension, False),
    ]
    mapping_cert = demo.build_certificate(
        mapping_name,
        root_name,
        mapping_key,
        root_key,
        4002,
        mapping_extensions,
    )

    leaf_extensions = [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), False),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(mapping_key.public_key()),
            False,
        ),
        (demo.key_usage_for_leaf(), True),
        (
            x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(subject_oid), None)]),
            False,
        ),
    ]
    if add_unknown_critical:
        leaf_extensions.append(
            (
                x509.UnrecognizedExtension(x509.ObjectIdentifier(unknown_oid), b"custom-critical-value"),
                True,
            )
        )
    leaf_cert = demo.build_certificate(leaf_name, mapping_name, leaf_key, mapping_key, 4003, leaf_extensions)

    store = pa.CertificateStore()
    root_record = add_certificate_record(store, root_cert, str(output_dir / "root.pem"))
    mapping_record = add_certificate_record(store, mapping_cert, str(output_dir / "mapping.pem"))
    leaf_record = add_certificate_record(store, leaf_cert, str(output_dir / "leaf.pem"))

    approval = pa.ApprovalRequest(
        usage="constraint-test",
        required_policy_oids=[target_oid],
        leaf_fingerprint=leaf_record.fingerprint,
        trust_anchor_fingerprints=[root_record.fingerprint],
        validation_time=demo.VALIDATION_TIME,
        verify_signatures=True,
    )
    report = pa.audit_store(store, approval)
    records = {
        "root": root_record,
        "mapping": mapping_record,
        "leaf": leaf_record,
    }
    return report, records


class TwoPathArchiveAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_directory = tempfile.TemporaryDirectory()
        cls.output_dir = Path(cls.temp_directory.name) / "demo"
        cls.workspace = demo.build_demo_workspace(cls.output_dir)
        cls.report: Dict[str, Any] = cls.workspace["report_data"]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp_directory.cleanup()

    def test_workspace_and_extraction(self) -> None:
        self.assertEqual(self.report["decision"], "approved")
        self.assertEqual(self.report["summary"]["certificate_count"], 5)
        self.assertEqual(self.report["summary"]["load_error_count"], 0)
        self.assertEqual(self.report["summary"]["path_count"], 2)
        self.assertEqual(self.report["summary"]["eligible_path_count"], 1)
        self.assertEqual(self.report["summary"]["rejected_path_count"], 1)

        subjects = {cert["subject_dn"]: cert for cert in self.report["certificates"]}
        shared_candidates = [
            cert
            for cert in self.report["certificates"]
            if cert["subject_dn"].startswith("Common Name: Shared Archive Intermediary")
        ]
        self.assertEqual(len(shared_candidates), 2)
        self.assertEqual(
            {cert["subject_key_identifier"] for cert in shared_candidates},
            {shared_candidates[0]["subject_key_identifier"]},
        )
        self.assertEqual(sum(cert["mapping_count"] for cert in shared_candidates), 1)
        mapped_candidate = next(cert for cert in shared_candidates if cert["mapping_count"])
        self.assertEqual(
            mapped_candidate["policy_mappings"][0]["issuer_policy_oid"],
            P_TARGET_A,
        )
        self.assertEqual(
            mapped_candidate["policy_mappings"][0]["subject_policy_oid"],
            P_PARTNER_B,
        )
        self.assertIn(
            "policy_constraints",
            subjects["Common Name: Internal Office Root, Organization: 内部办公策略域, Country: CN"],
        )

    def test_only_explicit_mapping_path_supports_archive(self) -> None:
        selected_id = self.report["selected_path_id"]
        selected = next(path for path in self.report["paths"] if path["path_id"] == selected_id)
        self.assertTrue(selected["eligible"])
        self.assertEqual(selected["decision"], "eligible")
        self.assertEqual(
            [node["subject_dn"] for node in selected["certificates"]],
            [
                "Common Name: material-archive-terminal.example, Organization: 材料归档终端, Country: CN",
                "Common Name: Shared Archive Intermediary, Organization: 材料归档桥接候选CA, Country: CN",
                "Common Name: Archive Authority A, Organization: 机构A材料归档信任域, Country: CN",
            ],
        )
        self.assertTrue(all(edge["signature"]["verified"] is True for edge in selected["edges"]))
        self.assertTrue(all(edge["subject_dn_match"] for edge in selected["edges"]))
        self.assertTrue(all(edge["authority_key_identifier_match"] for edge in selected["edges"]))

        matches = selected["policy_matches"]
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertEqual(match["target_policy_oid"], P_TARGET_A)
        self.assertEqual(match["seed_policy_oid"], P_PARTNER_B)
        self.assertEqual(match["basis_type"], "explicit_policy_mapping")
        hop = match["mapping_hops"][0]
        self.assertEqual(hop["mapping"]["issuer_policy_oid"], P_TARGET_A)
        self.assertEqual(hop["mapping"]["subject_policy_oid"], P_PARTNER_B)

    def test_same_policy_name_does_not_replace_missing_mapping(self) -> None:
        rejected = next(path for path in self.report["paths"] if path["decision"] == "rejected")
        self.assertFalse(rejected["eligible"])
        codes = {blocker["code"] for blocker in rejected["blockers"]}
        self.assertIn("policy_name_equality_without_mapping", codes)
        self.assertIn("required_policy_not_reached", codes)

        name_blocker = next(
            blocker for blocker in rejected["blockers"] if blocker["code"] == "policy_name_equality_without_mapping"
        )
        self.assertEqual(name_blocker["target_policy_oid"], P_TARGET_A)
        self.assertEqual(name_blocker["same_name_policy_oids"], [P_OFFICE_LOCAL])
        self.assertEqual(rejected["policy_matches"], [])
        self.assertEqual(
            [lineage["mapping_hops"] for lineage in rejected["policy_lineages"]],
            [[], []],
        )
        self.assertTrue(all(edge["signature"]["verified"] is True for edge in rejected["edges"]))

    def test_cli_writes_json_and_markdown(self) -> None:
        json_path = self.output_dir / "cli-audit.json"
        markdown_path = self.output_dir / "cli-audit.md"
        return_code = pa.main(
            [
                "--certs",
                str(self.output_dir),
                "--approval",
                str(self.output_dir / "approval.json"),
                "--json",
                str(json_path),
                "--markdown",
                str(markdown_path),
                "--require-approved",
            ]
        )
        self.assertEqual(return_code, 0)
        cli_report = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(cli_report["decision"], "approved")
        self.assertIn("证书策略路径用途追踪报告", markdown_path.read_text(encoding="utf-8"))


class PolicyConstraintAndCriticalExtensionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_directory = tempfile.TemporaryDirectory()
        self.output_dir = Path(self.temp_directory.name)

    def tearDown(self) -> None:
        self.temp_directory.cleanup()

    def test_inhibit_policy_mapping_at_ancestor_position_blocks_mapping(self) -> None:
        report, records = build_constraint_chain(self.output_dir, include_constraint=True, inhibit_limit=0)
        self.assertEqual(report.decision, "rejected")
        self.assertEqual(len(report.path_evaluations), 1)
        path = report.path_evaluations[0]
        self.assertFalse(path.eligible)
        self.assertEqual(path.decision, "rejected")

        lineage = path.lineages[0]
        self.assertEqual(lineage["seed_policy_oid"], "1.2.3.4.140.56.202")
        self.assertEqual(lineage["final_policy_oid"], "1.2.3.4.140.56.202")
        self.assertEqual(lineage["mapping_hops"], [])
        self.assertEqual(len(lineage["suppressed_mappings"]), 1)
        restriction = lineage["suppressed_mappings"][0]["restriction"]
        self.assertEqual(restriction["code"], "inhibit_policy_mapping")
        self.assertEqual(restriction["constraint_fingerprint"], records["root"].fingerprint)
        self.assertEqual(restriction["mapping_position_from_leaf"], 1)
        self.assertEqual(restriction["constraint_position_from_leaf"], 2)

        blocker_codes = {blocker["code"] for blocker in path.blockers}
        self.assertIn("required_policy_not_reached", blocker_codes)

    def test_without_constraint_same_mapping_is_accepted(self) -> None:
        report, _records = build_constraint_chain(self.output_dir, include_constraint=False)
        self.assertEqual(report.decision, "approved")
        path = report.path_evaluations[0]
        self.assertTrue(path.eligible)
        self.assertEqual(len(path.matches), 1)
        self.assertEqual(path.matches[0]["basis_type"], "explicit_policy_mapping")
        self.assertEqual(path.matches[0]["target_policy_oid"], "1.2.3.4.140.56.201")

    def test_unknown_critical_extension_requires_review(self) -> None:
        report, _records = build_constraint_chain(
            self.output_dir,
            include_constraint=False,
            add_unknown_critical=True,
        )
        self.assertEqual(report.decision, "needs_review")
        path = report.path_evaluations[0]
        self.assertEqual(path.decision, "needs_review")
        self.assertTrue(any(review["code"] == "unknown_critical_extension" for review in path.reviews))


class Asn1cryptoFixtureTests(unittest.TestCase):
    def test_existing_policy_fixture_is_extracted(self) -> None:
        certificate_path = FIXTURES_ROOT / "rfc3739.crt"
        records = pa.parse_certificate_bytes(certificate_path.read_bytes(), str(certificate_path))
        self.assertEqual(len(records), 1)
        policy_oids = [policy["oid"] for policy in records[0].policies]
        self.assertIn("1.3.36.8.1.1", policy_oids)
        self.assertIsInstance(records[0].extensions, list)
        self.assertTrue(any(extension["oid"] == pa.OID_CERTIFICATE_POLICIES for extension in records[0].extensions))


if __name__ == "__main__":
    unittest.main()

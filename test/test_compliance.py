#!/usr/bin/env python
"""
Acceptance tests for ``signxml.compliance``.

Covers the compliance release workflow:

* read-only review view exposing only signature summaries with a stable index;
* machine-verifiable sealed package with hash-pinned members, delivery
  completeness and reference attribution;
* offline integrity re-checks built on SignXML;
* backend original objects remaining usable after publication;
* the required distinction between omitting a signature tag (the verification
  credential disappears) and omitting an ordinary decorative tag outside the
  signed reference scope (the credential still verifies).
"""

import base64
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from signxml import XMLSigner, XMLVerifier, namespaces  # noqa: E402
from signxml.compliance import (  # noqa: E402
    MANIFEST_NAME,
    REVIEW_VIEW_JSON_MEMBER,
    REVIEW_VIEW_XML_MEMBER,
    SIGNED_DOCUMENT_MEMBER,
    TRUST_ANCHOR_MEMBER,
    VERIFICATION_REPORT_MEMBER,
    BackendObject,
    ComplianceBackend,
    CompliancePublisher,
    CredentialImpact,
    OfflineIntegrityChecker,
    ReviewView,
    build_review_view,
    build_signature_index,
    recheck_review_document,
    verify_sealed_package,
)

REPO_ROOT = Path(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
DOC_NS = "urn:example:compliance"
SIGNED_PAYLOAD_ID = "signed-payload-0001"
DECORATION_ID = "decoration-0001"
SIGNATURE_ID = "sig-compliance-0001"
PAYLOAD_OBJECT_ID = "case-2026-0001/payload"
DOCUMENT_OBJECT_ID = "case-2026-0001/review-document"
FIXED_CREATED_AT = "2026-12-05T00:00:00Z"


def generate_signer_material(cn="Compliance Review Test"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2100, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(key, hashes.SHA256())
    )
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return certificate, cert_pem, key_pem


def build_review_document():
    """Build a review document with an ID-scoped signed payload and an unsigned decoration tag."""
    payload = etree.fromstring(
        f'<c:SignedPayload xmlns:c="{DOC_NS}" Id="{SIGNED_PAYLOAD_ID}">'
        '<c:Record><c:Item id="a">alpha</c:Item><c:Item id="b">beta</c:Item></c:Record>'
        "</c:SignedPayload>".encode("utf-8")
    )
    payload_bytes = etree.tostring(payload, xml_declaration=True, encoding="UTF-8")
    payload_inner = etree.tostring(payload).decode("utf-8")
    decoration = (
        f'<c:Decoration xmlns:c="{DOC_NS}" Id="{DECORATION_ID}">'
        "<c:Ornament>review-only decorative ornament</c:Ornament></c:Decoration>"
    )
    document = etree.fromstring(
        f'<c:ReviewCase xmlns:c="{DOC_NS}" Id="review-case-0001">'
        "<c:CaseMeta><c:CaseId>CASE-2026-0001</c:CaseId></c:CaseMeta>"
        f"{payload_inner}{decoration}"
        "</c:ReviewCase>".encode("utf-8")
    )
    return document, payload, payload_bytes


def sign_review_document(document, key_pem, cert_pem, *, signature_id=SIGNATURE_ID):
    signed = XMLSigner().sign(document, key=key_pem, cert=cert_pem, reference_uri=f"#{SIGNED_PAYLOAD_ID}")
    if signature_id is not None:
        signature = signed.find(".//ds:Signature", namespaces=namespaces)
        signature.set("Id", signature_id)
    return signed


def remove_signature_tag(xml_bytes):
    root = etree.fromstring(xml_bytes)
    signature = root.find(".//ds:Signature", namespaces=namespaces)
    assert signature is not None
    signature.getparent().remove(signature)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def remove_decoration_tag(xml_bytes):
    root = etree.fromstring(xml_bytes)
    decoration = root.find(f".//{{{DOC_NS}}}Decoration[@Id='{DECORATION_ID}']")
    assert decoration is not None
    decoration.getparent().remove(decoration)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


def remove_covered_item(xml_bytes):
    root = etree.fromstring(xml_bytes)
    item = root.find(f".//{{{DOC_NS}}}Item[@id='a']")
    assert item is not None
    item.getparent().remove(item)
    return etree.tostring(root, xml_declaration=True, encoding="UTF-8")


class ComplianceReleaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="signxml-compliance-test-"))
        self.certificate, self.cert_pem, self.key_pem = generate_signer_material()
        self.document, self.payload_element, self.payload_bytes = build_review_document()
        self.signed = sign_review_document(self.document, self.key_pem, self.cert_pem)
        self.review_xml = etree.tostring(self.signed, xml_declaration=True, encoding="UTF-8")
        self.signature_value_text = self.signed.find(
            "ds:Signature/ds:SignatureValue", namespaces=namespaces
        ).text.strip()

        self.backend = ComplianceBackend(
            [
                BackendObject(PAYLOAD_OBJECT_ID, self.payload_bytes, source_uri=f"backend://{PAYLOAD_OBJECT_ID}"),
                BackendObject(DOCUMENT_OBJECT_ID, self.review_xml),
            ]
        )
        self.publisher = CompliancePublisher(self.backend, trusted_cert=self.cert_pem, created_at=FIXED_CREATED_AT)
        self.package = self.publisher.publish(
            DOCUMENT_OBJECT_ID,
            reference_object_map={f"#{SIGNED_PAYLOAD_ID}": PAYLOAD_OBJECT_ID},
        )
        self.pkg_dir = self.package.write_directory(self.tmp / "sealed-package")
        self.pkg_zip = self.package.write_archive(self.tmp / "sealed-package.zip")
        self.checker = OfflineIntegrityChecker(trusted_cert=self.cert_pem)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_package_layout_manifest_completeness_and_attribution(self):
        for member_path in (
            MANIFEST_NAME,
            REVIEW_VIEW_JSON_MEMBER,
            REVIEW_VIEW_XML_MEMBER,
            SIGNED_DOCUMENT_MEMBER,
            TRUST_ANCHOR_MEMBER,
            VERIFICATION_REPORT_MEMBER,
            "backend/objects/case-2026-0001_payload.xml",
        ):
            with self.subTest(member_path=member_path):
                self.assertTrue((self.pkg_dir / member_path).is_file(), member_path)

        manifest = json.loads((self.pkg_dir / MANIFEST_NAME).read_text(encoding="utf-8"))
        self.assertEqual(manifest["seal_format"], "signxml-compliance-seal/1")
        self.assertTrue(manifest["seal_id"].startswith("seal-"))
        self.assertTrue(manifest["delivery"]["declared_complete"])
        self.assertEqual(manifest["delivery"]["expected_member_count"], len(manifest["members"]))

        for member in manifest["members"]:
            actual = (self.pkg_dir / member["path"]).read_bytes()
            self.assertEqual(hashlib.sha256(actual).hexdigest(), member["sha256"], member["path"])
            self.assertEqual(len(actual), member["size"])

        self.assertEqual(len(manifest["attributions"]), 1)
        attribution = manifest["attributions"][0]
        self.assertEqual(attribution["reference_uri"], f"#{SIGNED_PAYLOAD_ID}")
        self.assertEqual(attribution["resolution"], "id-reference")
        self.assertEqual(attribution["target_object_id"], PAYLOAD_OBJECT_ID)
        self.assertEqual(attribution["member_path"], SIGNED_DOCUMENT_MEMBER)
        self.assertEqual(attribution["signature_stable_id"], SIGNATURE_ID)

        backend_copy = self.pkg_dir / "backend/objects/case-2026-0001_payload.xml"
        self.assertEqual(backend_copy.read_bytes(), self.payload_bytes)

        index = manifest["signature_index"]
        self.assertEqual(index["signature_count"], 1)
        self.assertEqual(index["signatures"][0]["stable_id"], SIGNATURE_ID)

    def test_review_view_is_summary_only_with_stable_index(self):
        view_json = (self.pkg_dir / REVIEW_VIEW_JSON_MEMBER).read_text(encoding="utf-8")
        view = ReviewView.from_dict(json.loads(view_json))

        self.assertEqual(view.signature_count, 1)
        self.assertTrue(view.all_verified)
        summary = view.signatures[0]
        self.assertEqual(summary.index, 1)
        self.assertEqual(summary.stable_id, SIGNATURE_ID)
        self.assertEqual(summary.signature_id, SIGNATURE_ID)
        self.assertIn("ReviewCase", summary.location_path)
        self.assertTrue(summary.signature_algorithm.endswith("rsa-sha256"))
        self.assertTrue(summary.canonicalization_algorithm.endswith("xml-c14n11"))
        self.assertEqual(len(summary.references), 1)
        reference = summary.references[0]
        self.assertEqual(reference.uri, f"#{SIGNED_PAYLOAD_ID}")
        self.assertTrue(reference.digest_algorithm.endswith("sha256"))
        self.assertIn("http://www.w3.org/2000/09/xmldsig#enveloped-signature", reference.transforms)

        self.assertIsNotNone(summary.certificate)
        self.assertIn("Compliance Review Test", summary.certificate.subject)
        self.assertEqual(
            summary.certificate.fingerprint_sha256,
            self.certificate.fingerprint(hashes.SHA256()).hex(),
        )
        self.assertTrue(summary.verification_valid)

        raw_signature = base64.b64decode("".join(self.signature_value_text.split()))
        self.assertEqual(summary.signature_value_fingerprint, hashlib.sha256(raw_signature).hexdigest())

        # The read-only view exposes summaries only: no raw signature value, PEM or payload text.
        self.assertNotIn(self.signature_value_text, view_json)
        self.assertNotIn("SignatureValue", view_json)
        self.assertNotIn("BEGIN CERTIFICATE", view_json)
        self.assertNotIn("alpha", view_json)
        self.assertIn("signature_value", view_json)  # listed under redacted_fields

        rebuilt = build_review_view(
            self.review_xml,
            document_object_id=DOCUMENT_OBJECT_ID,
            trusted_cert=self.cert_pem,
            generated_at=FIXED_CREATED_AT,
        )
        self.assertEqual(rebuilt.to_json(), view_json)
        self.assertEqual(build_signature_index(self.review_xml, verify=False).entries[0].stable_id, SIGNATURE_ID)
        self.assertEqual(ReviewView.from_dict(json.loads(view_json)).canonical_bytes(), view.canonical_bytes())

    def test_offline_package_verification_directory_and_zip(self):
        report = verify_sealed_package(self.pkg_dir)
        self.assertTrue(report.manifest_present)
        self.assertTrue(report.complete)
        self.assertTrue(report.valid, msg=report.to_json())
        self.assertEqual(report.missing_members, ())
        self.assertEqual(report.hash_mismatches, ())
        self.assertEqual(len(report.member_checks), len(self.package.manifest.members))
        self.assertTrue(all(check.ok for check in report.member_checks))

        self.assertEqual(len(report.signature_checks), 1)
        signature_check = report.signature_checks[0]
        self.assertTrue(signature_check.verified)
        self.assertEqual(signature_check.impact, CredentialImpact.VERIFIED)
        self.assertEqual(signature_check.stable_id, SIGNATURE_ID)

        self.assertEqual(len(report.attribution_checks), 1)
        attribution_check = report.attribution_checks[0]
        self.assertTrue(attribution_check["member_present"])
        self.assertTrue(attribution_check["member_hash_match"])
        self.assertTrue(attribution_check["reference_resolves"])
        self.assertIsNotNone(report.review_view_check)
        self.assertTrue(report.review_view_check.verified)

        serialized = json.loads(report.to_json())
        self.assertTrue(serialized["delivery_complete"])
        self.assertTrue(serialized["valid"])

        zip_report = verify_sealed_package(self.pkg_zip)
        self.assertEqual(zip_report.package_format, "zip")
        self.assertTrue(zip_report.valid, msg=zip_report.to_json())

        # The checker can run without an explicit anchor because the package bundles the cert.
        self.assertTrue(OfflineIntegrityChecker().verify_package(self.pkg_dir).valid)

    def test_package_detects_missing_and_corrupt_members(self):
        missing_dir = self.tmp / "missing-member"
        shutil.copytree(self.pkg_dir, missing_dir)
        (missing_dir / VERIFICATION_REPORT_MEMBER).unlink()
        missing_report = verify_sealed_package(missing_dir)
        self.assertFalse(missing_report.valid)
        self.assertFalse(missing_report.complete)
        self.assertIn(VERIFICATION_REPORT_MEMBER, missing_report.missing_members)
        report_check = next(check for check in missing_report.member_checks if check.path == VERIFICATION_REPORT_MEMBER)
        self.assertFalse(report_check.present)

        corrupt_dir = self.tmp / "corrupt-member"
        shutil.copytree(self.pkg_dir, corrupt_dir)
        view_path = corrupt_dir / REVIEW_VIEW_JSON_MEMBER
        view_path.write_bytes(view_path.read_bytes() + b"\n tampered")
        corrupt_report = verify_sealed_package(corrupt_dir)
        self.assertFalse(corrupt_report.valid)
        self.assertIn(REVIEW_VIEW_JSON_MEMBER, corrupt_report.hash_mismatches)

        tampered_zip = self.tmp / "missing-member.zip"
        with (
            zipfile.ZipFile(self.pkg_zip) as source,
            zipfile.ZipFile(tampered_zip, "w", zipfile.ZIP_DEFLATED) as target,
        ):
            for info in source.infolist():
                if info.filename == VERIFICATION_REPORT_MEMBER:
                    continue
                target.writestr(info, source.read(info.filename))
        zip_report = verify_sealed_package(tampered_zip)
        self.assertFalse(zip_report.valid)
        self.assertIn(VERIFICATION_REPORT_MEMBER, zip_report.missing_members)

        unknown_report = verify_sealed_package(self.tmp / "does-not-exist")
        self.assertFalse(unknown_report.valid)
        self.assertFalse(unknown_report.manifest_present)
        self.assertTrue(unknown_report.errors)

    def test_backend_original_objects_remain_usable(self):
        self.assertEqual(self.backend.get_bytes(DOCUMENT_OBJECT_ID), self.review_xml)
        self.assertEqual(self.backend.get_bytes(PAYLOAD_OBJECT_ID), self.payload_bytes)
        self.assertIn(DOCUMENT_OBJECT_ID, self.backend)
        self.assertEqual(len(self.backend), 2)

        # The SignXML result stored in the backend still verifies directly with SignXML.
        result = XMLVerifier().verify(self.backend.get_bytes(DOCUMENT_OBJECT_ID), x509_cert=self.cert_pem)
        self.assertIsNotNone(result)
        self.assertEqual(result.signed_xml.tag, f"{{{DOC_NS}}}SignedPayload")

        # SignXML copied the caller tree; the original backend/source document still has no signature tag.
        self.assertEqual(self.document.findall(".//ds:Signature", namespaces=namespaces), [])
        self.assertIsNotNone(self.document.find(f".//{{{DOC_NS}}}Decoration"))

    def test_review_view_omissions_distinguish_credential_impact(self):
        missing_signature_xml = remove_signature_tag(self.review_xml)
        missing_decoration_xml = remove_decoration_tag(self.review_xml)
        missing_covered_item_xml = remove_covered_item(self.review_xml)

        (self.tmp / "review-missing-signature.xml").write_bytes(missing_signature_xml)
        (self.tmp / "review-missing-decoration.xml").write_bytes(missing_decoration_xml)

        signature_recheck = self.checker.recheck_review_document(
            missing_signature_xml, label="review-missing-signature.xml"
        )
        self.assertEqual(signature_recheck.signature_count, 0)
        self.assertFalse(signature_recheck.verified)
        self.assertEqual(signature_recheck.impact, CredentialImpact.SIGNATURE_TAG_MISSING)
        self.assertIn("Signature", signature_recheck.detail)

        decoration_recheck = self.checker.recheck_review_document(
            missing_decoration_xml, label="review-missing-decoration.xml"
        )
        self.assertEqual(decoration_recheck.signature_count, 1)
        self.assertTrue(decoration_recheck.verified, msg=decoration_recheck.detail)
        self.assertEqual(decoration_recheck.impact, CredentialImpact.VERIFIED)
        self.assertEqual(decoration_recheck.stable_ids, (SIGNATURE_ID,))
        self.assertTrue(decoration_recheck.signatures[0].verified)

        # The two omissions have visibly different effects on the verification credential.
        self.assertNotEqual(signature_recheck.impact, decoration_recheck.impact)
        self.assertFalse(signature_recheck.verified)
        self.assertTrue(decoration_recheck.verified)

        # Control: removing a covered business element keeps the credential tag but breaks the digest.
        covered_recheck = self.checker.recheck_review_document(
            missing_covered_item_xml, label="review-missing-covered-item.xml"
        )
        self.assertEqual(covered_recheck.signature_count, 1)
        self.assertFalse(covered_recheck.verified)
        self.assertEqual(covered_recheck.impact, CredentialImpact.DIGEST_MISMATCH)
        self.assertTrue(covered_recheck.signatures[0].present)

        # The module-level convenience entry point agrees with the checker.
        convenience = recheck_review_document(missing_decoration_xml, trusted_cert=self.cert_pem)
        self.assertTrue(convenience.verified)
        self.assertEqual(convenience.impact, CredentialImpact.VERIFIED)

    def test_cli_publish_verify_and_recheck_distinction(self):
        cert_path = self.tmp / "signer-cert.pem"
        signed_path = self.tmp / "signed-review.xml"
        cert_path.write_bytes(self.cert_pem)
        signed_path.write_bytes(self.review_xml)

        help_result = subprocess.run(
            [sys.executable, "-m", "signxml.compliance", "--help"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(help_result.returncode, 0, msg=help_result.stderr)
        self.assertIn("publish", help_result.stdout)

        cli_pkg = self.tmp / "cli-package"
        cli_zip = self.tmp / "cli-package.zip"
        publish_result = subprocess.run(
            [
                sys.executable,
                "-m",
                "signxml.compliance",
                "publish",
                "--signed",
                str(signed_path),
                "--cert",
                str(cert_path),
                "--out",
                str(cli_pkg),
                "--created-at",
                FIXED_CREATED_AT,
                "--zip",
                str(cli_zip),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(publish_result.returncode, 0, msg=publish_result.stderr)
        publish_summary = json.loads(publish_result.stdout)
        self.assertTrue(publish_summary["seal_id"].startswith("seal-"))
        self.assertTrue(cli_zip.is_file())

        verify_result = subprocess.run(
            [sys.executable, "-m", "signxml.compliance", "verify", "--package", str(cli_pkg)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(verify_result.returncode, 0, msg=verify_result.stderr)
        verify_report = json.loads(verify_result.stdout)
        self.assertTrue(verify_report["valid"])

        missing_sig_path = self.tmp / "cli-missing-signature.xml"
        missing_deco_path = self.tmp / "cli-missing-decoration.xml"
        missing_sig_path.write_bytes(remove_signature_tag(self.review_xml))
        missing_deco_path.write_bytes(remove_decoration_tag(self.review_xml))

        sig_result = subprocess.run(
            [
                sys.executable,
                "-m",
                "signxml.compliance",
                "recheck",
                "--document",
                str(missing_sig_path),
                "--cert",
                str(cert_path),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(sig_result.returncode, 3)
        sig_report = json.loads(sig_result.stdout)
        self.assertEqual(sig_report["impact"], CredentialImpact.SIGNATURE_TAG_MISSING.value)

        deco_result = subprocess.run(
            [
                sys.executable,
                "-m",
                "signxml.compliance",
                "recheck",
                "--document",
                str(missing_deco_path),
                "--cert",
                str(cert_path),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.assertEqual(deco_result.returncode, 0, msg=deco_result.stderr)
        deco_report = json.loads(deco_result.stdout)
        self.assertEqual(deco_report["impact"], CredentialImpact.VERIFIED.value)
        self.assertTrue(deco_report["verified"])


class SignatureIndexGeneralizationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="signxml-compliance-multi-"))
        self.certificate, self.cert_pem, self.key_pem = generate_signer_material()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_stable_index_handles_multiple_signatures(self):
        document, _payload, _payload_bytes = build_review_document()
        signed = XMLSigner().sign(document, key=self.key_pem, cert=self.cert_pem, reference_uri=f"#{SIGNED_PAYLOAD_ID}")
        signed = XMLSigner().sign(signed, key=self.key_pem, cert=self.cert_pem, reference_uri=f"#{SIGNED_PAYLOAD_ID}")
        signatures = signed.findall(".//ds:Signature", namespaces=namespaces)
        self.assertEqual(len(signatures), 2)
        for ordinal, signature in enumerate(signatures, start=1):
            signature.set("Id", f"sig-{ordinal:04d}")
        xml_bytes = etree.tostring(signed, xml_declaration=True, encoding="UTF-8")

        index = build_signature_index(xml_bytes, trusted_cert=self.cert_pem)
        self.assertEqual([entry.stable_id for entry in index.entries], ["sig-0001", "sig-0002"])
        self.assertEqual([entry.index for entry in index.entries], [1, 2])
        self.assertTrue(all(entry.verification_valid for entry in index.entries))

        recheck = OfflineIntegrityChecker(trusted_cert=self.cert_pem).recheck_review_document(xml_bytes)
        self.assertEqual(recheck.signature_count, 2)
        self.assertTrue(recheck.verified, msg=recheck.detail)
        self.assertEqual([check.stable_id for check in recheck.signatures], ["sig-0001", "sig-0002"])

    def test_backend_registry_rejects_duplicate_ids(self):
        backend = ComplianceBackend({"obj-1": b"<a/>", "obj-2": b"<b/>"})
        self.assertEqual(backend.ids(), ["obj-1", "obj-2"])
        with self.assertRaises(Exception):
            backend.add("obj-1", b"<c/>")


if __name__ == "__main__":
    unittest.main(verbosity=2)

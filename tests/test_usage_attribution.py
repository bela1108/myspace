# coding: utf-8
from __future__ import unicode_literals, division, absolute_import, print_function

import json
import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509 as crypto_x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from asn1crypto import cms, core, x509 as asn1_x509
from asn1crypto.usage_attribution import (
    LAYER_CERT_EXTENSION,
    LAYER_CMS_UNSIGNED,
    SCHEMA,
    analyze_bytes,
    analyze_path,
    main,
    render_json,
    render_markdown,
)

from ._unittest_compat import patch

patch()


CERT_USAGE_OID = "1.3.6.1.4.1.99999.140.21.101"
OUTER_NOTE_OID = "1.3.6.1.4.1.99999.140.21.102"
BROKEN_USAGE_OID = "1.3.6.1.4.1.99999.140.21.103"

CERT_USAGE_TEXT = "证书用途：离线档案复核（CA 签发的可复核声明）"
OUTER_USAGE_TEXT = "归档员补填用途：对外公开发布"
BROKEN_USAGE_TEXT = "CMS 外层签署用途：紧急调阅"
TARGET_CN = "evidence-service.example"


def der_utf8(text):
    payload = text.encode("utf-8")
    if len(payload) < 128:
        length = bytes([len(payload)])
    else:
        length = b"\x82" + len(payload).to_bytes(2, "big")
    return b"\x0c" + length + payload


def generate_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(common_name, key, issuer_certificate=None, issuer_key=None,
                    is_ca=False, usage_text=None, usage_oid=CERT_USAGE_OID):
    subject = crypto_x509.Name([
        crypto_x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        crypto_x509.NameAttribute(NameOID.ORGANIZATION_NAME, "DS MySpace Forensic Test"),
    ])
    issuer_subject = issuer_certificate.subject if issuer_certificate is not None else subject
    signing_key = issuer_key if issuer_key is not None else key
    now = datetime.now(timezone.utc)
    builder = (
        crypto_x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_subject)
        .public_key(key.public_key())
        .serial_number(crypto_x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(crypto_x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
        .add_extension(
            crypto_x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    if issuer_certificate is not None:
        builder = builder.add_extension(
            crypto_x509.AuthorityKeyIdentifier.from_issuer_public_key(signing_key.public_key()),
            critical=False,
        )
    if usage_text is not None:
        builder = builder.add_extension(
            crypto_x509.UnrecognizedExtension(
                crypto_x509.ObjectIdentifier(usage_oid),
                der_utf8(usage_text),
            ),
            critical=False,
        )
    return builder.sign(signing_key, hashes.SHA256())


def asn1_certificate(certificate):
    return asn1_x509.Certificate.load(
        certificate.public_bytes(serialization.Encoding.DER)
    )


def write_pem(path, certificate):
    with open(path, "wb") as handle:
        handle.write(certificate.public_bytes(serialization.Encoding.PEM))


def utf8_attribute(oid, text):
    return cms.CMSAttribute({
        "type": oid,
        "values": [core.UTF8String(text)],
    })


def build_signed_cms(path, manifest, signer_certificate, signer_key, included_certificates,
                     signed_attributes=None, unsigned_attributes=None, corrupt_signature=False):
    signer_asn1 = asn1_certificate(signer_certificate)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(manifest)
    manifest_digest = digest.finalize()

    attributes = [
        cms.CMSAttribute({
            "type": "1.2.840.113549.1.9.3",
            "values": [cms.ContentType("1.2.840.113549.1.7.1")],
        }),
        cms.CMSAttribute({
            "type": "1.2.840.113549.1.9.4",
            "values": [core.OctetString(manifest_digest)],
        }),
    ]
    attributes.extend(signed_attributes or [])
    signed_attrs = cms.CMSAttributes(attributes)
    signed_blob = b"\x31" + signed_attrs.dump()[1:]
    signature = signer_key.sign(signed_blob, padding.PKCS1v15(), hashes.SHA256())
    if corrupt_signature:
        signature = signature[:-1] + bytes([signature[-1] ^ 0xFF])

    issuer_and_serial = cms.IssuerAndSerialNumber({
        "issuer": signer_asn1["tbs_certificate"]["issuer"],
        "serial_number": signer_asn1["tbs_certificate"]["serial_number"],
    })
    signer_info = cms.SignerInfo({
        "version": "v1",
        "sid": {"issuer_and_serial_number": issuer_and_serial},
        "digest_algorithm": {"algorithm": "sha256"},
        "signed_attrs": signed_attrs,
        "signature_algorithm": {"algorithm": "sha256_rsa"},
        "signature": core.OctetString(signature),
        "unsigned_attrs": cms.CMSAttributes(unsigned_attributes or []),
    })
    certificate_choices = [
        cms.CertificateChoices({"certificate": certificate})
        for certificate in included_certificates
    ]
    signed_data = cms.SignedData({
        "version": "v1",
        "digest_algorithms": [{"algorithm": "sha256"}],
        "encap_content_info": {"content_type": "data", "content": manifest},
        "certificates": certificate_choices,
        "signer_infos": [signer_info],
    })
    content_info = cms.ContentInfo({
        "content_type": "signed_data",
        "content": signed_data,
    })
    encoded = content_info.dump()
    with open(path, "wb") as handle:
        handle.write(encoded)
    return encoded


def build_contrast_package(package_dir):
    os.makedirs(package_dir, exist_ok=True)
    ca_key = generate_rsa_key()
    target_key = generate_rsa_key()
    archivist_key = generate_rsa_key()

    ca_certificate = make_certificate("DS Forensic CA", ca_key, is_ca=True)
    target_certificate = make_certificate(
        TARGET_CN, target_key, ca_certificate, ca_key, usage_text=CERT_USAGE_TEXT
    )
    archivist_certificate = make_certificate(
        "Archive Clerk", archivist_key, ca_certificate, ca_key
    )

    ca_asn1 = asn1_certificate(ca_certificate)
    target_asn1 = asn1_certificate(target_certificate)
    archivist_asn1 = asn1_certificate(archivist_certificate)
    target_fingerprint = target_certificate.fingerprint(hashes.SHA256()).hex()

    write_pem(os.path.join(package_dir, "ca.pem"), ca_certificate)
    write_pem(os.path.join(package_dir, "evidence-service.pem"), target_certificate)
    write_pem(os.path.join(package_dir, "archivist.pem"), archivist_certificate)

    manifest = json.dumps({
        "package_id": "ds20261206-myspace-py140-021",
        "target_common_name": TARGET_CN,
        "target_fingerprint_sha256": target_fingerprint,
    }, ensure_ascii=False).encode("utf-8")
    outer_text = "%s；关联证书 %s；指纹 %s" % (
        OUTER_USAGE_TEXT, TARGET_CN, target_fingerprint
    )
    build_signed_cms(
        os.path.join(package_dir, "archive-manifest.p7s"),
        manifest,
        archivist_certificate,
        archivist_key,
        [ca_asn1, target_asn1, archivist_asn1],
        unsigned_attributes=[utf8_attribute(OUTER_NOTE_OID, outer_text)],
    )

    broken_text = "%s；关联证书 %s；指纹 %s" % (
        BROKEN_USAGE_TEXT, TARGET_CN, target_fingerprint
    )
    build_signed_cms(
        os.path.join(package_dir, "unverified-usage.p7s"),
        b"unverified-usage-manifest",
        archivist_certificate,
        archivist_key,
        [ca_asn1, target_asn1, archivist_asn1],
        signed_attributes=[utf8_attribute(BROKEN_USAGE_OID, broken_text)],
        corrupt_signature=True,
    )

    return {
        "package_dir": package_dir,
        "target_fingerprint": target_fingerprint,
        "ca_fingerprint": ca_certificate.fingerprint(hashes.SHA256()).hex(),
        "outer_text": outer_text,
        "broken_text": broken_text,
    }


class UsageAttributionTests(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory()
        self.package_dir = os.path.join(self.temp_directory.name, "cert-package")
        self.scenario = build_contrast_package(self.package_dir)

    def tearDown(self):
        self.temp_directory.cleanup()

    def test_contrast_package_separates_signed_certificate_and_outer_layers(self):
        report = analyze_path(self.package_dir)
        self.assertEqual(report["schema"], SCHEMA)
        self.assertEqual(report["parse_errors"], [])
        self.assertTrue(report["summary"]["cryptography_backend_available"])
        self.assertEqual(report["summary"]["certificate_count"], 3)
        self.assertEqual(report["summary"]["cms_message_count"], 2)

        target = next(
            certificate for certificate in report["certificates"]
            if certificate["fingerprint_sha256"] == self.scenario["target_fingerprint"]
        )
        ca = next(
            certificate for certificate in report["certificates"]
            if certificate["fingerprint_sha256"] == self.scenario["ca_fingerprint"]
        )
        target_id = target["certificate_id"]
        ca_id = ca["certificate_id"]
        self.assertEqual(target["signature_verification"]["status"], "verified")
        self.assertEqual(
            target["signature_verification"]["verified_by_certificate_id"], ca_id
        )

        certificate_claim = next(
            claim for claim in report["claims"]
            if claim["claim_type"] == "x509_extension" and claim["oid"] == CERT_USAGE_OID
        )
        self.assertEqual(certificate_claim["source_layer"], LAYER_CERT_EXTENSION)
        self.assertEqual(certificate_claim["primary_certificate_id"], target_id)
        self.assertEqual(certificate_claim["verification"]["status"], "verified")
        self.assertEqual(certificate_claim["verification"]["verified_by_certificate_id"], ca_id)
        self.assertIn(CERT_USAGE_TEXT, certificate_claim["extracted_texts"])
        self.assertEqual(
            certificate_claim["raw_value_hex"], der_utf8(CERT_USAGE_TEXT).hex()
        )
        self.assertTrue(certificate_claim["raw_field_hex"].startswith("30"))
        certificate_source_paths = [
            source_ref.get("path", "")
            for source_ref in certificate_claim["all_source_refs"]
        ]
        self.assertTrue(any("evidence-service.pem" in path for path in certificate_source_paths))
        self.assertTrue(any("archive-manifest.p7s" in path for path in certificate_source_paths))

        outer_claim = next(
            claim for claim in report["claims"] if claim["oid"] == OUTER_NOTE_OID
        )
        self.assertEqual(outer_claim["claim_type"], "cms_unsigned_attribute")
        self.assertEqual(outer_claim["source_layer"], LAYER_CMS_UNSIGNED)
        self.assertEqual(outer_claim["verification"]["status"], "unsigned_not_covered")
        self.assertEqual(outer_claim["primary_certificate_id"], target_id)
        self.assertIn(self.scenario["outer_text"], outer_claim["extracted_texts"])
        target_candidates = [
            candidate for candidate in outer_claim["certificate_candidates"]
            if candidate["certificate_id"] == target_id
        ]
        self.assertTrue(target_candidates)
        self.assertTrue(any(
            "subject_common_name_in_text" in candidate["match_basis"]
            or "sha256_fingerprint_in_text" in candidate["match_basis"]
            for candidate in target_candidates
        ))
        self.assertEqual(
            outer_claim["verification"]["parent_cms_signature"]["status"], "verified"
        )

        broken_claim = next(
            claim for claim in report["claims"] if claim["oid"] == BROKEN_USAGE_OID
        )
        self.assertEqual(broken_claim["claim_type"], "cms_signed_attribute")
        self.assertEqual(broken_claim["verification"]["status"], "failed")
        self.assertEqual(
            broken_claim["verification"]["verification_errors"][0]["reason"],
            "signature_mismatch",
        )
        self.assertIn(broken_claim, report["unverified_claims"])

        profile = next(
            profile for profile in report["usage_profiles"]
            if profile["certificate_id"] == target_id
        )
        descriptions_by_oid = {
            description["oid"]: description
            for description in profile["usage_descriptions"]
        }
        self.assertEqual(
            set(descriptions_by_oid),
            {CERT_USAGE_OID, OUTER_NOTE_OID, BROKEN_USAGE_OID},
        )
        self.assertTrue(descriptions_by_oid[CERT_USAGE_OID]["reviewable_as_certificate_use"])
        self.assertFalse(descriptions_by_oid[OUTER_NOTE_OID]["reviewable_as_certificate_use"])
        self.assertFalse(descriptions_by_oid[BROKEN_USAGE_OID]["reviewable_as_certificate_use"])
        self.assertEqual(
            profile["source_comparison"]["conclusion_code"],
            "ISSUED_CERTIFICATE_USE_VERIFIED_OUTER_LAYER_SEPARATED",
        )
        outer_contrast = next(
            contrast for contrast in profile["contrasts"]
            if contrast["outer_description_id"] == outer_claim["claim_id"]
        )
        self.assertIn("unsigned", outer_contrast["finding"])

        certificate_json = json.dumps(certificate_claim["decoded"], ensure_ascii=False)
        outer_json = json.dumps(outer_claim["decoded"], ensure_ascii=False)
        self.assertNotIn(OUTER_USAGE_TEXT, certificate_json)
        self.assertNotIn(CERT_USAGE_TEXT, outer_json)

        rendered_json = render_json(report)
        json.loads(rendered_json)
        markdown = render_markdown(report)
        self.assertIn(CERT_USAGE_TEXT, markdown)
        self.assertIn(OUTER_USAGE_TEXT, markdown)
        self.assertIn(
            "ISSUED_CERTIFICATE_USE_VERIFIED_OUTER_LAYER_SEPARATED", markdown
        )

        json_output = os.path.join(self.package_dir, "report.json")
        self.assertEqual(main([self.package_dir, "--format", "json", "--output", json_output]), 0)
        with open(json_output, "r", encoding="utf-8") as handle:
            cli_report = json.load(handle)
        self.assertEqual(cli_report["schema"], SCHEMA)

        markdown_output = os.path.join(self.package_dir, "report.md")
        self.assertEqual(
            main([self.package_dir, "--format", "markdown", "--output", markdown_output]), 0
        )
        with open(markdown_output, "r", encoding="utf-8") as handle:
            markdown_file = handle.read()
        self.assertIn(CERT_USAGE_TEXT, markdown_file)
        self.assertIn(OUTER_USAGE_TEXT, markdown_file)

    def test_zip_package_preserves_layer_attribution(self):
        zip_base = os.path.join(self.temp_directory.name, "cert-package-zip")
        zip_path = shutil.make_archive(
            zip_base, "zip", root_dir=self.temp_directory.name, base_dir="cert-package"
        )
        report = analyze_path(zip_path)
        self.assertEqual(report["parse_errors"], [])
        self.assertEqual(report["summary"]["certificate_count"], 3)
        self.assertEqual(report["summary"]["cms_message_count"], 2)
        self.assertTrue(all(source["container"] == "zip" for source in report["sources"]))
        target = next(
            certificate for certificate in report["certificates"]
            if certificate["fingerprint_sha256"] == self.scenario["target_fingerprint"]
        )
        profile = next(
            profile for profile in report["usage_profiles"]
            if profile["certificate_id"] == target["certificate_id"]
        )
        self.assertEqual(
            profile["source_comparison"]["conclusion_code"],
            "ISSUED_CERTIFICATE_USE_VERIFIED_OUTER_LAYER_SEPARATED",
        )

    def test_real_cms_fixture_verifies_signed_attributes(self):
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        report = analyze_path(os.path.join(fixtures_dir, "cms-signed.der"))
        self.assertEqual(report["parse_errors"], [])
        message = report["cms_messages"][0]
        verification = message["signer_infos"][0]["verification"]
        self.assertEqual(verification["status"], "verified")
        self.assertTrue(verification["message_digest_match"])
        self.assertTrue(verification["content_type_match"])
        self.assertIsNotNone(verification["verified_by_certificate_id"])
        oids = [claim["oid"] for claim in report["claims"]]
        self.assertIn("1.2.840.113549.1.9.3", oids)
        self.assertIn("1.2.840.113549.1.9.4", oids)

    def test_real_certificate_policy_text_is_retained_as_unverified_without_issuer(self):
        fixtures_dir = os.path.join(os.path.dirname(__file__), "fixtures")
        report = analyze_path(os.path.join(fixtures_dir, "admin.ch.crt"))
        policy_claim = next(
            claim for claim in report["claims"]
            if claim["oid"] == "2.5.29.32" and claim.get("purpose")
        )
        self.assertIn("SSL web server authentication", policy_claim["purpose"]["description"])
        self.assertEqual(policy_claim["verification"]["status"], "unverified")
        self.assertIn(policy_claim, report["unverified_claims"])

    def test_invalid_bytes_are_reported_without_raising(self):
        report = analyze_bytes(b"not an ASN.1 certificate or CMS package", source_path="bad.bin")
        self.assertTrue(report["parse_errors"])
        self.assertEqual(report["certificates"], [])
        self.assertEqual(report["cms_messages"], [])


if __name__ == "__main__":
    unittest.main()

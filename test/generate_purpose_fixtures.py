#!/usr/bin/env python3
"""Generate synthetic local X.509 fixtures for the certificate-purpose tests.

PKI story
---------

Same Institution operates a local root CA (SameOrg Purpose Root CA) that issues two
end-entity certificates for distinct admission purposes. The purpose-swap pair shares one
signing key and one subject:

* doc-purpose.pem carries the custom document-receipt purpose OID plus code signing.
* device-purpose.pem carries the custom device-registration purpose OID plus client auth.

With one shared key, a signature over identical message bytes is cryptographically identical
under either certificate; only the purpose extension (and the certificate block) changes.

A retired SameOrg Legacy Root CA issues legacy-doc.pem, an old document-receipt certificate
that has no ExtendedKeyUsage extension at all (the old chain predates purpose claims).

All material is generated locally with cryptography. The committed PEM files are synthetic
test fixtures and contain no real organization material.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_DIR = Path(__file__).resolve().parent
DEFAULT_FIXTURE_DIR = TEST_DIR / "purpose_fixtures"

sys.path.insert(0, str(REPO_ROOT))

from signxml.purpose import (  # noqa: E402
    DEVICE_REGISTRATION_OID,
    DOCUMENT_RECEIPT_OID,
    STANDARD_CLIENT_AUTH_OID,
    STANDARD_CODE_SIGNING_OID,
    load_certificate,
)

KEY_SIZE = 2048
VALID_DAYS = 3650
ORG_NAME = "Same Institution Local Fixture"

PURPOSE_CA_CN = "SameOrg Purpose Root CA (local test)"
LEGACY_CA_CN = "SameOrg Legacy Root CA (retired local test)"
SWAP_SIGNER_CN = "purpose-swap-signer"
LEGACY_DOC_CN = "legacy-document-receipt-signer"


@dataclass(frozen=True)
class FixturePaths:
    """Paths of the generated fixture material inside a fixture directory."""

    root: Path
    purpose_ca_key: Path
    purpose_ca_cert: Path
    legacy_ca_key: Path
    legacy_ca_cert: Path
    shared_signer_key: Path
    doc_purpose_cert: Path
    device_purpose_cert: Path
    legacy_doc_key: Path
    legacy_doc_cert: Path
    trust_bundle: Path
    manifest: Path

    @classmethod
    def for_directory(cls, directory: Path) -> "FixturePaths":
        return cls(
            root=directory,
            purpose_ca_key=directory / "purpose-ca.key.pem",
            purpose_ca_cert=directory / "purpose-ca.pem",
            legacy_ca_key=directory / "legacy-ca.key.pem",
            legacy_ca_cert=directory / "legacy-ca.pem",
            shared_signer_key=directory / "shared-signer.key.pem",
            doc_purpose_cert=directory / "doc-purpose.pem",
            device_purpose_cert=directory / "device-purpose.pem",
            legacy_doc_key=directory / "legacy-doc.key.pem",
            legacy_doc_cert=directory / "legacy-doc.pem",
            trust_bundle=directory / "trust-bundle.pem",
            manifest=directory / "fixture-manifest.json",
        )

    def expected_files(self) -> list[Path]:
        return [
            self.purpose_ca_key,
            self.purpose_ca_cert,
            self.legacy_ca_key,
            self.legacy_ca_cert,
            self.shared_signer_key,
            self.doc_purpose_cert,
            self.device_purpose_cert,
            self.legacy_doc_key,
            self.legacy_doc_cert,
            self.trust_bundle,
            self.manifest,
        ]


def _generate_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)


def _write_private_key(path: Path, key: rsa.RSAPrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)


def _write_certificate(path: Path, certificate: x509.Certificate) -> None:
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def _distinguished_name(common_name: str, *, organizational_unit: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG_NAME),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _build_ca(*, common_name: str, key: rsa.RSAPrivateKey, now: datetime) -> x509.Certificate:
    subject = _distinguished_name(common_name, organizational_unit="Local Certificate Authority")
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    return builder.sign(private_key=key, algorithm=hashes.SHA256())


def _build_leaf(
    *,
    common_name: str,
    key: rsa.RSAPrivateKey,
    issuer_certificate: x509.Certificate,
    issuer_key: rsa.RSAPrivateKey,
    now: datetime,
    extended_key_usage_oids: list[str] | None,
) -> x509.Certificate:
    subject = _distinguished_name(common_name, organizational_unit="Admission Purpose Fixture")
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_certificate.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if extended_key_usage_oids is not None:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ObjectIdentifier(oid) for oid in extended_key_usage_oids]),
            critical=False,
        )
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _manifest_entry(path: Path, fixture_dir: Path) -> dict[str, Any]:
    loaded = load_certificate(path)
    summary = loaded.to_dict()
    summary["file"] = path.name
    summary["relative_path"] = str(path.relative_to(fixture_dir))
    summary["source"] = summary["relative_path"]
    return summary


def generate_fixtures(output_dir: str | Path = DEFAULT_FIXTURE_DIR, *, now: datetime | None = None) -> FixturePaths:
    """Generate the full local PKI into output_dir and return its paths."""
    fixture_dir = Path(output_dir)
    fixture_dir.mkdir(parents=True, exist_ok=True)
    moment = now or datetime.now(timezone.utc)
    paths = FixturePaths.for_directory(fixture_dir)

    purpose_ca_key = _generate_rsa_key()
    purpose_ca_cert = _build_ca(common_name=PURPOSE_CA_CN, key=purpose_ca_key, now=moment)
    legacy_ca_key = _generate_rsa_key()
    legacy_ca_cert = _build_ca(common_name=LEGACY_CA_CN, key=legacy_ca_key, now=moment)

    shared_signer_key = _generate_rsa_key()
    doc_cert = _build_leaf(
        common_name=SWAP_SIGNER_CN,
        key=shared_signer_key,
        issuer_certificate=purpose_ca_cert,
        issuer_key=purpose_ca_key,
        now=moment,
        extended_key_usage_oids=[DOCUMENT_RECEIPT_OID, STANDARD_CODE_SIGNING_OID],
    )
    device_cert = _build_leaf(
        common_name=SWAP_SIGNER_CN,
        key=shared_signer_key,
        issuer_certificate=purpose_ca_cert,
        issuer_key=purpose_ca_key,
        now=moment,
        extended_key_usage_oids=[DEVICE_REGISTRATION_OID, STANDARD_CLIENT_AUTH_OID],
    )

    legacy_doc_key = _generate_rsa_key()
    legacy_doc_cert = _build_leaf(
        common_name=LEGACY_DOC_CN,
        key=legacy_doc_key,
        issuer_certificate=legacy_ca_cert,
        issuer_key=legacy_ca_key,
        now=moment,
        extended_key_usage_oids=None,
    )

    _write_private_key(paths.purpose_ca_key, purpose_ca_key)
    _write_certificate(paths.purpose_ca_cert, purpose_ca_cert)
    _write_private_key(paths.legacy_ca_key, legacy_ca_key)
    _write_certificate(paths.legacy_ca_cert, legacy_ca_cert)
    _write_private_key(paths.shared_signer_key, shared_signer_key)
    _write_certificate(paths.doc_purpose_cert, doc_cert)
    _write_certificate(paths.device_purpose_cert, device_cert)
    _write_private_key(paths.legacy_doc_key, legacy_doc_key)
    _write_certificate(paths.legacy_doc_cert, legacy_doc_cert)
    paths.trust_bundle.write_bytes(paths.purpose_ca_cert.read_bytes() + paths.legacy_ca_cert.read_bytes())

    manifest = {
        "schema": "signxml.purpose-fixture-manifest/v1",
        "generated_at_utc": moment.isoformat(),
        "key_algorithm": f"rsa-{KEY_SIZE}",
        "validity_days": VALID_DAYS,
        "oid_legend": {
            "document_receipt_custom": DOCUMENT_RECEIPT_OID,
            "device_registration_custom": DEVICE_REGISTRATION_OID,
            "code_signing_standard": STANDARD_CODE_SIGNING_OID,
            "client_auth_standard": STANDARD_CLIENT_AUTH_OID,
        },
        "certificates": [
            _manifest_entry(paths.purpose_ca_cert, fixture_dir),
            _manifest_entry(paths.legacy_ca_cert, fixture_dir),
            _manifest_entry(paths.doc_purpose_cert, fixture_dir),
            _manifest_entry(paths.device_purpose_cert, fixture_dir),
            _manifest_entry(paths.legacy_doc_cert, fixture_dir),
        ],
    }
    paths.manifest.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return paths


def ensure_fixtures(fixture_dir: str | Path = DEFAULT_FIXTURE_DIR) -> FixturePaths:
    """Return existing fixtures, generating them only when the set is incomplete."""
    paths = FixturePaths.for_directory(Path(fixture_dir))
    if all(path.exists() for path in paths.expected_files()):
        return paths
    return generate_fixtures(paths.root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_FIXTURE_DIR, help="fixture directory")
    parser.add_argument("--force", action="store_true", help="regenerate even if fixtures exist")
    args = parser.parse_args(argv)
    if args.force:
        paths = generate_fixtures(args.output)
    else:
        paths = ensure_fixtures(args.output)
    print(f"Fixture directory: {paths.root}")
    for cert_path in (
        paths.purpose_ca_cert,
        paths.legacy_ca_cert,
        paths.doc_purpose_cert,
        paths.device_purpose_cert,
        paths.legacy_doc_cert,
    ):
        loaded = load_certificate(cert_path)
        print(
            f"  {cert_path.name}: {loaded.sha256_fingerprint[:16]}..."
            f" purposes={sorted(p.value for p in loaded.purposes)}"
        )
    print(f"Trust bundle: {paths.trust_bundle}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

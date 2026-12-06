# -*- coding: utf-8 -*-
"""Build the offline two-path material-archive demonstration PKI.

The same terminal certificate is signed by one shared intermediate key.  That
key is represented by two distinct intermediate certificates:

1. A bridge candidate issued by Archive Root A.  Its PolicyMappings explicitly
   maps the A archive OID to the partner B archive OID carried by the leaf.
2. A local-office candidate issued by Internal Office Root.  It carries the
   local-only office policy and has no mapping to the archive OID, even though
   the ordinary Chinese policy label is the same.

Running this script writes PEM certificates, approval JSON, and an audit report
under the output directory.  It is also used by the unit tests.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import policy_archive_audit as pa
from asn1crypto import x509 as asn1_x509

OID_ARCHIVE_A = "1.3.6.1.4.1.99999.140.56.1"
OID_ARCHIVE_B = "1.3.6.1.4.1.99999.140.56.2"
OID_OFFICE_LOCAL = "1.3.6.1.4.1.99999.140.56.9"
OID_ARCHIVE_EKU = "1.3.6.1.4.1.99999.140.56.10"

VALIDATION_TIME = datetime(2026, 12, 7, 10, 30, tzinfo=timezone.utc)
NOT_BEFORE = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 12, 31, 23, 59, tzinfo=timezone.utc)


def make_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_name(common_name: str, organization: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def build_certificate(
    subject_name: x509.Name,
    issuer_name: x509.Name,
    subject_key: rsa.RSAPrivateKey,
    issuer_key: rsa.RSAPrivateKey,
    serial_number: int,
    extensions: List[Tuple[Any, bool]],
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject_name)
        .issuer_name(issuer_name)
        .public_key(subject_key.public_key())
        .serial_number(serial_number)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
    )
    for extension_value, critical in extensions:
        builder = builder.add_extension(extension_value, critical=critical)
    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def certificate_fingerprint(certificate: x509.Certificate) -> str:
    return hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).hexdigest()


def build_policy_mappings_extension(pairs):
    mappings = []
    for issuer_oid, subject_oid in pairs:
        mapping = asn1_x509.PolicyMapping()
        mapping["issuer_domain_policy"] = asn1_x509.PolicyIdentifier(issuer_oid)
        mapping["subject_domain_policy"] = asn1_x509.PolicyIdentifier(subject_oid)
        mappings.append(mapping)
    der_value = asn1_x509.PolicyMappings(mappings).dump()
    return x509.UnrecognizedExtension(x509.ObjectIdentifier(pa.OID_POLICY_MAPPINGS), der_value)


def write_pem(path: Path, certificate: x509.Certificate) -> None:
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def key_usage_for_ca() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def key_usage_for_leaf() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=True,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def build_demo_workspace(output_dir: str | os.PathLike[str]) -> Dict[str, Any]:
    output = Path(output_dir).expanduser()
    output.mkdir(parents=True, exist_ok=True)

    root_a_key = make_rsa_key()
    internal_root_key = make_rsa_key()
    shared_ca_key = make_rsa_key()
    leaf_key = make_rsa_key()

    root_a_name = make_name("Archive Authority A", "机构A材料归档信任域")
    internal_root_name = make_name("Internal Office Root", "内部办公策略域")
    shared_ca_name = make_name("Shared Archive Intermediary", "材料归档桥接候选CA")
    leaf_name = make_name("material-archive-terminal.example", "材料归档终端")

    oid_a = x509.ObjectIdentifier(OID_ARCHIVE_A)
    oid_b = x509.ObjectIdentifier(OID_ARCHIVE_B)
    oid_office = x509.ObjectIdentifier(OID_OFFICE_LOCAL)
    oid_archive_eku = x509.ObjectIdentifier(OID_ARCHIVE_EKU)

    root_a_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(root_a_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_a_key.public_key()),
            False,
        ),
        (
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        policy_identifier=oid_a,
                        policy_qualifiers=["https://archive-a.example/policy"],
                    )
                ]
            ),
            False,
        ),
    ]
    root_a = build_certificate(
        root_a_name,
        root_a_name,
        root_a_key,
        root_a_key,
        1001,
        root_a_extensions,
    )

    internal_root_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(internal_root_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(internal_root_key.public_key()),
            False,
        ),
        (
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        policy_identifier=oid_office,
                        policy_qualifiers=[
                            x509.UserNotice(
                                None,
                                "内部办公策略（仅本地适用）",
                            )
                        ],
                    )
                ]
            ),
            False,
        ),
        (
            x509.PolicyConstraints(
                require_explicit_policy=0,
                inhibit_policy_mapping=0,
            ),
            True,
        ),
    ]
    internal_root = build_certificate(
        internal_root_name,
        internal_root_name,
        internal_root_key,
        internal_root_key,
        1002,
        internal_root_extensions,
    )

    bridge_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(shared_ca_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_a_key.public_key()),
            False,
        ),
        (key_usage_for_ca(), True),
        (
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        policy_identifier=oid_a,
                        policy_qualifiers=["https://archive-a.example/bridge-policy"],
                    )
                ]
            ),
            False,
        ),
        (
            build_policy_mappings_extension([(OID_ARCHIVE_A, OID_ARCHIVE_B)]),
            False,
        ),
    ]
    bridge_candidate = build_certificate(
        shared_ca_name,
        root_a_name,
        shared_ca_key,
        root_a_key,
        2001,
        bridge_extensions,
    )

    local_candidate_extensions = [
        (x509.BasicConstraints(ca=True, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(shared_ca_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(internal_root_key.public_key()),
            False,
        ),
        (key_usage_for_ca(), True),
        (
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        policy_identifier=oid_office,
                        policy_qualifiers=[
                            "https://office-local.example/policy",
                            x509.UserNotice(
                                None,
                                "材料归档政策",
                            ),
                        ],
                    )
                ]
            ),
            False,
        ),
    ]
    local_candidate = build_certificate(
        shared_ca_name,
        internal_root_name,
        shared_ca_key,
        internal_root_key,
        2002,
        local_candidate_extensions,
    )

    leaf_extensions = [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
            False,
        ),
        (
            x509.AuthorityKeyIdentifier.from_issuer_public_key(shared_ca_key.public_key()),
            False,
        ),
        (key_usage_for_leaf(), True),
        (x509.ExtendedKeyUsage([oid_archive_eku]), False),
        (
            x509.CertificatePolicies(
                [
                    x509.PolicyInformation(
                        policy_identifier=oid_b,
                        policy_qualifiers=["https://partner-b.example/archive-policy"],
                    ),
                    x509.PolicyInformation(
                        policy_identifier=oid_office,
                        policy_qualifiers=[
                            x509.UserNotice(
                                None,
                                "材料归档政策",
                            )
                        ],
                    ),
                ]
            ),
            False,
        ),
    ]
    leaf = build_certificate(
        leaf_name,
        shared_ca_name,
        leaf_key,
        shared_ca_key,
        3001,
        leaf_extensions,
    )

    certificates = {
        "root_a.pem": root_a,
        "internal_office_root.pem": internal_root,
        "bridge_archive_candidate.pem": bridge_candidate,
        "local_office_candidate.pem": local_candidate,
        "material_archive_leaf.pem": leaf,
    }
    for filename, certificate in certificates.items():
        write_pem(output / filename, certificate)

    approval = {
        "usage": "material_archive",
        "required_policy_oids": [OID_ARCHIVE_A],
        "policy_labels": {
            OID_ARCHIVE_A: "材料归档政策",
            OID_OFFICE_LOCAL: "材料归档政策",
        },
        "leaf_fingerprint": certificate_fingerprint(leaf),
        "trust_anchor_fingerprints": [
            certificate_fingerprint(root_a),
            certificate_fingerprint(internal_root),
        ],
        "validation_time": VALIDATION_TIME.isoformat().replace("+00:00", "Z"),
        "verify_signatures": True,
        "required_key_usage": ["digital_signature"],
        "required_extended_key_usage": [OID_ARCHIVE_EKU],
        "max_path_depth": 8,
    }
    (output / "approval.json").write_text(
        json.dumps(approval, ensure_ascii=False, indent=2) + chr(10),
        encoding="utf-8",
    )

    request = pa.ApprovalRequest.from_dict(approval)
    report = pa.audit_files([str(output)], request)
    report_data = report.to_dict()
    (output / "audit-report.json").write_text(
        json.dumps(report_data, ensure_ascii=False, indent=2) + chr(10),
        encoding="utf-8",
    )
    (output / "audit-report.md").write_text(pa.render_markdown(report), encoding="utf-8")

    return {
        "output_dir": output,
        "approval": approval,
        "report": report,
        "report_data": report_data,
        "oids": {
            "archive_a": OID_ARCHIVE_A,
            "archive_b": OID_ARCHIVE_B,
            "office_local": OID_OFFICE_LOCAL,
            "archive_eku": OID_ARCHIVE_EKU,
        },
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_output = Path(os.environ.get("TMPDIR", "/tmp")) / "policy-archive-demo"
    parser.add_argument("--output", default=str(default_output))
    args = parser.parse_args(argv)

    workspace = build_demo_workspace(args.output)
    report_data = workspace["report_data"]
    paths = report_data["paths"]
    eligible = [path for path in paths if path["eligible"]]
    rejected = [path for path in paths if path["decision"] == "rejected"]

    assert report_data["decision"] == "approved", report_data["decision"]
    assert len(paths) == 2, len(paths)
    assert len(eligible) == 1, [path["path_id"] for path in eligible]
    assert len(rejected) == 1, [path["path_id"] for path in rejected]

    eligible_path = eligible[0]
    assert any(
        match["target_policy_oid"] == workspace["oids"]["archive_a"]
        and match["basis_type"] == "explicit_policy_mapping"
        for match in eligible_path["policy_matches"]
    )
    rejected_codes = {blocker["code"] for blocker in rejected[0]["blockers"]}
    assert "policy_name_equality_without_mapping" in rejected_codes
    assert "required_policy_not_reached" in rejected_codes

    summary = {
        "output_dir": str(workspace["output_dir"]),
        "decision": report_data["decision"],
        "selected_path_id": report_data["selected_path_id"],
        "path_count": len(paths),
        "eligible_path_ids": [path["path_id"] for path in eligible],
        "rejected_path_ids": [path["path_id"] for path in rejected],
        "rejected_blocker_codes": sorted(rejected_codes),
        "files": sorted(path.name for path in workspace["output_dir"].iterdir()),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

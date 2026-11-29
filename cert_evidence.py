# coding: utf-8

"""
Offline X.509 evidence checks for signed business receipts.

This module intentionally does not fetch AIA, OCSP or CRL data. It answers
only what the supplied certificate bytes can prove: validity at the receipt
time, permitted key usage, permitted extended key usage, signer identity and
the supplied issuer chain.

Time is evaluated at the receipt's signing time, not at the time this command
runs. A certificate that has expired since then is not rejected solely because
it is expired now.
"""

from __future__ import print_function, unicode_literals

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import pem, x509
import hashlib

try:
    from cryptography import x509 as crypto_x509
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
    HAVE_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover - the parser checks still work
    HAVE_CRYPTOGRAPHY = False


PASS = "PASS"
FAIL = "FAIL"
WARN = "WARN"
UNKNOWN = "UNKNOWN"
SKIP = "SKIP"


def _load_der(path):
    data = Path(path).read_bytes()
    if pem.detect(data):
        object_type, _, data = pem.unarmor(data)
        if object_type not in ("CERTIFICATE", "X509 CERTIFICATE"):
            raise ValueError("not a certificate PEM block: %s" % object_type)
    return data


def load_certificate(path):
    der = _load_der(path)
    return der, x509.Certificate.load(der)


def _iso(value):
    return value.isoformat().replace("+00:00", "Z")


def _dn_text(name):
    return name.human_friendly


def _policy_notices(cert):
    notices = []
    value = cert.certificate_policies_value
    if not value:
        return notices
    for policy in value:
        for qualifier in policy["policy_qualifiers"] or []:
            if qualifier["policy_qualifier_id"].native != "user_notice":
                continue
            notice = qualifier["qualifier"]
            if notice is None:
                continue
            text = notice["explicit_text"].native
            if text:
                notices.append(text)
    return notices


def describe_certificate(path, root=None):
    if root is not None and not Path(path).is_absolute():
        path = Path(root) / path
    der, cert = load_certificate(path)
    tbs = cert["tbs_certificate"]
    basic = cert.basic_constraints_value
    return {
        "path": str(path),
        "sha256": hashlib.sha256(der).hexdigest(),
        "sha1": hashlib.sha1(der).hexdigest(),
        "public_key_sha256": hashlib.sha256(cert.public_key.dump()).hexdigest(),
        "subject": _dn_text(cert.subject),
        "issuer": _dn_text(cert.issuer),
        "serial_number": str(cert.serial_number),
        "not_before": _iso(cert.not_valid_before),
        "not_after": _iso(cert.not_valid_after),
        "signature_algorithm": tbs["signature"]["algorithm"].native,
        "key_usage": sorted(cert.key_usage_value.native) if cert.key_usage_value else None,
        "extended_key_usage": list(cert.extended_key_usage_value.native) if cert.extended_key_usage_value else None,
        "basic_constraints": basic.native if basic else None,
        "subject_alt_name": cert.subject_alt_name_value.native if cert.subject_alt_name_value else None,
        "subject_key_identifier": cert.key_identifier.hex() if cert.key_identifier else None,
        "authority_key_identifier": cert.authority_key_identifier.hex() if cert.authority_key_identifier else None,
        "policy_notices": _policy_notices(cert),
    }


def _parse_time(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _check_time(cert, receipt_time):
    before = cert.not_valid_before.astimezone(timezone.utc)
    after = cert.not_valid_after.astimezone(timezone.utc)
    if receipt_time < before:
        return FAIL, "receipt time is before notBefore (%s)" % _iso(before)
    if receipt_time > after:
        return FAIL, "receipt time is after notAfter (%s)" % _iso(after)
    return PASS, "receipt time falls inside [%s, %s]" % (_iso(before), _iso(after))


def _check_key_usage(cert, required):
    required = list(required or [])
    if not required:
        return SKIP, "no key usage requirement supplied"
    present = cert.key_usage_value.native if cert.key_usage_value else None
    if present is None:
        return WARN, "keyUsage extension absent; RFC 5280 treats it as unrestricted (no explicit authorization)"
    missing = sorted(set(required) - set(present))
    if missing:
        return FAIL, "missing required key usage: %s; certificate has: %s" % (
            ", ".join(missing), ", ".join(sorted(present)))
    return PASS, "contains required key usage: %s" % ", ".join(sorted(set(required)))


def _check_extended_key_usage(cert, required):
    required = list(required or [])
    if not required:
        return SKIP, "no extended key usage requirement supplied"
    present = list(cert.extended_key_usage_value.native) if cert.extended_key_usage_value else None
    if present is None:
        return WARN, "extendedKeyUsage extension absent; no explicit purpose restriction is asserted, so this is not positive authorization"
    if "any_extended_key_usage" in present:
        return PASS, "anyExtendedKeyUsage is present"
    missing = sorted(set(required) - set(present))
    if missing:
        return FAIL, "missing required extended key usage: %s; certificate has: %s" % (
            ", ".join(missing), ", ".join(present))
    return PASS, "contains required extended key usage: %s" % ", ".join(sorted(set(required)))


def _check_role(cert):
    basic = cert.basic_constraints_value
    if basic is not None and basic["ca"].native:
        return FAIL, "certificate is a CA certificate; it is an issuer, not an end-entity receipt signer"
    return PASS, "certificate is not marked as a CA"


def _dns_names(cert):
    names = []
    value = cert.subject_alt_name_value
    if value:
        for name in value:
            if name.name == "dns_name":
                names.append(name.chosen.native)
    common_name = cert.subject.native.get("common_name")
    if common_name and common_name not in names:
        names.append(common_name)
    return names


def _check_identity(cert, confirmed):
    confirmed = confirmed or {}
    reasons = []
    ok = True

    pinned = confirmed.get("sha256_fingerprint")
    if pinned:
        actual = hashlib.sha256(cert.dump()).hexdigest()
        if pinned.lower() != actual.lower():
            ok = False
            reasons.append("SHA-256 fingerprint does not match caller record")
        else:
            reasons.append("SHA-256 fingerprint matches caller record")

    expected_dns = confirmed.get("dns_names") or []
    if expected_dns:
        actual_dns = _dns_names(cert)
        missing = sorted(set(expected_dns) - set(actual_dns))
        if missing:
            ok = False
            reasons.append("confirmed DNS identity not present in certificate: %s" % ", ".join(missing))
        else:
            reasons.append("confirmed DNS identity present: %s" % ", ".join(expected_dns))

    expected_org = confirmed.get("organization")
    if expected_org:
        subject = cert.subject.native
        actual_org = subject.get("organization_name")
        if expected_org != actual_org:
            ok = False
            reasons.append("confirmed organization %r does not match certificate %r" % (expected_org, actual_org))
        else:
            reasons.append("confirmed organization matches: %s" % expected_org)

    if not reasons:
        return SKIP, "no caller-confirmed identity fields supplied"
    return (PASS if ok else FAIL), "; ".join(reasons)


def _verify_with_cryptography(child_der, issuer_der):
    if not HAVE_CRYPTOGRAPHY:
        raise RuntimeError("cryptography is not installed")
    child = crypto_x509.load_der_x509_certificate(child_der)
    issuer = crypto_x509.load_der_x509_certificate(issuer_der)
    public_key = issuer.public_key()
    hash_algorithm = child.signature_hash_algorithm
    parameters = child.signature_algorithm_parameters

    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(child.signature, child.tbs_certificate_bytes, parameters, hash_algorithm)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(child.signature, child.tbs_certificate_bytes, parameters, hash_algorithm)
    elif isinstance(public_key, dsa.DSAPublicKey):
        public_key.verify(child.signature, child.tbs_certificate_bytes, parameters, hash_algorithm)
    else:
        public_key.verify(child.signature, child.tbs_certificate_bytes)


def _check_chain(leaf_path, chain_paths, root, trust_anchor_sha256):
    all_paths = [leaf_path] + list(chain_paths or [])
    details = []
    okay = True

    if len(all_paths) < 2:
        return UNKNOWN, "no issuer chain supplied; offline chain verification is impossible", details

    loaded = []
    for path in all_paths:
        actual = Path(path)
        if not actual.is_absolute():
            actual = Path(root) / actual
        der, cert = load_certificate(actual)
        loaded.append((str(actual), der, cert))

    for index in range(len(loaded) - 1):
        child_path, child_der, child = loaded[index]
        issuer_path, issuer_der, issuer = loaded[index + 1]
        step = {"child": child_path, "issuer": issuer_path}
        if child.issuer.dump() != issuer.subject.dump():
            okay = False
            step["name_link"] = "FAIL: issuer name does not match issuer subject"
        else:
            step["name_link"] = "PASS"

        issuer_ski = issuer.key_identifier
        if child.authority_key_identifier and issuer_ski:
            step["authority_key_identifier"] = (
                "PASS" if child.authority_key_identifier == issuer_ski else "FAIL"
            )
            if child.authority_key_identifier != issuer_ski:
                okay = False
        elif child.authority_key_identifier:
            step["authority_key_identifier"] = "UNKNOWN: issuer has no subjectKeyIdentifier"
        else:
            step["authority_key_identifier"] = "SKIP: child has no authorityKeyIdentifier"

        try:
            _verify_with_cryptography(child_der, issuer_der)
            step["signature"] = "PASS"
        except Exception as exc:
            okay = False
            step["signature"] = "FAIL: %s" % exc
        details.append(step)

    anchor_path, anchor_der, _ = loaded[-1]
    if trust_anchor_sha256:
        actual_anchor = hashlib.sha256(anchor_der).hexdigest()
        if actual_anchor.lower() == trust_anchor_sha256.lower():
            details.append({"trust_anchor": anchor_path, "pin": "PASS"})
        else:
            okay = False
            details.append({"trust_anchor": anchor_path, "pin": "FAIL: fingerprint does not match pinned anchor"})
    else:
        details.append({"trust_anchor": anchor_path, "pin": "UNPINNED: signatures checked, trust not anchored"})

    if not HAVE_CRYPTOGRAPHY:
        return UNKNOWN, "chain structurally parsed, but cryptography is unavailable for signature verification", details
    if not okay:
        return FAIL, "one or more chain checks failed", details
    if trust_anchor_sha256:
        return PASS, "signatures, issuer links and pinned trust anchor verified offline", details
    return WARN, "signatures and issuer links verified, but no trust anchor was pinned", details


def evaluate_case(case, root="."):
    receipt = case["receipt"]
    cert_path = receipt["certificate"]
    actual_cert_path = Path(cert_path)
    if not actual_cert_path.is_absolute():
        actual_cert_path = Path(root) / actual_cert_path
    _, cert = load_certificate(actual_cert_path)
    receipt_time = _parse_time(receipt["signed_at"])

    checks = {}
    checks["time"] = _check_time(cert, receipt_time)
    checks["role"] = _check_role(cert)
    checks["key_usage"] = _check_key_usage(cert, receipt.get("required_key_usage"))
    checks["extended_key_usage"] = _check_extended_key_usage(cert, receipt.get("required_extended_key_usage"))
    checks["identity"] = _check_identity(cert, receipt.get("confirmed_signer"))
    checks["chain"] = _check_chain(
        actual_cert_path,
        receipt.get("issuer_chain"),
        root,
        receipt.get("trust_anchor_sha256"),
    )

    now = datetime.now(timezone.utc)
    checks["current_validity"] = (
        PASS if cert.not_valid_before <= now <= cert.not_valid_after else WARN,
        "currently %s; this is informational and is not used in the historical decision" % (
            "valid" if cert.not_valid_before <= now <= cert.not_valid_after else "expired"),
    )
    checks["revocation"] = (UNKNOWN, "offline run: AIA/OCSP/CRL were not fetched")
    checks["receipt_signature"] = (UNKNOWN, "synthetic receipt: no receipt signature bytes are asserted")

    blocking = []
    for name in ("time", "role", "key_usage", "extended_key_usage", "identity", "chain"):
        status, detail = checks[name][:2]
        if status == FAIL:
            blocking.append("%s: %s" % (name, detail))

    decision = "REJECT" if blocking else "ACCEPT"
    if checks["chain"][0] == UNKNOWN and not blocking:
        decision = "ACCEPT_WITH_UNVERIFIED_CHAIN"

    return {
        "name": case.get("name"),
        "certificate": describe_certificate(actual_cert_path),
        "receipt": receipt,
        "checks": {key: {"status": value[0], "detail": value[1]}
                   for key, value in checks.items()},
        "chain_details": checks["chain"][2] if len(checks["chain"]) > 2 else [],
        "blocking": blocking,
        "decision": decision,
    }


def _print_human(results):
    for result in results:
        print("\n=== %s ===" % result["name"])
        cert = result["certificate"]
        print("certificate: %s" % cert["path"])
        print("subject:     %s" % cert["subject"])
        print("sha256:      %s" % cert["sha256"])
        print("validity:    %s .. %s" % (cert["not_before"], cert["not_after"]))
        print("keyUsage:    %s" % (cert["key_usage"] if cert["key_usage"] is not None else "absent"))
        print("extKeyUsage: %s" % (cert["extended_key_usage"] if cert["extended_key_usage"] is not None else "absent"))
        for notice in cert["policy_notices"]:
            print("policy:      %s" % notice)
        print("receipt at:  %s" % result["receipt"]["signed_at"])
        for name in ("time", "role", "key_usage", "extended_key_usage", "identity", "chain", "current_validity", "revocation", "receipt_signature"):
            check = result["checks"][name]
            print("%-22s %-5s %s" % (name + ":", check["status"], check["detail"]))
        if result["chain_details"]:
            print("chain details:")
            for step in result["chain_details"]:
                print("  %s" % json.dumps(step, ensure_ascii=False, sort_keys=True))
        print("DECISION: %s" % result["decision"])
        for reason in result["blocking"]:
            print("  blocked by %s" % reason)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", help="JSON evidence manifest")
    parser.add_argument("--root", default=".", help="base directory for certificate paths")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--fail-on-reject", action="store_true",
                        help="exit non-zero if any case is rejected (useful in CI)")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    results = [evaluate_case(case, root=args.root) for case in manifest["cases"]]

    if args.json:
        print(json.dumps({"cases": results}, indent=2, ensure_ascii=False, sort_keys=True))
    else:
        _print_human(results)

    if args.fail_on_reject and any(result["decision"] == "REJECT" for result in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

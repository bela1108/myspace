# -*- coding: utf-8 -*-
"""Offline policy-path usage tracking for local material-archive approval.

Read-only audit layer on top of asn1crypto. It extracts X.509 policy
extensions, preserves every candidate chain through supplied intermediates,
and decides whether a path contains an explicit mapping to a requested local
approval policy. Display names never establish policy equivalence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from asn1crypto import pem, x509

SCHEMA_VERSION = "policy-archive-audit/1.0"
ANY_POLICY_OID = "2.5.29.32.0"
OID_CERTIFICATE_POLICIES = "2.5.29.32"
OID_POLICY_MAPPINGS = "2.5.29.33"
OID_POLICY_CONSTRAINTS = "2.5.29.36"
OID_INHIBIT_ANY_POLICY = "2.5.29.54"
OID_KEY_USAGE = "2.5.29.15"
OID_EXTENDED_KEY_USAGE = "2.5.29.37"
OID_BASIC_CONSTRAINTS = "2.5.29.19"

CERTIFICATE_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".cert"}
RECOGNIZED_CRITICAL_EXTENSION_OIDS = {
    OID_KEY_USAGE,
    OID_BASIC_CONSTRAINTS,
    "2.5.29.30",
    "2.5.29.14",
    "2.5.29.17",
    "2.5.29.18",
    "2.5.29.31",
    OID_CERTIFICATE_POLICIES,
    OID_POLICY_MAPPINGS,
    "2.5.29.35",
    OID_POLICY_CONSTRAINTS,
    OID_EXTENDED_KEY_USAGE,
    "2.5.29.46",
    OID_INHIBIT_ANY_POLICY,
    "1.3.6.1.5.5.7.1.1",
    "1.3.6.1.5.5.7.1.11",
    "1.3.6.1.5.5.7.1.24",
    "1.3.6.1.5.5.7.48.1.5",
}


def utc_datetime(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    raise TypeError("unsupported time value: %r" % (value,))


def iso_utc(value: Any) -> Optional[str]:
    normalized = utc_datetime(value)
    if normalized is None:
        return None
    return normalized.isoformat().replace("+00:00", "Z")


def json_safe(value: Any) -> Any:
    if hasattr(value, "native"):
        try:
            value = value.native
        except Exception:
            value = str(value)
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, datetime):
        return iso_utc(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, bytes):
        return {"__bytes_hex__": value.hex()}
    if isinstance(value, dict):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(item) for item in value]
    return str(value)


def oid_dotted(oid_object: Any) -> str:
    return getattr(oid_object, "dotted", None) or str(oid_object)


def oid_label(oid_object: Any) -> Optional[str]:
    native = getattr(oid_object, "native", None)
    dotted = oid_dotted(oid_object)
    if isinstance(native, str) and native != dotted:
        return native
    return None


def asn1_get(obj: Any, field_name: str, default: Any = None) -> Any:
    try:
        return obj[field_name]
    except (KeyError, IndexError, TypeError):
        return default


def extract_certificate_policies(cert: x509.Certificate) -> List[Dict[str, Any]]:
    policies: List[Dict[str, Any]] = []
    extension_value = cert.certificate_policies_value
    if not extension_value:
        return policies
    for policy_information in extension_value:
        policy_identifier = policy_information["policy_identifier"]
        qualifiers: List[Dict[str, Any]] = []
        qualifier_sequence = asn1_get(policy_information, "policy_qualifiers")
        if qualifier_sequence:
            for qualifier_info in qualifier_sequence:
                qualifier_id = qualifier_info["policy_qualifier_id"]
                qualifier_value = qualifier_info["qualifier"]
                qualifiers.append(
                    {
                        "oid": oid_dotted(qualifier_id),
                        "name": oid_label(qualifier_id),
                        "value": json_safe(qualifier_value),
                    }
                )
        policies.append(
            {
                "oid": oid_dotted(policy_identifier),
                "symbolic_name": oid_label(policy_identifier),
                "qualifiers": qualifiers,
            }
        )
    return policies


def extract_policy_mappings(cert: x509.Certificate) -> List[Dict[str, str]]:
    mappings: List[Dict[str, str]] = []
    extension_value = cert.policy_mappings_value
    if not extension_value:
        return mappings
    for mapping in extension_value:
        issuer_policy = mapping["issuer_domain_policy"]
        subject_policy = mapping["subject_domain_policy"]
        mappings.append(
            {
                "issuer_policy_oid": oid_dotted(issuer_policy),
                "issuer_policy_name": oid_label(issuer_policy),
                "subject_policy_oid": oid_dotted(subject_policy),
                "subject_policy_name": oid_label(subject_policy),
            }
        )
    return mappings


def optional_integer(container: Any, field_name: str) -> Optional[int]:
    try:
        field_value = container[field_name]
    except (KeyError, IndexError, TypeError):
        return None
    if field_value is None:
        return None
    native_value = getattr(field_value, "native", field_value)
    if native_value is None:
        return None
    return int(native_value)


def extract_policy_constraints(cert: x509.Certificate) -> Optional[Dict[str, Optional[int]]]:
    constraints = cert.policy_constraints_value
    if constraints is None:
        return None
    result = {
        "require_explicit_policy": optional_integer(constraints, "require_explicit_policy"),
        "inhibit_policy_mapping": optional_integer(constraints, "inhibit_policy_mapping"),
    }
    if all(value is None for value in result.values()):
        return None
    return result


def extract_extensions(cert: x509.Certificate) -> List[Dict[str, Any]]:
    extensions: List[Dict[str, Any]] = []
    extension_sequence = asn1_get(cert["tbs_certificate"], "extensions")
    if not extension_sequence:
        return extensions
    for index, extension in enumerate(extension_sequence):
        extension_id = extension["extn_id"]
        oid = oid_dotted(extension_id)
        native_name = extension_id.native
        try:
            parsed_value = extension["extn_value"].parsed
            extension_value = json_safe(parsed_value)
        except Exception as exc:
            raw_value = extension["extn_value"].native
            extension_value = {
                "parse_error": "%s: %s" % (type(exc).__name__, exc),
                "raw_hex": raw_value.hex() if isinstance(raw_value, bytes) else str(raw_value),
            }
        extensions.append(
            {
                "index": index,
                "oid": oid,
                "name": native_name if isinstance(native_name, str) and native_name != oid else None,
                "critical": bool(extension["critical"].native),
                "value": extension_value,
            }
        )
    return extensions


def extract_extended_key_usage(cert: x509.Certificate) -> List[Dict[str, Optional[str]]]:
    result: List[Dict[str, Optional[str]]] = []
    extension_value = cert.extended_key_usage_value
    if not extension_value:
        return result
    for purpose in extension_value:
        result.append({"oid": oid_dotted(purpose), "name": oid_label(purpose)})
    return result


class CertificateRecord:
    def __init__(self, cert: x509.Certificate, der: bytes, source: str):
        self.cert = cert
        self.der = der
        self.sources = [source]
        digest = hashlib.sha256(der).digest()
        self.fingerprint = digest.hex()
        self.fingerprint_pretty = ":".join("%02X" % byte for byte in digest)
        self.subject_dn = cert.subject.human_friendly
        self.issuer_dn = cert.issuer.human_friendly
        self.subject_der = cert.subject.dump()
        self.issuer_der = cert.issuer.dump()
        self.serial_number = cert.serial_number
        self.not_before = utc_datetime(cert.not_valid_before)
        self.not_after = utc_datetime(cert.not_valid_after)
        self.is_ca = bool(cert.ca)
        self.path_len_constraint = cert.max_path_length
        self.subject_key_identifier = cert.key_identifier.hex() if cert.key_identifier else None
        self.authority_key_identifier = cert.authority_key_identifier.hex() if cert.authority_key_identifier else None
        self.self_signed_status = cert.self_signed
        self.policies = extract_certificate_policies(cert)
        self.mappings = extract_policy_mappings(cert)
        self.constraints = extract_policy_constraints(cert)
        self.inhibit_any_policy = None
        inhibit_value = cert._inhibit_any_policy_value
        if inhibit_value is not None:
            self.inhibit_any_policy = int(inhibit_value.native)
        key_usage_value = cert.key_usage_value
        self.key_usage = sorted(str(item) for item in key_usage_value.native) if key_usage_value is not None else []
        self.extended_key_usage = extract_extended_key_usage(cert)
        self.extensions = extract_extensions(cert)
        self.critical_extensions = sorted(str(name) for name in cert.critical_extensions)
        self.subject_native = json_safe(cert.subject.native)
        self.issuer_native = json_safe(cert.issuer.native)

    def to_summary(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "fingerprint_pretty": self.fingerprint_pretty,
            "source": self.sources[0],
            "sources": list(self.sources),
            "subject_dn": self.subject_dn,
            "issuer_dn": self.issuer_dn,
            "serial_number": self.serial_number,
            "not_before": iso_utc(self.not_before),
            "not_after": iso_utc(self.not_after),
            "is_ca": self.is_ca,
            "path_len_constraint": self.path_len_constraint,
            "subject_key_identifier": self.subject_key_identifier,
            "authority_key_identifier": self.authority_key_identifier,
            "self_signed_status": self.self_signed_status,
            "key_usage": self.key_usage,
            "extended_key_usage": self.extended_key_usage,
            "critical_extensions": self.critical_extensions,
            "policy_oids": [policy["oid"] for policy in self.policies],
            "mapping_count": len(self.mappings),
            "policy_constraints": self.constraints,
            "inhibit_any_policy": self.inhibit_any_policy,
        }

    def to_dict(self) -> Dict[str, Any]:
        result = self.to_summary()
        result.update(
            {
                "subject_native": self.subject_native,
                "issuer_native": self.issuer_native,
                "policies": self.policies,
                "policy_mappings": self.mappings,
                "extensions": self.extensions,
            }
        )
        return result


def parse_certificate_bytes(data: bytes, source: str = "<bytes>") -> List[CertificateRecord]:
    if pem.detect(data):
        certificate_blocks = [
            der_bytes
            for object_name, _headers, der_bytes in pem.unarmor(data, multiple=True)
            if object_name == "CERTIFICATE"
        ]
        if not certificate_blocks:
            raise ValueError("no CERTIFICATE PEM block found in %s" % source)
    else:
        certificate_blocks = [data]
    return [CertificateRecord(x509.Certificate.load(der_bytes), der_bytes, source) for der_bytes in certificate_blocks]


class CertificateStore:
    def __init__(self) -> None:
        self.records: Dict[str, CertificateRecord] = {}
        self.errors: List[Dict[str, str]] = []

    def add(self, record: CertificateRecord) -> CertificateRecord:
        existing = self.records.get(record.fingerprint)
        if existing is not None:
            for source in record.sources:
                if source not in existing.sources:
                    existing.sources.append(source)
            return existing
        self.records[record.fingerprint] = record
        return record

    def get(self, fingerprint: str) -> Optional[CertificateRecord]:
        return self.records.get(fingerprint)

    def issuer_candidates(self, child: CertificateRecord) -> List[CertificateRecord]:
        candidates = [record for record in self.records.values() if record.subject_der == child.issuer_der]

        def sort_key(record: CertificateRecord) -> Tuple[bool, bool, str, str]:
            key_match = False
            if child.authority_key_identifier and record.subject_key_identifier:
                key_match = child.authority_key_identifier == record.subject_key_identifier
            return (not record.is_ca, not key_match, record.subject_dn, record.fingerprint)

        return sorted(candidates, key=sort_key)


def iter_certificate_files(paths: Sequence[str]) -> List[Path]:
    files: List[Path] = []
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if path.is_dir():
            files.extend(
                sorted(
                    child
                    for child in path.rglob("*")
                    if child.is_file() and child.suffix.lower() in CERTIFICATE_SUFFIXES
                )
            )
        elif path.exists():
            files.append(path)
        else:
            raise FileNotFoundError("certificate path does not exist: %s" % raw_path)
    return files


def load_certificate_store(paths: Sequence[str]) -> CertificateStore:
    store = CertificateStore()
    for path in iter_certificate_files(paths):
        source = str(path)
        try:
            data = path.read_bytes()
            for record in parse_certificate_bytes(data, source):
                store.add(record)
        except Exception as exc:
            store.errors.append({"source": source, "error": "%s: %s" % (type(exc).__name__, exc)})
    return store


@dataclass
class ApprovalRequest:
    """Local approval input. OIDs are authoritative; labels are audit metadata."""

    usage: str = "material_archive"
    required_policy_oids: List[str] = field(default_factory=list)
    policy_labels: Dict[str, str] = field(default_factory=dict)
    leaf_fingerprint: Optional[str] = None
    trust_anchor_fingerprints: List[str] = field(default_factory=list)
    validation_time: Optional[datetime] = None
    verify_signatures: bool = True
    required_key_usage: List[str] = field(default_factory=list)
    required_extended_key_usage: List[str] = field(default_factory=list)
    max_path_depth: int = 12

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "ApprovalRequest":
        data = dict(data or {})
        validation_time = data.get("validation_time")
        if validation_time is not None:
            validation_time = utc_datetime(validation_time)

        labels = data.get("policy_labels") or {}
        if isinstance(labels, list):
            labels = {
                str(item.get("oid")): str(item.get("label") or item.get("name") or "")
                for item in labels
                if isinstance(item, dict) and item.get("oid")
            }
        elif not isinstance(labels, dict):
            labels = {}

        required_oids = data.get("required_policy_oids")
        if required_oids is None:
            required_oids = data.get("target_policy_oids", [])

        return cls(
            usage=str(data.get("usage", "material_archive")),
            required_policy_oids=[str(oid) for oid in required_oids],
            policy_labels={str(key): str(value) for key, value in labels.items()},
            leaf_fingerprint=data.get("leaf_fingerprint"),
            trust_anchor_fingerprints=[str(value) for value in data.get("trust_anchor_fingerprints", [])],
            validation_time=validation_time,
            verify_signatures=bool(data.get("verify_signatures", True)),
            required_key_usage=[str(value) for value in data.get("required_key_usage", [])],
            required_extended_key_usage=[str(value) for value in data.get("required_extended_key_usage", [])],
            max_path_depth=int(data.get("max_path_depth", 12)),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "usage": self.usage,
            "required_policy_oids": list(self.required_policy_oids),
            "policy_labels": dict(self.policy_labels),
            "leaf_fingerprint": self.leaf_fingerprint,
            "trust_anchor_fingerprints": list(self.trust_anchor_fingerprints),
            "validation_time": iso_utc(self.validation_time),
            "verify_signatures": self.verify_signatures,
            "required_key_usage": list(self.required_key_usage),
            "required_extended_key_usage": list(self.required_extended_key_usage),
            "max_path_depth": self.max_path_depth,
        }


def hash_algorithm(hash_name: str) -> Any:
    from cryptography.hazmat.primitives import hashes

    mapping = {
        "md2": hashes.MD5,
        "md5": hashes.MD5,
        "sha1": hashes.SHA1,
        "sha224": hashes.SHA224,
        "sha256": hashes.SHA256,
        "sha384": hashes.SHA384,
        "sha512": hashes.SHA512,
        "sha512_224": hashes.SHA512_224,
        "sha512_256": hashes.SHA512_256,
    }
    return mapping.get(hash_name, hashes.SHA256)()


def verify_certificate_signature(child: CertificateRecord, issuer: CertificateRecord) -> Dict[str, Any]:
    """Verify one chain edge; policy decisions still use asn1crypto evidence."""
    try:
        from cryptography import x509 as crypto_x509
        from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

        child_cert = crypto_x509.load_der_x509_certificate(child.der)
        issuer_cert = crypto_x509.load_der_x509_certificate(issuer.der)
        public_key = issuer_cert.public_key()
        signature = child_cert.signature
        tbs_bytes = child_cert.tbs_certificate_bytes
        algorithm = hash_algorithm(child.cert.hash_algo)

        if isinstance(public_key, rsa.RSAPublicKey):
            from cryptography.hazmat.primitives.asymmetric import padding

            public_key.verify(signature, tbs_bytes, padding.PKCS1v15(), algorithm)
        elif isinstance(public_key, ec.EllipticCurvePublicKey):
            public_key.verify(signature, tbs_bytes, ec.ECDSA(algorithm))
        elif isinstance(public_key, dsa.DSAPublicKey):
            public_key.verify(signature, tbs_bytes, algorithm)
        else:
            return {
                "verified": None,
                "status": "unsupported_key_algorithm",
                "error": type(public_key).__name__,
            }
        return {"verified": True, "status": "valid", "error": None}
    except ImportError:
        return {"verified": None, "status": "cryptography_unavailable", "error": None}
    except Exception as exc:
        return {
            "verified": False,
            "status": "invalid",
            "error": "%s: %s" % (type(exc).__name__, exc),
        }


def validity_check(record: CertificateRecord, now: datetime) -> Dict[str, Any]:
    valid = (
        record.not_before is not None and record.not_after is not None and record.not_before <= now <= record.not_after
    )
    reasons = []
    if record.not_before and now < record.not_before:
        reasons.append("not_before")
    if record.not_after and now > record.not_after:
        reasons.append("not_after")
    return {
        "valid": valid,
        "validation_time": iso_utc(now),
        "not_before": iso_utc(record.not_before),
        "not_after": iso_utc(record.not_after),
        "reasons": reasons,
    }


def enumerate_leaf_paths(
    store: CertificateStore, leaf: CertificateRecord, approval: ApprovalRequest
) -> Tuple[List[List[CertificateRecord]], List[Dict[str, str]]]:
    """Enumerate simple leaf-to-anchor paths and retain all issuer candidates."""
    paths: List[List[CertificateRecord]] = []
    diagnostics: List[Dict[str, str]] = []
    anchor_fingerprints = set(approval.trust_anchor_fingerprints)

    def dfs(current: CertificateRecord, chain: List[CertificateRecord]) -> None:
        if current.fingerprint in anchor_fingerprints:
            paths.append(list(chain))
            return
        if len(chain) - 1 >= approval.max_path_depth:
            diagnostics.append(
                {
                    "code": "path_too_deep",
                    "fingerprint": current.fingerprint,
                    "message": "maximum path depth %d exceeded" % approval.max_path_depth,
                }
            )
            return

        candidates = store.issuer_candidates(current)
        if not candidates:
            paths.append(list(chain))
            return

        chain_fingerprints = {record.fingerprint for record in chain}
        for issuer in candidates:
            if issuer.fingerprint in chain_fingerprints:
                diagnostics.append(
                    {
                        "code": "certificate_cycle",
                        "fingerprint": issuer.fingerprint,
                        "message": "issuer candidate %s already occurs in path" % issuer.fingerprint,
                    }
                )
                continue
            chain.append(issuer)
            dfs(issuer, chain)
            chain.pop()

    dfs(leaf, [leaf])
    return paths, diagnostics


def mapping_restriction(
    path_leaf_to_anchor: Sequence[CertificateRecord], mapping_index: int
) -> Optional[Dict[str, Any]]:
    """Interpret a constraint at its actual position on this path."""
    for ancestor_index in range(mapping_index + 1, len(path_leaf_to_anchor)):
        ancestor = path_leaf_to_anchor[ancestor_index]
        constraints = ancestor.constraints
        if not constraints or constraints.get("inhibit_policy_mapping") is None:
            continue
        limit = int(constraints["inhibit_policy_mapping"])
        distance = ancestor_index - mapping_index
        if limit == 0 or distance <= limit:
            return {
                "code": "inhibit_policy_mapping",
                "constraint_fingerprint": ancestor.fingerprint,
                "constraint_position_from_leaf": ancestor_index,
                "mapping_position_from_leaf": mapping_index,
                "skip_count": limit,
                "distance": distance,
                "extension_oid": OID_POLICY_CONSTRAINTS,
            }
    return None


def trace_policy_lineages(path_leaf_to_anchor: Sequence[CertificateRecord], seed_oid: str) -> List[Dict[str, Any]]:
    """Trace a leaf policy OID upward through explicit reverse mappings."""
    lineages: List[Dict[str, Any]] = []

    def recurse(
        index: int,
        current_oid: str,
        hops: List[Dict[str, Any]],
        suppressed: List[Dict[str, Any]],
    ) -> None:
        if index >= len(path_leaf_to_anchor) - 1:
            lineages.append(
                {
                    "seed_policy_oid": seed_oid,
                    "final_policy_oid": current_oid,
                    "mapping_hops": list(hops),
                    "suppressed_mappings": list(suppressed),
                }
            )
            return

        node = path_leaf_to_anchor[index]
        applicable_mappings: List[Dict[str, str]] = []
        for mapping in node.mappings:
            restriction = mapping_restriction(path_leaf_to_anchor, index)
            if restriction is not None:
                suppressed.append(
                    {
                        "certificate_fingerprint": node.fingerprint,
                        "mapping": mapping,
                        "restriction": restriction,
                    }
                )
                continue
            applicable_mappings.append(mapping)

        matching = [mapping for mapping in applicable_mappings if mapping["subject_policy_oid"] == current_oid]
        if not matching:
            recurse(index + 1, current_oid, hops, suppressed)
            return

        for mapping in matching:
            hop = {
                "certificate_fingerprint": node.fingerprint,
                "certificate_subject_dn": node.subject_dn,
                "mapping": mapping,
                "direction": "subject domain to issuer domain while moving leaf to anchor",
            }
            recurse(
                index + 1,
                mapping["issuer_policy_oid"],
                hops + [hop],
                list(suppressed),
            )

    recurse(0, seed_oid, [], [])
    return lineages


def certificate_policy_labels(record: CertificateRecord) -> Dict[str, List[str]]:
    labels: Dict[str, List[str]] = {}
    for policy in record.policies:
        texts: List[str] = []
        for qualifier in policy["qualifiers"]:
            if qualifier["oid"] == "1.3.6.1.5.5.7.2.2":
                value = qualifier["value"]
                if isinstance(value, dict):
                    explicit_text = value.get("explicit_text")
                    if isinstance(explicit_text, str):
                        texts.append(explicit_text)
                elif isinstance(value, str):
                    texts.append(value)
        if texts:
            labels[policy["oid"]] = texts
    return labels


class PathEvaluation:
    def __init__(
        self,
        path_id: str,
        leaf: CertificateRecord,
        nodes: List[CertificateRecord],
        approval: ApprovalRequest,
        now: datetime,
    ):
        self.path_id = path_id
        self.leaf = leaf
        self.nodes = nodes
        self.approval = approval
        self.now = now
        self.fingerprints_leaf_to_anchor = [node.fingerprint for node in nodes]
        self.edges: List[Dict[str, Any]] = []
        self.checks: Dict[str, Any] = {}
        self.policy_trace: List[Dict[str, Any]] = []
        self.lineages: List[Dict[str, Any]] = []
        self.matches: List[Dict[str, Any]] = []
        self.blockers: List[Dict[str, Any]] = []
        self.reviews: List[Dict[str, Any]] = []
        self.warnings: List[Dict[str, Any]] = []
        self.decision = "rejected"
        self.eligible = False

    def blocker(self, code: str, message: str, **evidence: Any) -> None:
        item = {"code": code, "message": message}
        item.update(evidence)
        self.blockers.append(item)

    def review(self, code: str, message: str, **evidence: Any) -> None:
        item = {"code": code, "message": message}
        item.update(evidence)
        self.reviews.append(item)

    def warning(self, code: str, message: str, **evidence: Any) -> None:
        item = {"code": code, "message": message}
        item.update(evidence)
        self.warnings.append(item)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "decision": self.decision,
            "eligible": self.eligible,
            "leaf_fingerprint": self.leaf.fingerprint,
            "fingerprints_leaf_to_anchor": self.fingerprints_leaf_to_anchor,
            "certificates": [node.to_summary() for node in self.nodes],
            "edges": self.edges,
            "checks": self.checks,
            "policy_trace": self.policy_trace,
            "policy_lineages": self.lineages,
            "policy_matches": self.matches,
            "blockers": self.blockers,
            "reviews": self.reviews,
            "warnings": self.warnings,
        }


def evaluate_path(
    leaf: CertificateRecord,
    nodes: List[CertificateRecord],
    approval: ApprovalRequest,
    now: datetime,
) -> PathEvaluation:
    path_material = "|".join(node.fingerprint for node in nodes).encode("ascii")
    path_id = "path-" + hashlib.sha256(path_material).hexdigest()[:16]
    result = PathEvaluation(path_id, leaf, nodes, approval, now)
    anchor = nodes[-1]
    configured_anchors = set(approval.trust_anchor_fingerprints)

    result.checks["reaches_configured_anchor"] = not configured_anchors or anchor.fingerprint in configured_anchors
    result.checks["inferred_self_signed_anchor"] = anchor.self_signed_status

    if configured_anchors and not result.checks["reaches_configured_anchor"]:
        result.blocker(
            "untrusted_anchor",
            "Path terminates at a certificate not listed as a local trust anchor.",
            anchor_fingerprint=anchor.fingerprint,
            configured_anchor_fingerprints=list(approval.trust_anchor_fingerprints),
        )

    if not configured_anchors and anchor.self_signed_status != "maybe":
        result.blocker(
            "no_trust_anchor",
            "No trust anchors were supplied and the terminal certificate is not self-issued.",
            anchor_fingerprint=anchor.fingerprint,
        )

    for index, record in enumerate(nodes):
        validity = validity_check(record, now)
        if not validity["valid"]:
            result.blocker(
                "certificate_validity",
                "Certificate is outside its validity interval at the approval time.",
                fingerprint=record.fingerprint,
                position_from_leaf=index,
                validity=validity,
            )
        if index > 0 and not record.is_ca:
            result.blocker(
                "issuer_not_ca",
                "An issuer candidate lacks a CA basic constraint.",
                fingerprint=record.fingerprint,
                position_from_leaf=index,
            )

    for index in range(len(nodes) - 1):
        child = nodes[index]
        issuer = nodes[index + 1]
        edge: Dict[str, Any] = {
            "child_fingerprint": child.fingerprint,
            "issuer_fingerprint": issuer.fingerprint,
            "subject_dn_match": child.issuer_der == issuer.subject_der,
            "authority_key_identifier_match": None,
        }
        if child.authority_key_identifier and issuer.subject_key_identifier:
            edge["authority_key_identifier_match"] = child.authority_key_identifier == issuer.subject_key_identifier
        if approval.verify_signatures:
            signature = verify_certificate_signature(child, issuer)
            edge["signature"] = signature
            if signature.get("verified") is False:
                result.blocker(
                    "signature_verification_failed",
                    "The candidate issuer key does not validate the child certificate.",
                    child_fingerprint=child.fingerprint,
                    issuer_fingerprint=issuer.fingerprint,
                    error=signature.get("error"),
                )
            elif signature.get("verified") is None:
                result.review(
                    "signature_verification_unavailable",
                    "Cryptographic signature verification could not be performed.",
                    child_fingerprint=child.fingerprint,
                    issuer_fingerprint=issuer.fingerprint,
                    detail=signature.get("status"),
                )
        else:
            edge["signature"] = {"verified": None, "status": "disabled_by_request"}
        result.edges.append(edge)

    if approval.verify_signatures and anchor.self_signed_status == "maybe":
        anchor_signature = verify_certificate_signature(anchor, anchor)
        result.checks["anchor_self_signature"] = anchor_signature
        if anchor_signature.get("verified") is False:
            result.blocker(
                "anchor_self_signature_invalid",
                "The self-signed anchor signature does not verify.",
                anchor_fingerprint=anchor.fingerprint,
                error=anchor_signature.get("error"),
            )

    missing_key_usage = [usage for usage in approval.required_key_usage if usage not in leaf.key_usage]
    if missing_key_usage:
        result.blocker(
            "key_usage_not_allowed",
            "Terminal certificate key usage does not contain all required usages.",
            required=list(approval.required_key_usage),
            actual=list(leaf.key_usage),
            missing=missing_key_usage,
        )

    if approval.required_extended_key_usage:
        actual_eku_identities = {item["oid"] for item in leaf.extended_key_usage}
        actual_eku_identities |= {item["name"] for item in leaf.extended_key_usage if item.get("name")}
        if not any(
            required in actual_eku_identities or required == ANY_POLICY_OID
            for required in approval.required_extended_key_usage
        ):
            result.blocker(
                "extended_key_usage_not_allowed",
                "Terminal certificate extended key usage does not match the approval purpose.",
                required=list(approval.required_extended_key_usage),
                actual=leaf.extended_key_usage,
            )

    for record in nodes:
        for extension in record.extensions:
            if extension["critical"] and extension["oid"] not in RECOGNIZED_CRITICAL_EXTENSION_OIDS:
                result.review(
                    "unknown_critical_extension",
                    "A critical extension is not understood by this audit consumer.",
                    fingerprint=record.fingerprint,
                    extension_oid=extension["oid"],
                    extension_name=extension.get("name"),
                )

    result.policy_trace = [
        {
            "root_to_leaf_position": position,
            "role": (
                "trust_anchor" if record is anchor else "terminal_leaf" if record is leaf else "intermediate_candidate"
            ),
            "fingerprint": record.fingerprint,
            "subject_dn": record.subject_dn,
            "policies": record.policies,
            "policy_mappings": record.mappings,
            "policy_constraints": record.constraints,
            "inhibit_any_policy": record.inhibit_any_policy,
            "critical_extensions": record.critical_extensions,
        }
        for position, record in enumerate(reversed(nodes))
    ]

    leaf_policy_oids = [policy["oid"] for policy in leaf.policies]
    if approval.required_policy_oids and not leaf_policy_oids:
        result.blocker(
            "leaf_certificate_policies_missing",
            "The terminal certificate has no certificate policies extension.",
            leaf_fingerprint=leaf.fingerprint,
        )

    explicit_required_for_leaf = False
    for leaf_index, record in enumerate(nodes[1:], start=1):
        constraints = record.constraints or {}
        limit = constraints.get("require_explicit_policy")
        if limit is not None and (limit == 0 or leaf_index <= int(limit)):
            explicit_required_for_leaf = True
    if explicit_required_for_leaf and not leaf_policy_oids:
        result.blocker(
            "explicit_policy_required_by_constraint",
            "A position-specific PolicyConstraints requires an explicit leaf policy.",
        )

    seed_oids = leaf_policy_oids or [ANY_POLICY_OID]
    for seed_oid in seed_oids:
        result.lineages.extend(trace_policy_lineages(nodes, seed_oid))

    anchor_policy_oids = {policy["oid"] for policy in anchor.policies}
    for lineage_index, lineage in enumerate(result.lineages, start=1):
        lineage_id = "%s-L%d" % (path_id, lineage_index)
        lineage["lineage_id"] = lineage_id
        final_oid = lineage["final_policy_oid"]
        for target_oid in approval.required_policy_oids:
            basis_type: Optional[str] = None
            evidence_hops = lineage["mapping_hops"]
            if final_oid == target_oid:
                basis_type = "explicit_policy_mapping" if evidence_hops else "same_policy_oid"
            elif final_oid == ANY_POLICY_OID and target_oid in anchor_policy_oids:
                basis_type = "anchor_any_policy"
            if basis_type is None:
                continue
            result.matches.append(
                {
                    "target_policy_oid": target_oid,
                    "lineage_id": lineage_id,
                    "basis_type": basis_type,
                    "seed_policy_oid": lineage["seed_policy_oid"],
                    "final_policy_oid": final_oid,
                    "mapping_hops": evidence_hops,
                    "anchor_fingerprint": anchor.fingerprint,
                }
            )

    label_index: Dict[str, List[str]] = {}
    for oid, label in approval.policy_labels.items():
        if label:
            label_index.setdefault(label, []).append(oid)
    for oid, texts in certificate_policy_labels(leaf).items():
        for text in texts:
            label_index.setdefault(text, []).append(oid)

    matched_target_oids = {match["target_policy_oid"] for match in result.matches}
    for target_oid in approval.required_policy_oids:
        target_label = approval.policy_labels.get(target_oid)
        collision_oids = set(label_index.get(target_label, [])) if target_label else set()
        collision_oids.discard(target_oid)
        same_name_leaf_oids = collision_oids & set(leaf_policy_oids)
        if target_oid not in matched_target_oids and same_name_leaf_oids:
            result.blocker(
                "policy_name_equality_without_mapping",
                "A policy with the same ordinary name/label is present, but no explicit "
                "PolicyMapping connects its OID to the requested OID.",
                target_policy_oid=target_oid,
                label=target_label,
                same_name_policy_oids=sorted(same_name_leaf_oids),
                rule="OID identity and explicit mapping are required; display names are not equivalence evidence.",
            )

    if approval.required_policy_oids and not result.matches:
        result.blocker(
            "required_policy_not_reached",
            "No leaf policy lineage reaches a requested local approval policy on this path.",
            required_policy_oids=list(approval.required_policy_oids),
            leaf_policy_oids=list(leaf_policy_oids),
            final_policy_oids=sorted({lineage["final_policy_oid"] for lineage in result.lineages}),
            suppressed_mappings=[item for lineage in result.lineages for item in lineage["suppressed_mappings"]],
        )

    if result.blockers:
        result.decision = "rejected"
        result.eligible = False
    elif result.reviews:
        result.decision = "needs_review"
        result.eligible = False
    else:
        result.decision = "eligible"
        result.eligible = True
    return result


class AuditReport:
    def __init__(
        self,
        store: CertificateStore,
        approval: ApprovalRequest,
        now: datetime,
        leaf_results: List[Dict[str, Any]],
        path_evaluations: List[PathEvaluation],
        enumeration_diagnostics: List[Dict[str, str]],
    ):
        self.store = store
        self.approval = approval
        self.now = now
        self.leaf_results = leaf_results
        self.path_evaluations = path_evaluations
        self.enumeration_diagnostics = enumeration_diagnostics
        eligible = [path for path in path_evaluations if path.eligible]
        needs_review = [path for path in path_evaluations if path.decision == "needs_review"]
        if eligible:
            self.decision = "approved"
            self.selected_path_id = sorted(path.path_id for path in eligible)[0]
        elif needs_review:
            self.decision = "needs_review"
            self.selected_path_id = None
        else:
            self.decision = "rejected"
            self.selected_path_id = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": iso_utc(datetime.now(timezone.utc)),
            "validation_time": iso_utc(self.now),
            "approval": self.approval.to_dict(),
            "decision": self.decision,
            "selected_path_id": self.selected_path_id,
            "summary": {
                "certificate_count": len(self.store.records),
                "load_error_count": len(self.store.errors),
                "leaf_count": len(self.leaf_results),
                "path_count": len(self.path_evaluations),
                "eligible_path_count": sum(1 for path in self.path_evaluations if path.eligible),
                "needs_review_path_count": sum(1 for path in self.path_evaluations if path.decision == "needs_review"),
                "rejected_path_count": sum(1 for path in self.path_evaluations if path.decision == "rejected"),
            },
            "certificates": [
                record.to_dict() for record in sorted(self.store.records.values(), key=lambda item: item.fingerprint)
            ],
            "load_errors": list(self.store.errors),
            "enumeration_diagnostics": self.enumeration_diagnostics,
            "leaves": self.leaf_results,
            "paths": [path.to_dict() for path in self.path_evaluations],
        }


def audit_store(store: CertificateStore, approval: ApprovalRequest) -> AuditReport:
    now = approval.validation_time or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)

    leaf_results: List[Dict[str, Any]] = []
    path_evaluations: List[PathEvaluation] = []
    enumeration_diagnostics: List[Dict[str, str]] = []

    if approval.leaf_fingerprint:
        specified_leaf = store.get(approval.leaf_fingerprint)
        if specified_leaf is None:
            return AuditReport(
                store,
                approval,
                now,
                [
                    {
                        "leaf_fingerprint": approval.leaf_fingerprint,
                        "decision": "error",
                        "error": "specified leaf fingerprint is not in certificate store",
                        "paths": [],
                    }
                ],
                [],
                [],
            )
        leaves = [specified_leaf]
    else:
        leaves = sorted(
            (record for record in store.records.values() if not record.is_ca),
            key=lambda record: (record.subject_dn, record.fingerprint),
        )

    for leaf in leaves:
        raw_paths, diagnostics = enumerate_leaf_paths(store, leaf, approval)
        enumeration_diagnostics.extend(diagnostics)
        leaf_path_ids = []
        eligible_path_ids = []
        review_path_ids = []
        for nodes in raw_paths:
            evaluation = evaluate_path(leaf, nodes, approval, now)
            path_evaluations.append(evaluation)
            leaf_path_ids.append(evaluation.path_id)
            if evaluation.eligible:
                eligible_path_ids.append(evaluation.path_id)
            elif evaluation.decision == "needs_review":
                review_path_ids.append(evaluation.path_id)

        if eligible_path_ids:
            leaf_decision = "approved"
        elif review_path_ids:
            leaf_decision = "needs_review"
        else:
            leaf_decision = "rejected"
        leaf_results.append(
            {
                "leaf": leaf.to_summary(),
                "decision": leaf_decision,
                "path_ids": leaf_path_ids,
                "eligible_path_ids": eligible_path_ids,
            }
        )

    return AuditReport(store, approval, now, leaf_results, path_evaluations, enumeration_diagnostics)


def audit_files(paths: Sequence[str], approval: Optional[ApprovalRequest] = None) -> AuditReport:
    store = load_certificate_store(paths)
    return audit_store(store, approval or ApprovalRequest())


def load_approval_file(path: str) -> ApprovalRequest:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return ApprovalRequest.from_dict(data)


def render_markdown(report: AuditReport) -> str:
    data = report.to_dict()
    newline = chr(10)
    target_oids = ", ".join(data["approval"]["required_policy_oids"]) or "（未指定）"
    lines = [
        "# 证书策略路径用途追踪报告",
        "",
        "- 裁决: " + data["decision"],
        "- 选中路径: " + (data["selected_path_id"] or "无"),
        "- 验证时间: " + data["validation_time"],
        "- 目标用途: " + data["approval"]["usage"],
        "- 目标策略 OID: " + target_oids,
        "",
        "## 路径裁决",
        "",
        "| 路径 | 终端证书前16位 | 裁决 | 依据类型 | 阻断原因 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for path in data["paths"]:
        basis = (
            ", ".join(match["target_policy_oid"] + ":" + match["basis_type"] for match in path["policy_matches"]) or "-"
        )
        blockers = "; ".join(item["code"] for item in path["blockers"]) or "-"
        lines.append(
            "| "
            + path["path_id"]
            + " | "
            + path["leaf_fingerprint"][:16]
            + " | "
            + path["decision"]
            + " | "
            + basis
            + " | "
            + blockers
            + " |"
        )
    lines.extend(
        [
            "",
            "## 解释规则",
            "",
            "OID 与同一路径上的显式 PolicyMapping 是策略等价的唯一依据；"
            "普通政策名称、展示文本或审批标签一致不能补全缺失映射。",
        ]
    )
    return newline.join(lines) + newline


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Extract X.509 policy mappings/constraints and track archive usage across candidate chains."
    )
    parser.add_argument(
        "--certs",
        nargs="+",
        required=True,
        help="Certificate files or directories containing PEM/DER certificates.",
    )
    parser.add_argument("--approval", help="Local approval input JSON file.")
    parser.add_argument(
        "--target-policy",
        action="append",
        default=[],
        help="Required local policy OID; may be repeated.",
    )
    parser.add_argument("--validation-time", help="ISO-8601 validation time (UTC recommended).")
    parser.add_argument("--no-verify-signatures", action="store_true")
    parser.add_argument("--json", help="Write JSON report to this path instead of stdout.")
    parser.add_argument("--markdown", help="Write a concise Markdown report to this path.")
    parser.add_argument(
        "--require-approved",
        action="store_true",
        help="Exit with status 2 when no path supports the approval request.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_argument_parser().parse_args(argv)
    approval_data: Dict[str, Any] = {}
    if args.approval:
        approval_data = json.loads(Path(args.approval).read_text(encoding="utf-8"))
    if args.target_policy:
        approval_data.setdefault("required_policy_oids", []).extend(args.target_policy)
    if args.validation_time:
        approval_data["validation_time"] = args.validation_time
    if args.no_verify_signatures:
        approval_data["verify_signatures"] = False

    approval = ApprovalRequest.from_dict(approval_data)
    store = load_certificate_store(args.certs)
    report = audit_store(store, approval)
    report_data = report.to_dict()
    json_text = json.dumps(report_data, ensure_ascii=False, indent=2, default=str)
    if args.json:
        Path(args.json).write_text(json_text + chr(10), encoding="utf-8")
    else:
        print(json_text)
    if args.markdown:
        Path(args.markdown).write_text(render_markdown(report), encoding="utf-8")
    if args.require_approved and report.decision != "approved":
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

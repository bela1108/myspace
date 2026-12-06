# coding: utf-8
"""
Read-only source attribution for usage claims in offline CMS/X.509 packages.

The analyzer keeps three evidentiary layers separate:

1. usage text or policy carried by a signed X.509 certificate extension;
2. an attribute in a CMS SignerInfo signedAttrs set;
3. a note in a CMS SignerInfo unsignedAttrs set.

Signature checks establish a cryptographic link to a candidate certificate.
They do not perform full PKI path, trust-anchor, revocation or validity-policy
validation. Claims which cannot be verified are returned in a separate
unverified_claims section and are never promoted into certificate testimony.
"""
from __future__ import unicode_literals, division, absolute_import, print_function

import argparse
import hashlib
import json
import os
import re
import zipfile

from . import cms as _cms
from . import core as _core
from . import pem as _pem
from . import x509 as _x509


SCHEMA = "asn1crypto.usage_attribution/report-1"

LAYER_CERT_EXTENSION = "issued_x509_certificate_extension"
LAYER_CMS_SIGNED = "outer_cms_signed_attribute"
LAYER_CMS_UNSIGNED = "outer_cms_unsigned_attribute"

FAMILY_CERTIFICATE = "issued_certificate"
FAMILY_OUTER_CMS = "outer_cms"

STATUS_VERIFIED = "verified"
STATUS_FAILED = "failed"
STATUS_UNVERIFIED = "unverified"
STATUS_BACKEND_UNAVAILABLE = "backend_unavailable"
STATUS_UNSIGNED = "unsigned_not_covered"
STATUS_DISABLED = "verification_disabled"

_OID_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_USAGE_TEXT_RE = re.compile(
    r"(?:用途|用于|使用范围|适用范围|授权范围|角色|权限|"
    r"purpose|usage|intended\s+for|use\s+for|scope|role)",
    re.IGNORECASE,
)

_HASH_CLASSES = {
    "md2": "MD2",
    "md5": "MD5",
    "sha1": "SHA1",
    "sha224": "SHA224",
    "sha256": "SHA256",
    "sha384": "SHA384",
    "sha512": "SHA512",
    "sha3_224": "SHA3_224",
    "sha3_256": "SHA3_256",
    "sha3_384": "SHA3_384",
    "sha3_512": "SHA3_512",
}

CANDIDATE_SUFFIXES = {
    ".der", ".pem", ".crt", ".cer", ".cert", ".p7", ".p7b", ".p7c", ".p7s",
    ".pkcs7", ".cms", ".txt", ".bag",
}
SKIP_DIRECTORIES = {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache"}

DEFAULT_USAGE_OID_NAMES = {
    "2.5.29.15": "key_usage",
    "2.5.29.37": "extended_key_usage",
    "1.3.6.1.5.5.7.3.29": "cmc_archive",
}

try:
    from cryptography import x509 as _crypto_x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa as _dsa
    from cryptography.hazmat.primitives.asymmetric import ec as _ec
    from cryptography.hazmat.primitives.asymmetric import padding as _padding
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa

    _CRYPTOGRAPHY_AVAILABLE = True
except Exception:  # pragma: no cover - optional verification backend
    _CRYPTOGRAPHY_AVAILABLE = False


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(bytes(data)).hexdigest()


def jsonable(value):
    """Convert asn1crypto native values to JSON-safe Python values."""
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        try:
            items.sort(key=lambda item: repr(item))
        except Exception:
            pass
        return [jsonable(item) for item in items]
    return str(value)


def as_bytes(value):
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    try:
        return bytes(value)
    except Exception:
        try:
            return value.__bytes__()
        except Exception:
            return b""


def native_or_error(value):
    try:
        return value.native
    except Exception as exc:
        return {"decode_error": "%s: %s" % (type(exc).__name__, exc)}


def dn_text(name):
    try:
        return name.human_friendly
    except Exception:
        try:
            return json.dumps(jsonable(name.native), ensure_ascii=False)
        except Exception:
            return None


def extract_texts(value, depth=0):
    texts = []
    if depth > 10:
        return texts
    if isinstance(value, str):
        if value.strip():
            texts.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            texts.extend(extract_texts(item, depth + 1))
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            texts.extend(extract_texts(item, depth + 1))
    return texts


def collect_key_values(value, key_name, output, depth=0):
    if depth > 12:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key == key_name and isinstance(item, str):
                output.append(item)
            collect_key_values(item, key_name, output, depth + 1)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            collect_key_values(item, key_name, output, depth + 1)


def primary_text(texts):
    meaningful = [text.strip() for text in texts if text and text.strip()]
    if not meaningful:
        return None
    return sorted(meaningful, key=len, reverse=True)[0]


def normalize_purpose_oids(values):
    result = []
    for item in values or []:
        if not isinstance(item, str):
            continue
        oid = None
        label = item
        if _OID_RE.match(item):
            oid = item
            try:
                label = _x509.KeyPurposeId.map(item)
            except Exception:
                label = item
        else:
            try:
                oid = _x509.KeyPurposeId.unmap(item)
            except Exception:
                oid = None
        result.append({"oid": oid, "label": label})
    return result


def extension_oid_name(oid):
    if not oid:
        return None
    try:
        return _x509.ExtensionId.map(oid)
    except Exception:
        return oid


def attribute_oid_name(oid):
    if not oid:
        return None
    try:
        return _cms.CMSAttributeType.map(oid)
    except Exception:
        return oid


def build_purpose(oid, native_value, texts, usage_oid_names=None):
    usage_map = dict(DEFAULT_USAGE_OID_NAMES)
    if usage_oid_names:
        usage_map.update(usage_oid_names)

    if oid == "2.5.29.15":
        labels = sorted(str(item) for item in native_value or [])
        return {
            "kind": "key_usage",
            "labels": labels,
            "purpose_oids": [],
            "description": "KeyUsage: " + ", ".join(labels),
        }

    if oid == "2.5.29.37":
        purposes = normalize_purpose_oids(native_value)
        labels = [item["label"] for item in purposes]
        return {
            "kind": "extended_key_usage",
            "labels": labels,
            "purpose_oids": purposes,
            "description": "ExtendedKeyUsage: " + ", ".join(labels),
        }

    if oid == "2.5.29.32":
        notices = []
        collect_key_values(native_value, "explicit_text", notices)
        if notices:
            return {
                "kind": "certificate_policy_notice",
                "labels": notices,
                "purpose_oids": [],
                "description": "; ".join(notices),
            }

    if oid in usage_map:
        label = usage_map[oid]
        return {
            "kind": "configured_usage_oid",
            "labels": [label],
            "purpose_oids": [{"oid": oid, "label": label}],
            "description": primary_text(texts) or label,
        }

    matching = [text for text in texts if _USAGE_TEXT_RE.search(text)]
    if matching:
        description = primary_text(matching)
        return {
            "kind": "narrative_usage_text",
            "labels": matching,
            "purpose_oids": [{"oid": oid, "label": extension_oid_name(oid)}],
            "description": description,
        }

    return None


def verify_signature_with_cryptography(
    certificate_der, signature, signed_bytes, signature_algorithm, fallback_hash_name=None
):
    """Return True/None and a reason."""
    if not _CRYPTOGRAPHY_AVAILABLE:
        return None, "cryptography_backend_unavailable"
    try:
        certificate = _crypto_x509.load_der_x509_certificate(certificate_der)
        public_key = certificate.public_key()
        scheme = signature_algorithm.signature_algo
        try:
            hash_name = signature_algorithm.hash_algo
        except Exception:
            hash_name = fallback_hash_name or "sha256"
        hash_class = getattr(hashes, _HASH_CLASSES.get(hash_name, "SHA256"), hashes.SHA256)

        if scheme == "rsassa_pkcs1v15":
            if not isinstance(public_key, _rsa.RSAPublicKey):
                return False, "certificate_public_key_is_not_rsa"
            public_key.verify(signature, signed_bytes, _padding.PKCS1v15(), hash_class())
        elif scheme == "rsassa_pss":
            parameters = signature_algorithm["parameters"]
            mask_hash_name = parameters["mask_gen_algorithm"]["parameters"]["algorithm"].native
            mask_hash_class = getattr(
                hashes,
                _HASH_CLASSES.get(mask_hash_name, "SHA1"),
                hashes.SHA1,
            )
            salt_length = parameters["salt_length"].native
            public_key.verify(
                signature,
                signed_bytes,
                _padding.PSS(
                    mgf=_padding.MGF1(mask_hash_class()),
                    salt_length=int(salt_length),
                ),
                hash_class(),
            )
        elif scheme == "ecdsa":
            public_key.verify(signature, signed_bytes, _ec.ECDSA(hash_class()))
        elif scheme == "dsa":
            public_key.verify(signature, signed_bytes, _dsa.DSA(hash_class()))
        elif scheme in ("ed25519", "ed448"):
            public_key.verify(signature, signed_bytes)
        else:
            return False, "unsupported_signature_scheme:%s" % scheme
        return True, None
    except InvalidSignature:
        return False, "signature_mismatch"
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)


class UsageAttributionAnalyzer(object):
    def __init__(self, verify_signatures=True, usage_oid_names=None):
        self.verify_signatures = verify_signatures
        self.usage_oid_names = usage_oid_names or {}
        self.input_paths = []
        self.sources = []
        self.certificates = {}
        self.certificate_order = []
        self.cms_messages = []
        self.claims = []
        self.parse_errors = []

    def analyze_paths(self, paths):
        self.input_paths = [os.path.abspath(path) for path in paths]
        for path in self.input_paths:
            self._add_path(path)
        self._extract_claims()
        self._verify_certificates()
        self._verify_cms_messages()
        usage_profiles = self._build_usage_profiles()
        unverified_claims = [
            claim for claim in self.claims if self._is_unverified_signed_claim(claim)
        ]
        return self._report(usage_profiles, unverified_claims)

    def analyze_bytes(self, data, source_path="<bytes>"):
        self.input_paths = [source_path]
        self._add_data(bytes(data), {"path": source_path, "relative_path": None})
        self._extract_claims()
        self._verify_certificates()
        self._verify_cms_messages()
        usage_profiles = self._build_usage_profiles()
        unverified_claims = [
            claim for claim in self.claims if self._is_unverified_signed_claim(claim)
        ]
        return self._report(usage_profiles, unverified_claims)

    def _add_path(self, path):
        if os.path.isdir(path):
            for root, directory_names, file_names in os.walk(path):
                directory_names[:] = sorted(
                    name for name in directory_names if name not in SKIP_DIRECTORIES
                )
                for file_name in sorted(file_names):
                    full_path = os.path.join(root, file_name)
                    if not os.path.isfile(full_path):
                        continue
                    self._add_file(
                        full_path, path, os.path.relpath(full_path, path), True
                    )
        elif zipfile.is_zipfile(path):
            try:
                with zipfile.ZipFile(path) as archive:
                    for info in sorted(archive.infolist(), key=lambda item: item.filename):
                        if info.is_dir():
                            continue
                        self._add_data(archive.read(info), {
                            "path": path,
                            "relative_path": info.filename,
                            "container": "zip",
                            "member": info.filename,
                        })
            except Exception as exc:
                self.parse_errors.append({
                    "path": path,
                    "stage": "zip_read",
                    "error": "%s: %s" % (type(exc).__name__, exc),
                })
        elif os.path.isfile(path):
            self._add_file(path, os.path.dirname(path), os.path.basename(path), False)
        else:
            self.parse_errors.append({
                "path": path,
                "stage": "path_discovery",
                "error": "path is not a file or directory",
            })

    def _add_file(self, path, input_root, relative_path, directory_scan):
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except Exception as exc:
            self.parse_errors.append({
                "path": path,
                "relative_path": relative_path,
                "stage": "file_read",
                "error": "%s: %s" % (type(exc).__name__, exc),
            })
            return
        if directory_scan and not self._is_candidate_data(data, relative_path):
            return
        self._add_data(data, {
            "path": path,
            "input_root": input_root,
            "relative_path": relative_path,
            "container": "filesystem",
            "member": None,
        })

    @staticmethod
    def _is_candidate_data(data, relative_path):
        suffix = os.path.splitext(relative_path or "")[1].lower()
        if suffix in CANDIDATE_SUFFIXES:
            return True
        if _pem.detect(data):
            return True
        return data[:1] == b"\x30"

    def _add_data(self, data, template):
        if _pem.detect(data):
            try:
                blocks = list(_pem.unarmor(data, multiple=True))
            except Exception as exc:
                self.parse_errors.append({
                    "path": template.get("path"),
                    "relative_path": template.get("relative_path"),
                    "stage": "pem_decode",
                    "error": "%s: %s" % (type(exc).__name__, exc),
                })
                return
            for block_index, (label, _headers, der_bytes) in enumerate(blocks):
                source = self._new_source(der_bytes, template, "pem", label, block_index)
                self._process_der(der_bytes, source)
            return
        source = self._new_source(data, template, "der", None, None)
        self._process_der(data, source)

    def _new_source(self, data, template, encoding, pem_label, block_index):
        source_id = "source-%04d" % (len(self.sources) + 1)
        source = {
            "source_id": source_id,
            "path": template.get("path"),
            "input_root": template.get("input_root"),
            "relative_path": template.get("relative_path"),
            "container": template.get("container", "filesystem"),
            "member": template.get("member"),
            "encoding": encoding,
            "pem_label": pem_label,
            "pem_block_index": block_index,
            "sha256": sha256_hex(data),
            "byte_length": len(data),
        }
        self.sources.append(source)
        return source

    @staticmethod
    def _source_ref(source, location=None):
        ref = {
            "source_id": source["source_id"],
            "path": source.get("path"),
            "relative_path": source.get("relative_path"),
            "container": source.get("container"),
            "member": source.get("member"),
            "encoding": source.get("encoding"),
            "pem_label": source.get("pem_label"),
            "pem_block_index": source.get("pem_block_index"),
        }
        if location:
            ref["location"] = location
        return ref

    def _process_der(self, data, source):
        certificate = None
        certificate_error = None
        try:
            certificate = _x509.Certificate.load(data)
            _ = certificate["signature_value"]
        except Exception as exc:
            certificate_error = "%s: %s" % (type(exc).__name__, exc)
            certificate = None

        cms_message = None
        cms_error = None
        try:
            cms_message = self._parse_cms(data)
        except Exception as exc:
            cms_error = "%s: %s" % (type(exc).__name__, exc)

        if certificate is not None:
            try:
                self._register_certificate(
                    certificate, data, source,
                    {"kind": "standalone_certificate", "asn1_path": "Certificate"},
                )
            except Exception as exc:
                self.parse_errors.append({
                    "source_id": source["source_id"],
                    "path": source.get("path"),
                    "relative_path": source.get("relative_path"),
                    "stage": "certificate_register",
                    "error": "%s: %s" % (type(exc).__name__, exc),
                })
        if cms_message is not None:
            try:
                self._register_cms_message(cms_message, source)
            except Exception as exc:
                self.parse_errors.append({
                    "source_id": source["source_id"],
                    "path": source.get("path"),
                    "relative_path": source.get("relative_path"),
                    "stage": "cms_register",
                    "error": "%s: %s" % (type(exc).__name__, exc),
                })
        if certificate is None and cms_message is None:
            self.parse_errors.append({
                "source_id": source["source_id"],
                "path": source.get("path"),
                "relative_path": source.get("relative_path"),
                "stage": "asn1_decode",
                "x509_error": certificate_error,
                "cms_error": cms_error,
            })

    @staticmethod
    def _parse_cms(data):
        try:
            content_info = _cms.ContentInfo.load(data)
            content_type = content_info["content_type"].native
            content = content_info["content"]
            signed_data = None
            if content_type == "signed_data":
                if isinstance(content, _cms.SignedData):
                    signed_data = content
                else:
                    signed_data = _cms.SignedData.load(content.dump())
                _ = signed_data["version"].native
                _ = list(signed_data["signer_infos"])
            return {
                "container": "content_info",
                "content_type": content_type,
                "content_info": content_info,
                "signed_data": signed_data,
                "raw": data,
            }
        except Exception:
            signed_data = _cms.SignedData.load(data)
            _ = signed_data["version"].native
            _ = list(signed_data["signer_infos"])
            return {
                "container": "raw_signed_data",
                "content_type": "signed_data",
                "content_info": None,
                "signed_data": signed_data,
                "raw": data,
            }

    def _register_certificate(self, certificate, raw_der, source, location):
        fingerprint = sha256_hex(raw_der)
        existing = self.certificates.get(fingerprint)
        source_ref = self._source_ref(source, location)
        if existing is not None:
            if source_ref not in existing["certificate"]["source_refs"]:
                existing["certificate"]["source_refs"].append(source_ref)
            return existing

        subject = certificate["tbs_certificate"]["subject"]
        issuer = certificate["tbs_certificate"]["issuer"]
        serial = int(certificate["tbs_certificate"]["serial_number"].native)
        not_before = native_or_error(certificate["tbs_certificate"]["validity"]["not_before"])
        not_after = native_or_error(certificate["tbs_certificate"]["validity"]["not_after"])
        subject_key_identifier = None
        try:
            ski = certificate.key_identifier_value
            if ski is not None:
                subject_key_identifier = as_bytes(ski).hex()
        except Exception:
            subject_key_identifier = None
        authority_key_identifier = None
        try:
            aki = certificate.authority_key_identifier_value
            if aki is not None and aki["key_identifier"] is not None:
                authority_key_identifier = as_bytes(aki["key_identifier"].native).hex()
        except Exception:
            authority_key_identifier = None

        signature_algorithm = certificate["signature_algorithm"]
        certificate_record = {
            "certificate_id": "cert-" + fingerprint,
            "fingerprint_sha256": fingerprint,
            "fingerprint_sha1": hashlib.sha1(raw_der).hexdigest(),
            "subject_dn": dn_text(subject),
            "subject": jsonable(subject.native),
            "issuer_dn": dn_text(issuer),
            "issuer": jsonable(issuer.native),
            "serial_number_decimal": str(serial),
            "serial_number_hex": format(serial, "x"),
            "not_before": jsonable(not_before),
            "not_after": jsonable(not_after),
            "signature_algorithm_oid": signature_algorithm["algorithm"].dotted,
            "signature_algorithm_name": signature_algorithm["algorithm"].native,
            "public_key_algorithm_oid": certificate["tbs_certificate"][
                "subject_public_key_info"
            ]["algorithm"]["algorithm"].dotted,
            "subject_key_identifier": subject_key_identifier,
            "authority_key_identifier": authority_key_identifier,
            "source_refs": [source_ref],
            "signature_verification": None,
        }
        record = {"certificate": certificate_record, "object": certificate, "raw": raw_der}
        self.certificates[fingerprint] = record
        self.certificate_order.append(fingerprint)
        return record

    def _register_cms_message(self, message, source):
        signed_data = message["signed_data"]
        message_id = "cms-" + sha256_hex(message["raw"])[:24]
        certificate_ids = []
        certificate_choices = []
        if signed_data is not None and signed_data["certificates"] is not None:
            for index, choice in enumerate(signed_data["certificates"]):
                choice_name = getattr(choice, "name", None)
                certificate_choices.append({"index": index, "choice": choice_name})
                if choice_name == "certificate":
                    certificate = choice.chosen
                    record = self._register_certificate(
                        certificate, certificate.dump(), source,
                        {
                            "kind": "cms_certificate_set",
                            "asn1_path": "SignedData.certificates[%d]" % index,
                            "certificate_choice_index": index,
                        },
                    )
                    certificate_ids.append(record["certificate"]["certificate_id"])

        encapsulated = None
        digest_algorithms = []
        if signed_data is not None:
            encap = signed_data["encap_content_info"]
            content_bytes = self._encapsulated_bytes(encap)
            encapsulated = {
                "content_type": encap["content_type"].native,
                "length": len(content_bytes),
                "sha256": sha256_hex(content_bytes),
            }
            for algorithm in signed_data["digest_algorithms"]:
                digest_algorithms.append({
                    "oid": algorithm["algorithm"].dotted,
                    "name": algorithm["algorithm"].native,
                })

        public_message = {
            "cms_message_id": message_id,
            "source_ref": self._source_ref(source, {"kind": "cms_message"}),
            "container": message["container"],
            "content_type": message["content_type"],
            "signed_data_version": signed_data["version"].native if signed_data else None,
            "digest_algorithms": digest_algorithms,
            "encapsulated_content": encapsulated,
            "certificate_set_ids": certificate_ids,
            "certificate_choices": certificate_choices,
            "signer_infos": [],
        }
        self.cms_messages.append({
            "public": public_message,
            "signed_data": signed_data,
            "source": source,
            "raw": message["raw"],
        })

    @staticmethod
    def _encapsulated_bytes(encap_content_info):
        content = encap_content_info["content"]
        if content is None:
            return b""
        return as_bytes(content)

    def _certificate_ref(self, record, basis, detail=None):
        certificate = record["certificate"]
        ref = {
            "certificate_id": certificate["certificate_id"],
            "fingerprint_sha256": certificate["fingerprint_sha256"],
            "subject_dn": certificate["subject_dn"],
            "issuer_dn": certificate["issuer_dn"],
            "serial_number_hex": certificate["serial_number_hex"],
            "subject_key_identifier": certificate["subject_key_identifier"],
            "match_basis": basis,
        }
        if detail:
            ref["match_detail"] = detail
        return ref

    def _record_by_id(self, certificate_id):
        for fingerprint, record in self.certificates.items():
            if record["certificate"]["certificate_id"] == certificate_id:
                return record
        return None

    def _issuer_records(self, record):
        issuer_name = record["object"]["tbs_certificate"]["issuer"]
        authority_key = record["certificate"].get("authority_key_identifier")
        matches = []
        for fingerprint in self.certificate_order:
            candidate = self.certificates[fingerprint]
            reasons = []
            if candidate["object"]["tbs_certificate"]["subject"] == issuer_name:
                reasons.append("issuer_distinguished_name_match")
            candidate_ski = candidate["certificate"].get("subject_key_identifier")
            if authority_key and candidate_ski and authority_key == candidate_ski:
                reasons.append("authority_key_identifier_match")
            if reasons:
                matches.append((candidate, reasons))
        return matches

    def _signer_records(self, signer_info, cms_message):
        matches = []
        seen = set()
        sid = signer_info["sid"]
        sid_name = getattr(sid, "name", None)
        try:
            if sid_name == "issuer_and_serial_number":
                identifier = sid.chosen
                issuer_name = identifier["issuer"]
                serial = int(identifier["serial_number"].native)
                for fingerprint in self.certificate_order:
                    record = self.certificates[fingerprint]
                    certificate = record["object"]
                    if (
                        int(certificate["tbs_certificate"]["serial_number"].native) == serial
                        and certificate["tbs_certificate"]["issuer"] == issuer_name
                    ):
                        matches.append((record, ["signer_identifier_issuer_and_serial"]))
                        seen.add(record["certificate"]["certificate_id"])
            elif sid_name == "subject_key_identifier":
                key_identifier = as_bytes(sid.chosen.native).hex()
                for fingerprint in self.certificate_order:
                    record = self.certificates[fingerprint]
                    if record["certificate"].get("subject_key_identifier") == key_identifier:
                        matches.append((record, ["signer_identifier_subject_key_identifier"]))
                        seen.add(record["certificate"]["certificate_id"])
        except Exception:
            pass

        for certificate_id in cms_message["public"]["certificate_set_ids"]:
            record = self._record_by_id(certificate_id)
            if record is not None and certificate_id not in seen:
                matches.append((record, ["same_cms_certificate_set"]))
                seen.add(certificate_id)
        return matches

    def _certificates_referenced_by_text(self, texts):
        haystack = "\n".join(texts or []).lower()
        matches = []
        if not haystack.strip():
            return matches
        for fingerprint in self.certificate_order:
            record = self.certificates[fingerprint]
            certificate = record["certificate"]
            reasons = []
            if certificate["fingerprint_sha256"] in haystack:
                reasons.append("sha256_fingerprint_in_text")
            if certificate["serial_number_hex"] and certificate["serial_number_hex"] in haystack:
                reasons.append("serial_hex_in_text")
            if certificate["serial_number_decimal"] in haystack:
                reasons.append("serial_decimal_in_text")
            common_name = certificate.get("subject", {}).get("common_name")
            if isinstance(common_name, list):
                common_name = common_name[0] if common_name else None
            if isinstance(common_name, str) and len(common_name) >= 4 and common_name.lower() in haystack:
                reasons.append("subject_common_name_in_text")
            if reasons:
                matches.append((record, reasons))
        return matches

    def _extract_claims(self):
        for fingerprint in self.certificate_order:
            record = self.certificates[fingerprint]
            extensions = record["object"]["tbs_certificate"]["extensions"]
            if extensions is None:
                continue
            for index, extension in enumerate(extensions):
                self.claims.append(self._build_x509_claim(record, extension, index))

        for message in self.cms_messages:
            signed_data = message["signed_data"]
            if signed_data is None:
                continue
            for signer_index, signer_info in enumerate(signed_data["signer_infos"]):
                signer_matches = self._signer_records(signer_info, message)
                summary = self._signer_summary(signer_info, signer_index, signer_matches)
                message["public"]["signer_infos"].append(summary)
                groups = (
                    ("signed", signer_info["signed_attrs"], LAYER_CMS_SIGNED, "signed_attrs"),
                    ("unsigned", signer_info["unsigned_attrs"], LAYER_CMS_UNSIGNED, "unsigned_attrs"),
                )
                for group_name, attributes, layer, field_name in groups:
                    if attributes is None:
                        continue
                    for attribute_index, attribute in enumerate(attributes):
                        self.claims.append(self._build_cms_claim(
                            message, signer_index, group_name, field_name,
                            attribute_index, attribute, signer_matches, layer,
                        ))

    def _signer_summary(self, signer_info, signer_index, signer_matches):
        sid = signer_info["sid"]
        return {
            "signer_index": signer_index,
            "version": signer_info["version"].native,
            "sid_choice": getattr(sid, "name", None),
            "sid_native": jsonable(native_or_error(sid)),
            "digest_algorithm": {
                "oid": signer_info["digest_algorithm"]["algorithm"].dotted,
                "name": signer_info["digest_algorithm"]["algorithm"].native,
            },
            "signature_algorithm": {
                "oid": signer_info["signature_algorithm"]["algorithm"].dotted,
                "name": signer_info["signature_algorithm"]["algorithm"].native,
            },
            "signed_attribute_count": len(signer_info["signed_attrs"] or []),
            "unsigned_attribute_count": len(signer_info["unsigned_attrs"] or []),
            "signer_certificate_candidates": [
                self._certificate_ref(record, ";".join(reasons))
                for record, reasons in signer_matches
            ],
            "verification": None,
        }

    @staticmethod
    def _claim_id(*parts):
        return "claim-" + sha256_hex("\x1f".join(str(part) for part in parts))[:24]

    def _build_x509_claim(self, record, extension, extension_index):
        certificate = record["certificate"]
        oid = extension["extn_id"].dotted
        critical = bool(extension["critical"].native) if extension["critical"] is not None else False
        full_der = extension.dump()
        value_bytes = as_bytes(extension["extn_value"])
        native_value = native_or_error(extension["extn_value"])
        if isinstance(native_value, (bytes, bytearray)):
            try:
                native_value = _core.Any.load(value_bytes).native
            except Exception:
                native_value = {"raw_extension_value_hex": value_bytes.hex()}
        texts = extract_texts(native_value)
        purpose = build_purpose(oid, native_value, texts, self.usage_oid_names)
        candidate_refs = [self._certificate_ref(record, "claim_owner_extension_container")]
        for issuer_record, reasons in self._issuer_records(record):
            candidate_refs.append(self._certificate_ref(issuer_record, ";".join(reasons)))
        path = "Certificate.tbsCertificate.extensions[%d]" % extension_index
        claim_id = self._claim_id(certificate["certificate_id"], path, full_der)
        return {
            "claim_id": claim_id,
            "claim_type": "x509_extension",
            "source_layer": LAYER_CERT_EXTENSION,
            "source_family": FAMILY_CERTIFICATE,
            "source_ref": certificate["source_refs"][0],
            "all_source_refs": certificate["source_refs"],
            "location": {
                "asn1_path": path,
                "certificate_id": certificate["certificate_id"],
                "extension_index": extension_index,
            },
            "field_path": path,
            "oid": oid,
            "oid_name": extension_oid_name(oid),
            "critical": critical,
            "raw_field_hex": full_der.hex(),
            "raw_value_hex": value_bytes.hex(),
            "decoded": jsonable(native_value),
            "extracted_texts": texts,
            "purpose": purpose,
            "certificate_candidates": self._dedupe_refs(candidate_refs),
            "primary_certificate_id": certificate["certificate_id"],
            "verification": None,
            "evidentiary_class": "issued_certificate_declaration",
        }

    def _build_cms_claim(self, message, signer_index, group_name, field_name,
                         attribute_index, attribute, signer_matches, layer):
        oid = attribute["type"].dotted
        value_objects = list(attribute["values"])
        raw_values = [value.dump().hex() for value in value_objects]
        native_values = [native_or_error(value) for value in value_objects]
        texts = extract_texts(native_values)
        purpose = build_purpose(oid, native_values, texts, self.usage_oid_names)
        candidate_refs = [
            self._certificate_ref(record, ";".join(reasons))
            for record, reasons in signer_matches
        ]
        text_matches = self._certificates_referenced_by_text(texts)
        for record, reasons in text_matches:
            candidate_refs.append(self._certificate_ref(record, ";".join(reasons)))
        candidate_refs = self._dedupe_refs(candidate_refs)
        primary_id = text_matches[0][0]["certificate"]["certificate_id"] if text_matches else None

        path = "ContentInfo.content.SignedData.signerInfos[%d].%s[%d]" % (
            signer_index, field_name, attribute_index
        )
        claim_id = self._claim_id(message["public"]["cms_message_id"], path, attribute.dump())
        verification = None
        evidentiary_class = "outer_signed_corroboration"
        if group_name == "unsigned":
            verification = {
                "status": STATUS_UNSIGNED,
                "scope": "cms_unsigned_attributes",
                "reason": "unsignedAttrs are not covered by the SignerInfo signature",
            }
            evidentiary_class = "outer_unsigned_annotation"
        return {
            "claim_id": claim_id,
            "claim_type": "cms_%s_attribute" % group_name,
            "source_layer": layer,
            "source_family": FAMILY_OUTER_CMS,
            "source_ref": message["public"]["source_ref"],
            "location": {
                "asn1_path": path,
                "cms_message_id": message["public"]["cms_message_id"],
                "signer_index": signer_index,
                "attribute_group": group_name,
                "attribute_index": attribute_index,
            },
            "field_path": path,
            "oid": oid,
            "oid_name": attribute_oid_name(oid),
            "critical": None,
            "raw_field_hex": attribute.dump().hex(),
            "raw_value_hex": attribute["values"].dump().hex(),
            "raw_values_hex": raw_values,
            "decoded": jsonable(native_values),
            "extracted_texts": texts,
            "purpose": purpose,
            "certificate_candidates": candidate_refs,
            "primary_certificate_id": primary_id,
            "verification": verification,
            "evidentiary_class": evidentiary_class,
        }

    @staticmethod
    def _dedupe_refs(refs):
        result = []
        seen = set()
        for ref in refs:
            key = (ref.get("certificate_id"), ref.get("match_basis"))
            if key in seen:
                continue
            seen.add(key)
            result.append(ref)
        return result

    def _verify_certificates(self):
        for fingerprint in self.certificate_order:
            record = self.certificates[fingerprint]
            verification = self._verify_certificate(record)
            record["certificate"]["signature_verification"] = verification
            certificate_id = record["certificate"]["certificate_id"]
            for claim in self.claims:
                if claim["claim_type"] == "x509_extension" and claim["primary_certificate_id"] == certificate_id:
                    inherited = dict(verification)
                    inherited["inherited_from"] = "x509_certificate_signature"
                    claim["verification"] = inherited
                    if verification["status"] == STATUS_VERIFIED:
                        claim["evidentiary_class"] = "issued_certificate_declaration"
                    else:
                        claim["evidentiary_class"] = "unverified_issued_declaration"

    def _verify_certificate(self, record):
        if not self.verify_signatures:
            return {"status": STATUS_DISABLED, "scope": "x509_certificate_signature"}
        if not _CRYPTOGRAPHY_AVAILABLE:
            return {
                "status": STATUS_BACKEND_UNAVAILABLE,
                "scope": "x509_certificate_signature",
                "reason": "cryptography package is unavailable",
            }
        candidates = self._issuer_records(record)
        candidate_ids = [item["certificate"]["certificate_id"] for item, _reasons in candidates]
        if not candidates:
            return {
                "status": STATUS_UNVERIFIED,
                "scope": "x509_certificate_signature",
                "reason": "no issuer or self certificate candidate in package",
                "candidate_certificate_ids": [],
            }
        try:
            crypto_certificate = _crypto_x509.load_der_x509_certificate(record["raw"])
            signature = crypto_certificate.signature
            signed_bytes = crypto_certificate.tbs_certificate_bytes
        except Exception as exc:
            return {
                "status": STATUS_FAILED,
                "scope": "x509_certificate_signature",
                "reason": "cannot_load_certificate:%s" % exc,
                "candidate_certificate_ids": candidate_ids,
            }
        errors = []
        signature_algorithm = record["object"]["signature_algorithm"]
        for candidate, reasons in candidates:
            ok, reason = verify_signature_with_cryptography(
                candidate["raw"], signature, signed_bytes, signature_algorithm
            )
            if ok is True:
                return {
                    "status": STATUS_VERIFIED,
                    "scope": "x509_certificate_signature",
                    "verified_by_certificate_id": candidate["certificate"]["certificate_id"],
                    "candidate_certificate_ids": candidate_ids,
                    "match_reasons": reasons,
                    "signature_algorithm_oid": signature_algorithm["algorithm"].dotted,
                }
            errors.append({"certificate_id": candidate["certificate"]["certificate_id"], "reason": reason})
        return {
            "status": STATUS_FAILED,
            "scope": "x509_certificate_signature",
            "reason": "no candidate public key verified the certificate signature",
            "candidate_certificate_ids": candidate_ids,
            "verification_errors": errors,
        }

    def _verify_cms_messages(self):
        for message in self.cms_messages:
            signed_data = message["signed_data"]
            if signed_data is None:
                continue
            for signer_index, signer_info in enumerate(signed_data["signer_infos"]):
                result = self._verify_cms_signature(message, signer_info)
                message["public"]["signer_infos"][signer_index]["verification"] = result
                for claim in self.claims:
                    location = claim.get("location", {})
                    if location.get("cms_message_id") != message["public"]["cms_message_id"]:
                        continue
                    if location.get("signer_index") != signer_index:
                        continue
                    if claim["claim_type"] == "cms_signed_attribute":
                        claim_verification = dict(result)
                        claim_verification["inherited_from"] = "cms_signer_signature"
                        claim["verification"] = claim_verification
                        if result["status"] == STATUS_VERIFIED:
                            claim["evidentiary_class"] = "outer_signed_corroboration"
                        else:
                            claim["evidentiary_class"] = "unverified_signed_claim"
                    elif claim["claim_type"] == "cms_unsigned_attribute":
                        claim["verification"]["parent_cms_signature"] = {
                            "status": result["status"],
                            "verified_by_certificate_id": result.get("verified_by_certificate_id"),
                        }

    def _verify_cms_signature(self, message, signer_info):
        if not self.verify_signatures:
            return {"status": STATUS_DISABLED, "scope": "cms_signature"}
        if not _CRYPTOGRAPHY_AVAILABLE:
            return {
                "status": STATUS_BACKEND_UNAVAILABLE,
                "scope": "cms_signature",
                "reason": "cryptography package is unavailable",
            }

        signed_attrs = signer_info["signed_attrs"]
        signed_scope = "encapsulated_content"
        if signed_attrs is not None:
            attrs_der = signed_attrs.dump()
            if attrs_der and attrs_der[0] == 0xA0:
                signed_bytes = b"\x31" + attrs_der[1:]
            else:
                signed_bytes = attrs_der
            signed_scope = "signed_attrs_with_set_tag"
        else:
            signed_bytes = self._encapsulated_bytes(message["signed_data"]["encap_content_info"])

        content_bytes = self._encapsulated_bytes(message["signed_data"]["encap_content_info"])
        digest_algorithm = signer_info["digest_algorithm"]
        digest_name = digest_algorithm["algorithm"].native
        digest_match = None
        try:
            computed_digest = hashlib.new(digest_name, content_bytes).digest()
            for attribute in signed_attrs or []:
                if attribute["type"].native == "message_digest":
                    for value in attribute["values"]:
                        if as_bytes(value.native) == computed_digest:
                            digest_match = True
                        elif digest_match is None:
                            digest_match = False
        except Exception:
            digest_match = None

        content_type_match = None
        expected_content_type = message["signed_data"]["encap_content_info"]["content_type"].native
        for attribute in signed_attrs or []:
            if attribute["type"].native == "content_type":
                values = list(attribute["values"])
                if values:
                    content_type_match = values[0].native == expected_content_type

        candidates = self._signer_records(signer_info, message)
        candidate_ids = [record["certificate"]["certificate_id"] for record, _reasons in candidates]
        base_result = {
            "scope": "cms_signature",
            "signed_bytes_scope": signed_scope,
            "digest_algorithm_oid": digest_algorithm["algorithm"].dotted,
            "digest_algorithm_name": digest_name,
            "message_digest_match": digest_match,
            "content_type_match": content_type_match,
            "signer_certificate_candidate_ids": candidate_ids,
        }
        if not candidates:
            base_result.update({
                "status": STATUS_UNVERIFIED,
                "reason": "no signer certificate candidate in CMS set or package",
            })
            return base_result

        signature = as_bytes(signer_info["signature"])
        signature_algorithm = signer_info["signature_algorithm"]
        errors = []
        for record, reasons in candidates:
            ok, reason = verify_signature_with_cryptography(
                record["raw"], signature, signed_bytes, signature_algorithm, digest_name
            )
            if ok is True:
                base_result.update({
                    "status": STATUS_VERIFIED,
                    "verified_by_certificate_id": record["certificate"]["certificate_id"],
                    "match_reasons": reasons,
                    "signature_algorithm_oid": signature_algorithm["algorithm"].dotted,
                    "reason": None,
                })
                if digest_match is False or content_type_match is False:
                    base_result["integrity_warning"] = (
                        "CMS signature verifies, but signed content binding attribute does not match"
                    )
                return base_result
            errors.append({"certificate_id": record["certificate"]["certificate_id"], "reason": reason})
        base_result.update({
            "status": STATUS_FAILED,
            "reason": "no signer certificate verified the CMS signature",
            "verification_errors": errors,
        })
        return base_result

    def _description_view(self, claim):
        purpose = claim.get("purpose") or {}
        text = purpose.get("description")
        if not text:
            text = primary_text(claim.get("extracted_texts") or []) or claim["oid"]
        verification = claim.get("verification") or {}
        status = verification.get("status", STATUS_UNVERIFIED)
        if claim["claim_type"] == "x509_extension":
            family = FAMILY_CERTIFICATE
            reviewable = status == STATUS_VERIFIED
            role = "issued_certificate_declaration" if reviewable else "unverified_issued_declaration"
        elif claim["claim_type"] == "cms_signed_attribute":
            family = FAMILY_OUTER_CMS
            reviewable = False
            role = "outer_signed_corroboration" if status == STATUS_VERIFIED else "unverified_signed_claim"
        else:
            family = FAMILY_OUTER_CMS
            reviewable = False
            role = "outer_unsigned_annotation"
        source_ref = claim.get("source_ref") or {}
        return {
            "description_id": claim["claim_id"],
            "claim_id": claim["claim_id"],
            "text": text,
            "purpose": purpose,
            "source_layer": claim["source_layer"],
            "source_family": family,
            "claim_type": claim["claim_type"],
            "oid": claim["oid"],
            "oid_name": claim.get("oid_name"),
            "critical": claim.get("critical"),
            "field_path": claim["field_path"],
            "source_id": source_ref.get("source_id"),
            "source_path": source_ref.get("path"),
            "source_relative_path": source_ref.get("relative_path"),
            "raw_field_hex": claim.get("raw_field_hex"),
            "verification_status": status,
            "verification": verification,
            "evidentiary_role": role,
            "reviewable_as_certificate_use": reviewable,
            "cryptographically_verified_in_source_layer": status == STATUS_VERIFIED,
        }

    def _build_usage_profiles(self):
        profiles = {}
        order = []
        for fingerprint in self.certificate_order:
            certificate = self.certificates[fingerprint]["certificate"]
            certificate_id = certificate["certificate_id"]
            profiles[certificate_id] = {
                "certificate_id": certificate_id,
                "certificate": certificate,
                "usage_descriptions": [],
                "contrasts": [],
                "source_comparison": None,
            }
            order.append(certificate_id)

        for claim in self.claims:
            if not claim.get("purpose"):
                continue
            certificate_id = claim.get("primary_certificate_id")
            if certificate_id in profiles:
                profiles[certificate_id]["usage_descriptions"].append(self._description_view(claim))

        result = []
        for certificate_id in order:
            profile = profiles[certificate_id]
            descriptions = profile["usage_descriptions"]
            certificate_side = [item for item in descriptions if item["source_family"] == FAMILY_CERTIFICATE]
            outer_side = [item for item in descriptions if item["source_family"] == FAMILY_OUTER_CMS]
            reviewable_ids = [
                item["description_id"]
                for item in certificate_side
                if item["reviewable_as_certificate_use"]
            ]
            for outer in outer_side:
                alignment = self._purpose_alignment(certificate_side, outer)
                profile["contrasts"].append({
                    "contrast_id": "contrast-" + sha256_hex(certificate_id + outer["description_id"])[:16],
                    "certificate_description_ids": [item["description_id"] for item in certificate_side],
                    "outer_description_id": outer["description_id"],
                    "purpose_alignment": alignment,
                    "finding": self._contrast_finding(outer),
                })
            profile["source_comparison"] = self._comparison_summary(
                certificate_side, outer_side, reviewable_ids
            )
            if descriptions:
                result.append(profile)
        return result

    @staticmethod
    def _purpose_alignment(certificate_side, outer):
        def tokens(description):
            purpose = description.get("purpose") or {}
            values = list(purpose.get("labels") or [])
            values.extend(item.get("label") for item in purpose.get("purpose_oids") or [] if item)
            text = (description.get("text") or "").lower()
            values.extend(re.findall(r"[a-z0-9_]+", text))
            return set(value.lower() for value in values if value)

        certificate_tokens = set()
        for item in certificate_side:
            certificate_tokens.update(tokens(item))
        outer_tokens = tokens(outer)
        if certificate_tokens and outer_tokens and certificate_tokens.intersection(outer_tokens):
            return "overlapping"
        if certificate_side and outer:
            return "different_or_unmatched"
        return "unknown"

    @staticmethod
    def _contrast_finding(outer):
        if outer["claim_type"] == "cms_unsigned_attribute":
            return (
                "Outer CMS unsigned annotation is not covered by a signature; "
                "it is corroboration at most and must not be written into the "
                "signed X.509 certificate purpose."
            )
        if outer["verification_status"] != STATUS_VERIFIED:
            return (
                "Outer CMS usage attribute has no verifiable signature linkage; "
                "the claim is retained as unverified evidence and is not promoted."
            )
        return (
            "Outer CMS signed attribute is verifiable as a CMS signer statement, "
            "but it remains an outer-layer statement and is not an issued "
            "X.509 certificate-use declaration."
        )

    @staticmethod
    def _comparison_summary(certificate_side, outer_side, reviewable_ids):
        outer_unverified = [
            item["description_id"] for item in outer_side
            if item["verification_status"] in (STATUS_FAILED, STATUS_UNVERIFIED, STATUS_BACKEND_UNAVAILABLE)
        ]
        outer_unsigned = [
            item["description_id"] for item in outer_side
            if item["claim_type"] == "cms_unsigned_attribute"
        ]
        if reviewable_ids and outer_side:
            code = "ISSUED_CERTIFICATE_USE_VERIFIED_OUTER_LAYER_SEPARATED"
            conclusion = (
                "同一证书的用途被分层保存：X.509 扩展中的用途由证书签名保护并可回指签发候选；"
                "CMS 外层描述只作为外层旁证或待核声明，不得改写已签发证书的用途证词。"
            )
        elif reviewable_ids:
            code = "VERIFIED_ISSUED_CERTIFICATE_USE"
            conclusion = "Only the signed X.509 extension provides a reviewable certificate-use declaration."
        elif certificate_side and not reviewable_ids:
            code = "CERTIFICATE_DECLARATIONS_UNVERIFIED_RETAINED"
            conclusion = (
                "X.509 usage fields are inside signed certificate structures, but no candidate "
                "issuer key verified the certificate signature; the claims are retained separately."
            )
        elif outer_unverified:
            code = "UNVERIFIED_USAGE_CLAIM_RETAINED_SEPARATELY"
            conclusion = (
                "No verified certificate-use declaration is available; "
                "unverified signed claims are retained independently."
            )
        elif outer_unsigned:
            code = "OUTER_ANNOTATION_ONLY_NO_REVIEWABLE_CERTIFICATE_DECLARATION"
            conclusion = (
                "Only an unsigned outer CMS annotation was found; "
                "it cannot establish the certificate's issued purpose."
            )
        else:
            code = "NO_REVIEWABLE_USAGE_DECLARATION"
            conclusion = "No reviewable usage declaration was found across the parsed layers."
        return {
            "conclusion_code": code,
            "conclusion": conclusion,
            "verified_certificate_description_ids": reviewable_ids,
            "outer_description_ids": [item["description_id"] for item in outer_side],
            "outer_unsigned_description_ids": outer_unsigned,
            "unverified_description_ids": outer_unverified,
            "source_separation_rules": [
                "x509_extension values are part of the signed TBSCertificate "
                "and inherit certificate signature verification",
                "cms_signed_attribute values are covered by CMS signedAttrs "
                "only when the reconstructed SET encoding verifies",
                "cms_unsigned_attribute values are not covered by the SignerInfo signature",
                "Outer-layer text is never copied into an issued certificate statement",
            ],
        }

    @staticmethod
    def _is_unverified_signed_claim(claim):
        verification = claim.get("verification") or {}
        status = verification.get("status")
        if claim["claim_type"] in ("x509_extension", "cms_signed_attribute"):
            return status in (STATUS_FAILED, STATUS_UNVERIFIED, STATUS_BACKEND_UNAVAILABLE)
        return False

    def _report(self, usage_profiles, unverified_claims):
        verified_cert_use = 0
        outer_corroboration = 0
        for profile in usage_profiles:
            for description in profile["usage_descriptions"]:
                if description["reviewable_as_certificate_use"]:
                    verified_cert_use += 1
                if (
                    description["source_family"] == FAMILY_OUTER_CMS
                    and description["verification_status"] == STATUS_VERIFIED
                ):
                    outer_corroboration += 1
        return {
            "schema": SCHEMA,
            "analyzer": "asn1crypto.usage_attribution",
            "input": {"paths": self.input_paths, "source_count": len(self.sources)},
            "sources": self.sources,
            "certificates": [self.certificates[fp]["certificate"] for fp in self.certificate_order],
            "cms_messages": [message["public"] for message in self.cms_messages],
            "claims": self.claims,
            "usage_profiles": usage_profiles,
            "unverified_claims": unverified_claims,
            "parse_errors": self.parse_errors,
            "summary": {
                "source_count": len(self.sources),
                "certificate_count": len(self.certificate_order),
                "cms_message_count": len(self.cms_messages),
                "claim_count": len(self.claims),
                "usage_profile_count": len(usage_profiles),
                "verified_certificate_use_description_count": verified_cert_use,
                "verified_outer_signed_description_count": outer_corroboration,
                "unverified_signed_claim_count": len(unverified_claims),
                "parse_error_count": len(self.parse_errors),
                "cryptography_backend_available": _CRYPTOGRAPHY_AVAILABLE,
            },
            "evidentiary_scope": (
                "Signature linkage and source provenance only; no trust anchor, "
                "chain path, revocation or current validity decision is made."
            ),
        }


def analyze_paths(paths, verify_signatures=True, usage_oid_names=None):
    return UsageAttributionAnalyzer(verify_signatures, usage_oid_names).analyze_paths(list(paths))


def analyze_path(path, verify_signatures=True, usage_oid_names=None):
    return analyze_paths([path], verify_signatures, usage_oid_names)


def analyze_bytes(data, source_path="<bytes>", verify_signatures=True, usage_oid_names=None):
    return UsageAttributionAnalyzer(verify_signatures, usage_oid_names).analyze_bytes(data, source_path)


def render_json(report):
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)


def _short(value, length=72):
    text = str(value)
    return text if len(text) <= length else text[:length] + "..."


def render_markdown(report):
    bt = chr(96)
    lines = []
    summary = report["summary"]
    lines.append("# CMS/X.509 用途来源对照报告")
    lines.append("")
    lines.append("- Schema: %s%s%s" % (bt, report["schema"], bt))
    lines.append("- 输入: %s%s%s" % (bt, ", ".join(report["input"]["paths"]), bt))
    lines.append(
        "- 计数: 来源 %(source_count)s，证书 %(certificate_count)s，CMS %(cms_message_count)s，"
        "字段 %(claim_count)s，待核签署声明 %(unverified_signed_claim_count)s" % summary
    )
    lines.append("- 证据边界: %s" % report["evidentiary_scope"])
    lines.append("")

    lines.append("## 来源层")
    lines.append("")
    lines.append("| Source ID | 文件/成员 | 编码 | SHA-256 |")
    lines.append("| --- | --- | --- | --- |")
    for source in report["sources"]:
        location = source.get("relative_path") or source.get("path") or "<bytes>"
        if source.get("member"):
            location = "%s!%s" % (source.get("path"), source["member"])
        lines.append(
            "| %s%s%s | %s | %s | %s%s%s |" % (
                bt, source["source_id"], bt,
                _short(location, 100).replace("|", "\\|"),
                source["encoding"],
                bt, source["sha256"][:16], bt,
            )
        )
    lines.append("")

    lines.append("## 关联证书候选")
    lines.append("")
    lines.append("| Certificate ID | Subject | Issuer | Serial | SHA-256 |")
    lines.append("| --- | --- | --- | --- | --- |")
    for certificate in report["certificates"]:
        lines.append(
            "| %s%s%s | %s | %s | %s%s%s | %s%s%s |" % (
                bt, certificate["certificate_id"][:24], bt,
                _short(certificate.get("subject_dn"), 48).replace("|", "\\|"),
                _short(certificate.get("issuer_dn"), 48).replace("|", "\\|"),
                bt, _short(certificate.get("serial_number_hex"), 24), bt,
                bt, certificate["fingerprint_sha256"][:16], bt,
            )
        )
    lines.append("")

    lines.append("## 同一证书的用途对照")
    lines.append("")
    if not report["usage_profiles"]:
        lines.append("未发现带用途语义的字段。")
        lines.append("")
    for profile in report["usage_profiles"]:
        certificate = profile["certificate"]
        lines.append("### %s" % (certificate.get("subject_dn") or certificate["certificate_id"]))
        lines.append("")
        lines.append("证书: %s%s%s；指纹 %s%s%s" % (
            bt, certificate["certificate_id"], bt, bt, certificate["fingerprint_sha256"], bt
        ))
        lines.append("")
        lines.append("| 用途描述 | 来源层 | OID | 核验 | 可复核证书声明 | Claim |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for description in profile["usage_descriptions"]:
            lines.append(
                "| %s | %s%s%s | %s%s%s | %s | %s | %s%s%s |" % (
                    _short(description["text"], 80).replace("|", "\\|"),
                    bt, description["source_layer"], bt,
                    bt, description["oid"], bt,
                    description["verification_status"],
                    "是" if description["reviewable_as_certificate_use"] else "否",
                    bt, description["claim_id"][:24], bt,
                )
            )
        comparison = profile["source_comparison"]
        lines.append("")
        lines.append("- 结论码: %s%s%s" % (bt, comparison["conclusion_code"], bt))
        lines.append("- 对照结论: %s" % comparison["conclusion"])
        for contrast in profile["contrasts"]:
            lines.append(
                "- 对照 %s%s%s → 外层 %s%s%s：%s" % (
                    bt, contrast["contrast_id"], bt,
                    bt, contrast["outer_description_id"][:24], bt,
                    contrast["finding"],
                )
            )
        lines.append("")

    lines.append("## 原始字段回指")
    lines.append("")
    for claim in report["claims"]:
        source_ref = claim.get("source_ref") or {}
        lines.append("### %s%s%s" % (bt, claim["claim_id"], bt))
        lines.append("")
        lines.append("- 来源层: %s%s%s" % (bt, claim["source_layer"], bt))
        lines.append("- 回指: %s / %s / %s" % (
            source_ref.get("source_id"), source_ref.get("path"), claim.get("field_path")
        ))
        lines.append("- OID: %s%s%s (%s); critical=%s" % (
            bt, claim["oid"], bt, claim.get("oid_name"), claim.get("critical")
        ))
        if claim.get("purpose"):
            lines.append("- 用途语义: %s" % claim["purpose"].get("description"))
        verification = claim.get("verification") or {}
        lines.append("- 核验状态: %s %s" % (verification.get("status"), verification.get("reason") or ""))
        lines.append("- 原始字段 DER: %s%s%s" % (bt, claim.get("raw_field_hex", ""), bt))
        decoded = json.dumps(claim.get("decoded"), ensure_ascii=False)
        lines.append("- 解码值: %s" % _short(decoded, 500))
        candidates = claim.get("certificate_candidates") or []
        if candidates:
            lines.append("- 关联证书候选:")
            for candidate in candidates:
                lines.append(
                    "  - %s%s%s %s (%s)" % (
                        bt, candidate["certificate_id"][:24], bt,
                        candidate.get("subject_dn"), candidate.get("match_basis"),
                    )
                )
        lines.append("")

    lines.append("## 无法验证的签署声明（独立留存）")
    lines.append("")
    if not report["unverified_claims"]:
        lines.append("无。")
    for claim in report["unverified_claims"]:
        description = (claim.get("purpose") or {}).get("description")
        if not description:
            description = primary_text(claim.get("extracted_texts") or []) or ""
        lines.append("- %s%s%s %s%s%s OID %s：%s；原始字段 %s%s%s" % (
            bt, claim["claim_id"], bt,
            bt, claim["source_layer"], bt,
            claim["oid"], description, bt, claim.get("raw_field_hex", ""), bt,
        ))
    lines.append("")

    if report["parse_errors"]:
        lines.append("## 解析错误")
        lines.append("")
        for error in report["parse_errors"]:
            lines.append("- %s" % json.dumps(error, ensure_ascii=False))
        lines.append("")
    return "\n".join(lines)


def _parse_usage_oid(values):
    usage_oid_names = {}
    for value in values or []:
        if "=" not in value:
            raise ValueError("usage OID must be OID=label, got %r" % value)
        oid, label = value.split("=", 1)
        oid = oid.strip()
        if not _OID_RE.match(oid):
            raise ValueError("invalid dotted OID in --usage-oid: %r" % oid)
        usage_oid_names[oid] = label.strip()
    return usage_oid_names


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Attribute CMS/X.509 usage claims to signed certificate or outer CMS layers."
    )
    parser.add_argument("package", nargs="+", help="Offline certificate package file or directory")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", "-o", help="Write the report to this file instead of stdout")
    parser.add_argument("--no-verify", action="store_true", help="Skip cryptographic signature checks")
    parser.add_argument(
        "--usage-oid", action="append", default=[],
        help="Additional usage OID mapping in OID=label form; may be repeated",
    )
    args = parser.parse_args(argv)
    report = analyze_paths(
        args.package,
        verify_signatures=not args.no_verify,
        usage_oid_names=_parse_usage_oid(args.usage_oid),
    )
    rendered = render_json(report) if args.format == "json" else render_markdown(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

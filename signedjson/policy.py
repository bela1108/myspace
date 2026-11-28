# -*- coding: utf-8 -*-

"""Scope-aware approval decisions for signed release records.

The functions in :mod:`signedjson.sign` establish that a record is
cryptographically signed.  This module adds the local governance policy on top
of that check: a trusted key may only approve the products listed in its scope,
and a department's approval can be withdrawn for one product without changing
any other product's decision.

Legacy records (records without a product scope, or records signed by an old
key whose expiry metadata is no longer authoritative) are never silently
accepted or revoked.  They are returned as ``manual_review`` items so an
operator can inspect them.
"""

import argparse
import json
import os
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from signedjson.key import (
    decode_verify_key_base64,
    encode_verify_key_base64,
    generate_signing_key,
    get_verify_key,
)
from signedjson.sign import (
    SignatureVerifyException,
    sign_json,
    signature_ids,
    verify_signed_json,
)

JsonDict = Dict[str, Any]

try:
    _STRING_TYPES = (basestring,)  # type: ignore[name-defined]  # noqa: F821
except NameError:
    _STRING_TYPES = (str,)

DECISION_ACCEPTED = "accepted"
DECISION_REVOKED = "revoked"
DECISION_REJECTED = "rejected"
DECISION_MANUAL_REVIEW = "manual_review"
DECISION_INVALID = "invalid"

DECISIONS = (
    DECISION_ACCEPTED,
    DECISION_REVOKED,
    DECISION_REJECTED,
    DECISION_MANUAL_REVIEW,
    DECISION_INVALID,
)


class PolicyError(Exception):
    """Base class for approval-policy configuration errors."""


class UnknownKeyError(PolicyError):
    """A signing key referenced by the policy could not be decoded."""


def _normalize_products(products):
    # type: (Optional[Iterable[str]]) -> Optional[frozenset]
    if products is None:
        return None
    if isinstance(products, _STRING_TYPES):
        return frozenset([products])
    return frozenset(products)


class TrustedKey(object):
    """A verify key together with the product scope it is allowed to approve."""

    def __init__(self, verify_key, products=None, legacy=None):
        # type: (Any, Optional[Iterable[str]], Optional[bool]) -> None
        self.verify_key = verify_key
        self.key_id = "%s:%s" % (verify_key.alg, verify_key.version)
        self.products = _normalize_products(products)

        if legacy is None:
            legacy = bool(getattr(verify_key, "expired", 0))
        self.legacy = bool(legacy)

    def allows(self, product):
        # type: (str) -> bool
        return self.products is None or product in self.products

    def __repr__(self):
        return "TrustedKey(key_id=%r, products=%r, legacy=%r)" % (
            self.key_id,
            self.products,
            self.legacy,
        )


class Revocation(object):
    """A department/product approval withdrawal.

    ``product=None`` means every product for that department, and
    ``key_id=None`` means every key held by the department once that key is
    otherwise trusted.  The normal use is a department plus one product.
    """

    def __init__(self, department, product=None, key_id=None, reason=None):
        # type: (str, Optional[str], Optional[str], Optional[str]) -> None
        if not department:
            raise PolicyError("A revocation needs a department")
        self.department = department
        self.product = product
        self.key_id = key_id
        self.reason = reason or "approval withdrawn by governance"

    def matches(self, department, product, key_id=None):
        # type: (str, str, Optional[str]) -> bool
        if self.department != department:
            return False
        if self.product is not None and self.product != product:
            return False
        if self.key_id is not None and self.key_id != key_id:
            return False
        return True

    def to_dict(self):
        # type: () -> JsonDict
        return {
            "department": self.department,
            "product": self.product,
            "key_id": self.key_id,
            "reason": self.reason,
        }

    def __repr__(self):
        return "Revocation(department=%r, product=%r, key_id=%r)" % (
            self.department,
            self.product,
            self.key_id,
        )


class Evaluation(object):
    """The policy decision for one signed release record."""

    def __init__(
        self,
        decision,
        record,
        reason,
        department=None,
        product=None,
        key_id=None,
        record_id=None,
    ):
        # type: (str, JsonDict, str, Optional[str], Optional[str], Optional[str], Optional[str]) -> None
        if decision not in DECISIONS:
            raise ValueError("Unknown decision %r" % (decision,))
        self.decision = decision
        self.record = record
        self.reason = reason
        self.department = department
        self.product = product
        self.key_id = key_id
        self.record_id = record_id

    @property
    def affected(self):
        # type: () -> bool
        return self.decision == DECISION_REVOKED

    @property
    def needs_manual_review(self):
        # type: () -> bool
        return self.decision == DECISION_MANUAL_REVIEW

    def to_dict(self):
        # type: () -> JsonDict
        return {
            "record_id": self.record_id,
            "decision": self.decision,
            "reason": self.reason,
            "department": self.department,
            "product": self.product,
            "key_id": self.key_id,
            "record": self.record,
        }

    def __repr__(self):
        return "Evaluation(record_id=%r, decision=%r, product=%r)" % (
            self.record_id,
            self.decision,
            self.product,
        )


class AuditReport(object):
    """The result of applying a policy to a collection of records."""

    def __init__(self, evaluations):
        # type: (Iterable[Evaluation]) -> None
        self.evaluations = list(evaluations)

    def _select(self, decision):
        # type: (str) -> List[Evaluation]
        return [e for e in self.evaluations if e.decision == decision]

    @property
    def affected(self):
        # type: () -> List[Evaluation]
        return self._select(DECISION_REVOKED)

    @property
    def manual_review(self):
        # type: () -> List[Evaluation]
        return self._select(DECISION_MANUAL_REVIEW)

    @property
    def still_valid(self):
        # type: () -> List[Evaluation]
        return self._select(DECISION_ACCEPTED)

    @property
    def accepted(self):
        # type: () -> List[Evaluation]
        return self.still_valid

    @property
    def rejected(self):
        # type: () -> List[Evaluation]
        return self._select(DECISION_REJECTED)

    @property
    def invalid(self):
        # type: () -> List[Evaluation]
        return self._select(DECISION_INVALID)

    @property
    def affected_records(self):
        # type: () -> List[JsonDict]
        return [evaluation.record for evaluation in self.affected]

    @property
    def manual_review_records(self):
        # type: () -> List[JsonDict]
        return [evaluation.record for evaluation in self.manual_review]

    @property
    def still_valid_records(self):
        # type: () -> List[JsonDict]
        return [evaluation.record for evaluation in self.still_valid]

    def to_dict(self):
        # type: () -> JsonDict
        groups = dict((decision, self._select(decision)) for decision in DECISIONS)
        return {
            "summary": dict(
                (decision, len(groups[decision])) for decision in DECISIONS
            ),
            "affected": [e.to_dict() for e in groups[DECISION_REVOKED]],
            "manual_review": [e.to_dict() for e in groups[DECISION_MANUAL_REVIEW]],
            "still_valid": [e.to_dict() for e in groups[DECISION_ACCEPTED]],
            "scope_rejected": [e.to_dict() for e in groups[DECISION_REJECTED]],
            "invalid": [e.to_dict() for e in groups[DECISION_INVALID]],
        }

    def format_text(self):
        # type: () -> str
        lines = [
            "Approval audit: %d affected, %d pending manual review, "
            "%d still valid, %d scope-rejected, %d invalid"
            % (
                len(self.affected),
                len(self.manual_review),
                len(self.still_valid),
                len(self.rejected),
                len(self.invalid),
            )
        ]
        sections = (
            ("Affected releases", self.affected),
            ("Manual review", self.manual_review),
            ("Still valid", self.still_valid),
            ("Scope rejected", self.rejected),
            ("Invalid", self.invalid),
        )
        for title, evaluations in sections:
            if not evaluations:
                continue
            lines.append("")
            lines.append("%s:" % title)
            for evaluation in evaluations:
                lines.append(
                    "- %s [%s/%s] %s"
                    % (
                        evaluation.record_id or "<no record id>",
                        evaluation.department or "<unknown department>",
                        evaluation.product or "<no product scope>",
                        evaluation.reason,
                    )
                )
        return "\n".join(lines)


class ReleaseApprovalPolicy(object):
    """Local signature policy for product-scoped release approvals."""

    def __init__(
        self,
        scope_field="product",
        department_field="department",
        record_id_field="record_id",
    ):
        # type: (str, str, str) -> None
        self.scope_field = scope_field
        self.department_field = department_field
        self.record_id_field = record_id_field
        self._keys = {}  # type: Dict[Tuple[str, str], TrustedKey]
        self._revocations = []  # type: List[Revocation]

    def trust_key(self, department, verify_key, products=None, legacy=None):
        # type: (str, Any, Optional[Iterable[str]], Optional[bool]) -> TrustedKey
        """Trust ``verify_key`` for ``department`` within ``products``.

        ``products=None`` means the key is not product-restricted.  An empty
        collection denies every product.  ``legacy`` defaults to the key's
        expiry metadata; legacy keys are sent to manual review instead of
        being treated as current approval authority.
        """
        if not department:
            raise PolicyError("A trusted key needs a department")
        trusted = TrustedKey(verify_key, products=products, legacy=legacy)
        self._keys[(department, trusted.key_id)] = trusted
        return trusted

    add_key = trust_key
    add_trusted_key = trust_key

    def revoke(self, department, product=None, key_id=None, reason=None):
        # type: (str, Optional[str], Optional[str], Optional[str]) -> Revocation
        """Withdraw a department's approval for one product.

        A product-specific revocation only changes decisions for that product.
        Passing ``key_id`` narrows the withdrawal to one key while ``None``
        applies to every key the department has for that product.
        """
        revocation = Revocation(
            department, product=product, key_id=key_id, reason=reason
        )
        self._revocations = [
            existing
            for existing in self._revocations
            if not (
                existing.department == revocation.department
                and existing.product == revocation.product
                and existing.key_id == revocation.key_id
            )
        ]
        self._revocations.append(revocation)
        return revocation

    def revoke_product(self, department, product, reason=None):
        # type: (str, str, Optional[str]) -> Revocation
        return self.revoke(department, product=product, reason=reason)

    withdraw = revoke
    revoke_approval = revoke

    def is_revoked(self, department, product, key_id=None):
        # type: (str, str, Optional[str]) -> Tuple[bool, Optional[Revocation]]
        for revocation in self._revocations:
            if revocation.matches(department, product, key_id=key_id):
                return True, revocation
        return False, None

    def _record_id(self, record):
        # type: (JsonDict) -> Optional[str]
        value = record.get(self.record_id_field)
        if value is None:
            return None
        return str(value)

    def evaluate(self, record, signature_name=None):
        # type: (JsonDict, Optional[str]) -> Evaluation
        """Verify one record and apply scope and revocation constraints."""
        if not isinstance(record, dict):
            return Evaluation(
                DECISION_INVALID,
                {},
                "release record is not a JSON object",
            )

        record_id = self._record_id(record)
        department = signature_name or record.get(self.department_field)
        product = record.get(self.scope_field)

        if not department:
            signature_names = list(record.get("signatures", {}).keys())
            if len(signature_names) == 1:
                department = signature_names[0]

        if not department:
            return Evaluation(
                DECISION_INVALID,
                record,
                "release record does not identify a signing department",
                product=product,
                record_id=record_id,
            )

        department = str(department)

        if record.get("legacy") is True:
            return Evaluation(
                DECISION_MANUAL_REVIEW,
                record,
                "record is marked legacy; manual verification required",
                department=department,
                product=product,
                record_id=record_id,
            )

        if product is None:
            return Evaluation(
                DECISION_MANUAL_REVIEW,
                record,
                "legacy entry has no %s scope; manual verification required"
                % self.scope_field,
                department=department,
                record_id=record_id,
            )

        product = str(product)
        try:
            candidate_key_ids = signature_ids(record, department)
        except Exception:
            candidate_key_ids = []

        if not candidate_key_ids:
            return Evaluation(
                DECISION_INVALID,
                record,
                "no supported signature for department %r" % department,
                department=department,
                product=product,
                record_id=record_id,
            )

        trusted_candidates = []
        scope_denied = []
        for key_id in candidate_key_ids:
            trusted = self._keys.get((department, key_id))
            if trusted is None:
                continue
            if not trusted.allows(product):
                scope_denied.append(trusted)
                continue
            trusted_candidates.append(trusted)

        if not trusted_candidates:
            if scope_denied:
                return Evaluation(
                    DECISION_REJECTED,
                    record,
                    "product %r is outside the trusted key scope for %r"
                    % (product, department),
                    department=department,
                    product=product,
                    record_id=record_id,
                )
            return Evaluation(
                DECISION_INVALID,
                record,
                "no trusted key for department %r" % department,
                department=department,
                product=product,
                record_id=record_id,
            )

        valid = []  # type: List[TrustedKey]
        for trusted in trusted_candidates:
            try:
                verify_signed_json(
                    record,
                    department,
                    trusted.verify_key,
                    scope=trusted.products,
                    scope_field=self.scope_field,
                )
            except SignatureVerifyException:
                continue
            valid.append(trusted)

        if not valid:
            return Evaluation(
                DECISION_INVALID,
                record,
                "no trusted signature could be verified for %r" % department,
                department=department,
                product=product,
                record_id=record_id,
            )

        accepted = []
        revoked = []
        legacy = []
        for trusted in valid:
            is_revoked, revocation = self.is_revoked(
                department, product, key_id=trusted.key_id
            )
            if trusted.legacy:
                legacy.append(trusted)
            elif is_revoked and revocation is not None:
                revoked.append((trusted, revocation))
            else:
                accepted.append(trusted)

        if accepted:
            return Evaluation(
                DECISION_ACCEPTED,
                record,
                "signature valid and product is in the key scope",
                department=department,
                product=product,
                key_id=accepted[0].key_id,
                record_id=record_id,
            )

        if legacy:
            return Evaluation(
                DECISION_MANUAL_REVIEW,
                record,
                "legacy key signature for an old entry; manual verification required",
                department=department,
                product=product,
                key_id=legacy[0].key_id,
                record_id=record_id,
            )

        trusted, revocation = revoked[0]
        return Evaluation(
            DECISION_REVOKED,
            record,
            revocation.reason,
            department=department,
            product=product,
            key_id=trusted.key_id,
            record_id=record_id,
        )

    verify = evaluate

    def accepts(self, record, signature_name=None):
        # type: (JsonDict, Optional[str]) -> bool
        evaluation = self.evaluate(record, signature_name=signature_name)
        return evaluation.decision == DECISION_ACCEPTED

    def audit(self, records, signature_name=None):
        # type: (Iterable[JsonDict], Optional[str]) -> AuditReport
        return AuditReport(
            self.evaluate(record, signature_name=signature_name)
            for record in records
        )

    def revocations(self):
        # type: () -> List[JsonDict]
        return [revocation.to_dict() for revocation in self._revocations]


def _signed_record(record, department, signing_key):
    # type: (JsonDict, str, Any) -> JsonDict
    return sign_json(dict(record), department, signing_key)


def _make_output_dir(path):
    # type: (str) -> None
    try:
        os.makedirs(path)
    except OSError:
        if not os.path.isdir(path):
            raise


def build_demo(output_dir=None):
    # type: (Optional[str]) -> JsonDict
    """Build the two-product revocation example and optionally write it out."""
    signing_key = generate_signing_key("test-2026")
    verify_key = get_verify_key(signing_key)

    old_signing_key = generate_signing_key("old-2020")
    old_verify_key = get_verify_key(old_signing_key)
    old_verify_key.expired = 1577836800

    alpha = _signed_record(
        {
            "record_id": "approval-alpha-001",
            "department": "test",
            "product": "alpha",
            "release": "alpha-1.0",
            "approved": True,
        },
        "test",
        signing_key,
    )
    beta = _signed_record(
        {
            "record_id": "approval-beta-001",
            "department": "test",
            "product": "beta",
            "release": "beta-1.0",
            "approved": True,
        },
        "test",
        signing_key,
    )
    legacy_scope = _signed_record(
        {
            "record_id": "approval-legacy-scope-001",
            "department": "test",
            "release": "legacy-0.9",
            "approved": True,
        },
        "test",
        signing_key,
    )
    legacy_key = _signed_record(
        {
            "record_id": "approval-legacy-key-001",
            "department": "test",
            "product": "alpha",
            "release": "alpha-0.9",
            "approved": True,
        },
        "test",
        old_signing_key,
    )

    policy = ReleaseApprovalPolicy()
    policy.trust_key("test", verify_key, products=["alpha", "beta"])
    policy.trust_key("test", old_verify_key, products=["alpha"])
    policy.revoke(
        "test",
        "alpha",
        reason="security governance withdrew the test approval for alpha",
    )

    records = [alpha, beta, legacy_scope, legacy_key]
    report = policy.audit(records)
    policy_document = {
        "keys": [
            {
                "department": "test",
                "key_id": "ed25519:test-2026",
                "key": encode_verify_key_base64(verify_key),
                "products": ["alpha", "beta"],
            },
            {
                "department": "test",
                "key_id": "ed25519:old-2020",
                "key": encode_verify_key_base64(old_verify_key),
                "products": ["alpha"],
                "legacy": True,
            },
        ],
        "revocations": policy.revocations(),
    }
    payload = {
        "test_key_id": "%s:%s" % (verify_key.alg, verify_key.version),
        "same_key_products": [
            {"product": "alpha", "decision": policy.evaluate(alpha).decision},
            {"product": "beta", "decision": policy.evaluate(beta).decision},
        ],
        "revocations": policy.revocations(),
        "policy": policy_document,
        "records": records,
        "audit": report.to_dict(),
    }

    if output_dir is not None:
        _make_output_dir(output_dir)
        with open(os.path.join(output_dir, "release-records.json"), "w") as handle:
            json.dump(records, handle, indent=2, sort_keys=True)
            handle.write("\n")
        with open(os.path.join(output_dir, "audit-report.json"), "w") as handle:
            json.dump(payload["audit"], handle, indent=2, sort_keys=True)
            handle.write("\n")
        with open(os.path.join(output_dir, "policy.json"), "w") as handle:
            json.dump(policy_document, handle, indent=2, sort_keys=True)
            handle.write("\n")

    return payload


def _load_json(path):
    # type: (str) -> Any
    with open(path, "r") as handle:
        return json.load(handle)


def _policy_from_config(config):
    # type: (JsonDict) -> ReleaseApprovalPolicy
    policy = ReleaseApprovalPolicy(
        scope_field=config.get("scope_field", "product"),
        department_field=config.get("department_field", "department"),
        record_id_field=config.get("record_id_field", "record_id"),
    )

    keys = config.get("keys", [])
    if isinstance(keys, dict):
        flattened = []
        for department, entries in keys.items():
            for entry in entries:
                entry = dict(entry)
                entry.setdefault("department", department)
                flattened.append(entry)
        keys = flattened

    for entry in keys:
        try:
            key_id = entry["key_id"]
            key_base64 = entry["key"]
            algorithm, version = key_id.split(":", 1)
            verify_key = decode_verify_key_base64(algorithm, version, key_base64)
        except (KeyError, ValueError) as error:
            raise UnknownKeyError("Invalid trusted key entry: %s" % (error,))
        policy.trust_key(
            entry["department"],
            verify_key,
            products=entry.get("products"),
            legacy=entry.get("legacy"),
        )

    for entry in config.get("revocations", []):
        policy.revoke(
            entry["department"],
            product=entry.get("product"),
            key_id=entry.get("key_id"),
            reason=entry.get("reason"),
        )

    return policy


def _format_audit_dict(audit):
    # type: (JsonDict) -> str
    summary = audit.get("summary", {})
    lines = [
        "Approval audit: %d affected, %d pending manual review, "
        "%d still valid, %d scope-rejected, %d invalid"
        % (
            summary.get(DECISION_REVOKED, 0),
            summary.get(DECISION_MANUAL_REVIEW, 0),
            summary.get(DECISION_ACCEPTED, 0),
            summary.get(DECISION_REJECTED, 0),
            summary.get(DECISION_INVALID, 0),
        )
    ]
    sections = (
        ("Affected releases", "affected"),
        ("Manual review", "manual_review"),
        ("Still valid", "still_valid"),
        ("Scope rejected", "scope_rejected"),
        ("Invalid", "invalid"),
    )
    for title, key in sections:
        entries = audit.get(key, [])
        if not entries:
            continue
        lines.append("")
        lines.append("%s:" % title)
        for entry in entries:
            lines.append(
                "- %s [%s/%s] %s"
                % (
                    entry.get("record_id") or "<no record id>",
                    entry.get("department") or "<unknown department>",
                    entry.get("product") or "<no product scope>",
                    entry.get("reason"),
                )
            )
    return "\n".join(lines)


def _emit(payload, output=None, output_format="json"):
    # type: (Any, Optional[str], str) -> None
    if output_format == "text" and isinstance(payload, AuditReport):
        rendered = payload.format_text()
    elif output_format == "text" and isinstance(payload, dict) and "audit" in payload:
        rendered = _format_audit_dict(payload["audit"])
    else:
        rendered = json.dumps(payload, indent=2, sort_keys=True)

    if output is None:
        print(rendered)
    else:
        with open(output, "w") as handle:
            handle.write(rendered)
            handle.write("\n")


def build_parser():
    # type: () -> argparse.ArgumentParser
    parser = argparse.ArgumentParser(
        prog="python -m signedjson.policy",
        description="Apply product-scoped approval rules to signed release records.",
    )
    subparsers = parser.add_subparsers(dest="command")

    demo = subparsers.add_parser(
        "demo",
        help="run the same-key/two-product revocation example",
    )
    demo.add_argument(
        "--output",
        help="directory for release-records.json and audit-report.json",
    )
    demo.add_argument("--format", choices=("json", "text"), default="json")

    audit = subparsers.add_parser(
        "audit",
        help="audit a JSON record file using a local policy file",
    )
    audit.add_argument(
        "--records",
        required=True,
        help="JSON list or object with a records list",
    )
    audit.add_argument("--policy", required=True, help="JSON policy configuration")
    audit.add_argument("--output", help="write the audit report to this file")
    audit.add_argument("--format", choices=("json", "text"), default="json")

    return parser


def main(argv=None):
    # type: (Optional[Sequence[str]]) -> int
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo":
        payload = build_demo(args.output)
        if args.format == "text":
            print(
                "Test key %s signed both products; alpha is revoked and beta "
                "is still valid." % payload["test_key_id"]
            )
            print(_format_audit_dict(payload["audit"]))
        else:
            _emit(payload, output=None, output_format="json")
        return 0

    if args.command == "audit":
        records_document = _load_json(args.records)
        if isinstance(records_document, dict):
            records = records_document.get("records", [])
        else:
            records = records_document
        policy = _policy_from_config(_load_json(args.policy))
        report = policy.audit(records)
        if args.format == "text":
            rendered = report.format_text()
            if args.output:
                with open(args.output, "w") as handle:
                    handle.write(rendered)
                    handle.write("\n")
            else:
                print(rendered)
        else:
            _emit(report.to_dict(), output=args.output, output_format="json")
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())

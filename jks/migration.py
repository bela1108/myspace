# vim: set et ai ts=4 sts=4 sw=4:
"""Offline trust-store migration ledger.

This module is deliberately offline: it reads JSON manifests, approval
records, and local Java keystore files only. It never opens sockets, shells
out to ``keytool``, or contacts a running service.

The ledger is built around public certificate fingerprints. Private keys and
secret keys are never decrypted or exported, and store passwords are never
included in reports. A generation's trust set consists of its trusted
certificate entries, i.e. the certificates that Java would use as trust
anchors.
"""

from __future__ import print_function

import argparse
import datetime
import hashlib
import json
import os
import re
import sys

import jks


LEDGER_VERSION = 1
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")

try:
    _STRING_TYPES = (str, unicode)
except NameError:  # Python 3
    _STRING_TYPES = (str,)


class ManifestError(Exception):
    """Raised when a ledger manifest is structurally invalid."""


def sha256_fingerprint(der_bytes):
    """Return the lowercase SHA-256 fingerprint of a DER certificate."""
    return hashlib.sha256(der_bytes).hexdigest().lower()


def normalize_fingerprint(value):
    """Normalize a certificate fingerprint to 64 lowercase hex characters.

    Colon-, space-, and dash-separated fingerprints are accepted so that
    values copied from ``keytool`` or OpenSSL can be used directly.
    """
    if not isinstance(value, _STRING_TYPES):
        raise ValueError("certificate fingerprint must be a string")
    compact = value.replace(":", "").replace(" ", "").replace("-", "").lower()
    if not _FINGERPRINT_RE.match(compact):
        raise ValueError("certificate fingerprint must contain 64 hex characters")
    return compact


def format_fingerprint(value):
    """Return a colon-separated uppercase SHA-256 fingerprint for display."""
    compact = normalize_fingerprint(value)
    return ":".join(compact[i:i + 2] for i in range(0, len(compact), 2)).upper()


def parse_timestamp(value):
    """Parse a UTC ISO-8601 timestamp or date into a naive UTC datetime."""
    if isinstance(value, datetime.datetime):
        return _as_naive_utc(value)
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day)
    if not isinstance(value, _STRING_TYPES):
        raise ValueError("timestamp must be an ISO-8601 string")

    text = value.strip()
    if not text:
        raise ValueError("timestamp must not be empty")

    offset = None
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1]
    elif len(text) > 10 and ("+" in text[10:] or "-" in text[10:]):
        sign = "+" if "+" in text[10:] else "-"
        split_at = text.rfind(sign)
        offset_text = text[split_at + 1:]
        text = text[:split_at]
        if ":" in offset_text:
            hours, minutes = offset_text.split(":", 1)
        else:
            hours, minutes = offset_text[:2], offset_text[2:] or "0"
        delta = datetime.timedelta(hours=int(hours), minutes=int(minutes))
        offset = delta if sign == "+" else -delta

    formats = ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d")
    parsed = None
    for fmt in formats:
        try:
            parsed = datetime.datetime.strptime(text, fmt)
            break
        except ValueError:
            pass
    if parsed is None:
        raise ValueError("timestamp is not valid ISO-8601: %r" % (value,))
    if offset is not None:
        parsed -= offset
    return parsed


def _as_naive_utc(value):
    offset = value.utcoffset()
    if offset is not None:
        value = value - offset
        value = value.replace(tzinfo=None)
    return value


def _now_utc():
    return datetime.datetime.utcnow()


def _iso_z(value):
    return value.replace(microsecond=0).isoformat() + "Z"


def _condition(code, message, **details):
    condition = {"code": code, "message": message}
    for key, value in details.items():
        if value is not None:
            condition[key] = value
    return condition


def _dedupe_conditions(conditions):
    result = []
    seen = set()
    for condition in conditions:
        key = json.dumps(condition, sort_keys=True, default=repr)
        if key not in seen:
            seen.add(key)
            result.append(condition)
    return result


class CertificateRecord(object):
    """Public certificate metadata, keyed by SHA-256 fingerprint."""

    def __init__(self, sha256, der):
        self.sha256 = sha256
        self.der = der
        self.aliases = []

    def add_alias(self, alias):
        if alias not in self.aliases:
            self.aliases.append(alias)

    def as_dict(self):
        return {
            "sha256": self.sha256,
            "fingerprint": format_fingerprint(self.sha256),
            "aliases": list(self.aliases),
        }


class TrustStoreSnapshot(object):
    """Read-only view of the public certificates in one trust store."""

    def __init__(self, generation, path, store_type, file_sha256=None,
                 certificates=None, integrity_verified=False,
                 password_source=None, error=None, warnings=None):
        self.generation = generation
        self.path = path
        self.store_type = store_type
        self.file_sha256 = file_sha256
        self.certificates = certificates or {}
        self.integrity_verified = integrity_verified
        self.password_source = password_source
        self.error = error
        self.warnings = warnings or []

    @property
    def fingerprints(self):
        return set(self.certificates.keys())

    def as_dict(self):
        return {
            "store": self.path,
            "store_type": self.store_type,
            "file_sha256": self.file_sha256,
            "integrity_verified": self.integrity_verified,
            "password_source": self.password_source,
            "certificates": [self.certificates[key].as_dict()
                             for key in sorted(self.certificates)],
            "error": self.error,
            "warnings": list(self.warnings),
        }


def _store_class(store_type):
    if store_type in ("jks", "jceks"):
        return jks.KeyStore
    if store_type == "bks":
        return jks.BksKeyStore
    if store_type == "uber":
        return jks.UberKeyStore
    raise jks.UnsupportedKeystoreTypeException(
        "Unsupported keystore type: %s" % store_type)


def _extract_trusted_certificates(store):
    certificates = {}
    ignored_alias_entries = []
    for alias, entry in store.entries.items():
        if isinstance(entry, jks.TrustedCertEntry):
            fingerprint = sha256_fingerprint(entry.cert)
            record = certificates.get(fingerprint)
            if record is None:
                record = CertificateRecord(fingerprint, entry.cert)
                certificates[fingerprint] = record
            record.add_alias(alias)
        else:
            # Public certificates embedded in key chains are not trust anchors.
            if entry.__dict__.get("cert_chain"):
                ignored_alias_entries.append(alias)
    return certificates, ignored_alias_entries


def load_trust_store(path, store_type="jks", password=None, generation=None):
    """Load one local trust store and extract public certificates only.

    If a password is supplied, the store integrity check is performed. If it
    is omitted, JKS/JCEKS parsing still works for trusted certificates but the
    returned snapshot records ``integrity_verified=False``.
    """
    with open(path, "rb") as handle:
        data = handle.read()
    return load_trust_store_bytes(data, store_type=store_type,
                                  password=password, generation=generation,
                                  path=path)


def load_trust_store_bytes(data, store_type="jks", password=None,
                           generation=None, path=None):
    """Parse a trust store from bytes. See :func:`load_trust_store`."""
    store_type = (store_type or "jks").lower()
    store_cls = _store_class(store_type)
    file_sha256 = hashlib.sha256(data).hexdigest().lower()
    password_source = "provided" if password is not None else "none"
    integrity_verified = False
    warnings = []
    error = None

    if store_type in ("bks", "uber") and password is None:
        raise jks.KeystoreException(
            "%s stores require a store password for offline parsing" % store_type)
    if password is None:
        warnings.append("store integrity was not verified (no password supplied)")

    try:
        store = store_cls.loads(data, password, try_decrypt_keys=False)
        integrity_verified = password is not None
    except jks.KeystoreSignatureException as exc:
        error = _condition(
            "store_integrity_failed",
            "store integrity check failed: %s" % exc,
            generation=generation,
        )
        if password is not None:
            warnings.append("integrity check failed; certificates were parsed without verification")
            store = store_cls.loads(data, None, try_decrypt_keys=False)
        else:
            raise
    except jks.KeystoreException as exc:
        error = _condition(
            "store_parse_failed",
            "could not parse store: %s" % exc,
            generation=generation,
        )
        raise

    certificates, ignored_alias_entries = _extract_trusted_certificates(store)
    if ignored_alias_entries:
        warnings.append(
            "ignored public certificates in non-trusted key entries: %s" %
            ", ".join(sorted(ignored_alias_entries)))

    return TrustStoreSnapshot(
        generation=generation,
        path=path,
        store_type=store_type,
        file_sha256=file_sha256,
        certificates=certificates,
        integrity_verified=integrity_verified,
        password_source=password_source,
        error=error,
        warnings=warnings,
    )


class MigrationLedger(object):
    """An ordered, explicitly dependent set of trust-store generations."""

    def __init__(self, manifest, manifest_path=None, approvals=None,
                 approvals_error=None, now=None):
        self.manifest = manifest
        self.manifest_path = manifest_path
        self.base_dir = os.path.dirname(os.path.abspath(manifest_path)) \
            if manifest_path else os.getcwd()
        self.name = manifest.get("name") or "trust-store-migration"
        self.fixture = bool(manifest.get("fixture", False))
        self.paused_after = manifest.get("paused_after")
        self.generations = []
        self.index = {}
        self.approvals = approvals or []
        self.approvals_error = approvals_error
        self.default_now = now
        self._snapshot_cache = {}
        self._validate_generations(manifest.get("generations"))
        self.current = self._resolve_current(manifest.get("current"))
        if self.paused_after is not None and self.paused_after not in self.index:
            raise ManifestError(
                "paused_after generation is not in the ledger: %s" % self.paused_after)

    @classmethod
    def from_file(cls, manifest_path, now=None):
        manifest = _read_json(manifest_path)
        if not isinstance(manifest, dict):
            raise ManifestError("ledger manifest must be a JSON object")
        version = manifest.get("ledger_version", LEDGER_VERSION)
        if version != LEDGER_VERSION:
            raise ManifestError("unsupported ledger_version: %r" % (version,))

        approvals = None
        approvals_error = None
        approvals_value = manifest.get("approvals")
        approvals_file = manifest.get("approvals_file")
        if approvals_file:
            if not isinstance(approvals_file, _STRING_TYPES) or not approvals_file:
                raise ManifestError("approvals_file must be a non-empty string")
            approvals_path = _resolve_path(manifest_path, approvals_file)
            try:
                approvals_doc = _read_json(approvals_path)
                approvals = _extract_approvals(approvals_doc, approvals_path)
            except (IOError, OSError, ValueError, ManifestError) as exc:
                approvals = []
                approvals_error = _condition(
                    "approvals_unavailable",
                    "could not read approvals file: %s" % exc,
                    approvals_file=approvals_path,
                )
        elif approvals_value is not None:
            try:
                approvals = _extract_approvals(approvals_value, "<inline>")
            except (ValueError, ManifestError) as exc:
                approvals = []
                approvals_error = _condition(
                    "approvals_invalid",
                    "invalid inline approvals: %s" % exc,
                )
        else:
            approvals = []

        return cls(manifest, manifest_path=manifest_path, approvals=approvals,
                   approvals_error=approvals_error, now=now)

    def _validate_generations(self, generations):
        if not isinstance(generations, list) or not generations:
            raise ManifestError("generations must be a non-empty list")

        previous = None
        for position, generation in enumerate(generations):
            if not isinstance(generation, dict):
                raise ManifestError("generation %d must be an object" % position)
            generation_id = generation.get("id")
            if not isinstance(generation_id, _STRING_TYPES) or not generation_id:
                raise ManifestError("generation %d is missing a string id" % position)
            if generation_id in self.index:
                raise ManifestError("duplicate generation id: %s" % generation_id)
            if "depends_on" not in generation:
                raise ManifestError(
                    "generation %s must declare depends_on explicitly" % generation_id)
            depends_on = generation.get("depends_on")
            if position == 0:
                if depends_on is not None:
                    raise ManifestError(
                        "first generation %s must have depends_on=null" % generation_id)
            elif depends_on != previous:
                raise ManifestError(
                    "generation %s must depend on %s, found %r" %
                    (generation_id, previous, depends_on))

            store = generation.get("store")
            if not isinstance(store, _STRING_TYPES) or not store:
                raise ManifestError("generation %s is missing a store path" % generation_id)
            store_type_value = generation.get("store_type") or "jks"
            if not isinstance(store_type_value, _STRING_TYPES):
                raise ManifestError(
                    "generation %s store_type must be a string" % generation_id)
            store_type = store_type_value.lower()
            if store_type not in ("jks", "jceks", "bks", "uber"):
                raise ManifestError(
                    "generation %s has unsupported store_type %r" %
                    (generation_id, store_type))
            if "store_password" in generation and "store_password_env" in generation:
                raise ManifestError(
                    "generation %s declares both store_password and store_password_env" %
                    generation_id)
            if "store_password" in generation and not isinstance(
                    generation.get("store_password"), _STRING_TYPES):
                raise ManifestError(
                    "generation %s store_password must be a string" % generation_id)
            if "store_password_env" in generation and (
                    not isinstance(generation.get("store_password_env"), _STRING_TYPES) or
                    not generation.get("store_password_env")):
                raise ManifestError(
                    "generation %s store_password_env must be a non-empty string" %
                    generation_id)

            normalized = dict(generation)
            normalized["store_type"] = store_type
            normalized["store"] = _resolve_path(self.manifest_path, store)
            self.generations.append(normalized)
            self.index[generation_id] = position
            previous = generation_id

    def _resolve_current(self, current):
        if current is None:
            return self.generations[-1]["id"]
        if current not in self.index:
            raise ManifestError("current generation is not in the ledger: %s" % current)
        return current

    def _password_for(self, generation):
        env_name = generation.get("store_password_env")
        if env_name:
            value = os.environ.get(env_name)
            if value is None:
                return None, "env:%s (missing)" % env_name
            return value, "env:%s" % env_name
        if "store_password" in generation:
            return generation.get("store_password"), "inline"
        return None, "none"

    def _load_generation(self, generation):
        generation_id = generation["id"]
        if generation_id in self._snapshot_cache:
            return self._snapshot_cache[generation_id]

        password, password_source = self._password_for(generation)
        try:
            snapshot = load_trust_store(
                generation["store"],
                store_type=generation["store_type"],
                password=password,
                generation=generation_id,
            )
            snapshot.password_source = password_source
            if password_source.endswith("(missing)"):
                warning = ("store password environment variable is not set; "
                           "integrity is unverified")
                if warning not in snapshot.warnings:
                    snapshot.warnings.append(warning)
            if password_source == "inline" and not self.fixture:
                warning = ("store password is inline in the manifest; "
                           "prefer store_password_env")
                if warning not in snapshot.warnings:
                    snapshot.warnings.append(warning)
        except (IOError, OSError) as exc:
            snapshot = TrustStoreSnapshot(
                generation=generation_id,
                path=generation["store"],
                store_type=generation["store_type"],
                password_source=password_source,
                error=_condition(
                    "store_unavailable",
                    "could not read store: %s" % exc,
                    generation=generation_id,
                ),
            )
        except jks.KeystoreException as exc:
            snapshot = TrustStoreSnapshot(
                generation=generation_id,
                path=generation["store"],
                store_type=generation["store_type"],
                password_source=password_source,
                error=_condition(
                    "store_parse_failed",
                    "could not parse store: %s" % exc,
                    generation=generation_id,
                ),
            )

        self._snapshot_cache[generation_id] = snapshot
        return snapshot

    def snapshots(self):
        return dict((generation["id"], self._load_generation(generation))
                    for generation in self.generations)

    def _resolve_now(self, now):
        if now is None:
            now = self.default_now
        if now is None:
            return _now_utc()
        if isinstance(now, datetime.datetime):
            return _as_naive_utc(now)
        return parse_timestamp(now)

    def audit(self, now=None, current=None):
        now = self._resolve_now(now)
        current = current or self.current
        if current not in self.index:
            raise ManifestError("current generation is not in the ledger: %s" % current)
        snapshots = self.snapshots()
        conditions = []
        warnings = []

        if self.approvals_error:
            conditions.append(self.approvals_error)
        if self.fixture:
            warnings.append("ledger is marked as a fixture; approvals are not production records")
        if not self.approvals and not self.approvals_error:
            warnings.append("ledger contains no approval records; coverage conclusions are vacuous")

        for generation in self.generations:
            snapshot = snapshots[generation["id"]]
            if snapshot.error:
                conditions.append(snapshot.error)
            if snapshot.warnings:
                warnings.extend("%s: %s" % (generation["id"], warning)
                                for warning in snapshot.warnings)

        required, approval_report = self._required_certificates(snapshots, now, conditions)
        required_fingerprints = set(required)
        if approval_report.get("fixture") and not self.fixture:
            warnings.append("approval records are marked as fixtures")
        if self.approvals and not required_fingerprints and not conditions:
            warnings.append("no active approvals; every generation trivially covers the required set")
        generation_report = []
        covering = []
        for generation in self.generations:
            snapshot = snapshots[generation["id"]]
            missing = required_fingerprints.difference(snapshot.fingerprints)
            if not missing and not snapshot.error:
                covering.append(generation["id"])
            generation_report.append({
                "id": generation["id"],
                "depends_on": generation.get("depends_on"),
                "store": snapshot.path,
                "store_type": snapshot.store_type,
                "file_sha256": snapshot.file_sha256,
                "integrity_verified": snapshot.integrity_verified,
                "password_source": snapshot.password_source,
                "certificates": [snapshot.certificates[key].as_dict()
                                 for key in sorted(snapshot.certificates)],
                "missing_required": sorted(missing),
            })

        current_index = self.index[current]
        covering_at_or_before_current = [
            generation_id for generation_id in covering
            if self.index[generation_id] <= current_index
        ]
        recommended_target = covering_at_or_before_current[-1] \
            if covering_at_or_before_current else None

        if not recommended_target and required:
            conditions.append(_condition(
                "no_covering_generation",
                "no generation at or before current covers all active approvals",
                current=current,
            ))

        if conditions:
            status = "blocked"
        elif current not in covering:
            status = "needs_rollback"
        else:
            status = "ok"

        candidate_targets = []
        for generation in self.generations[:current_index + 1]:
            snapshot = snapshots[generation["id"]]
            missing = sorted(required_fingerprints.difference(snapshot.fingerprints))
            candidate_targets.append({
                "generation": generation["id"],
                "covering": not missing and snapshot.error is None,
                "missing_required": missing,
                "skipped_if_rolled_back_to": [
                    later["id"] for later in
                    self.generations[self.index[generation["id"]] + 1:current_index + 1]
                ],
            })

        report = {
            "command": "audit",
            "ledger": self.manifest_path,
            "name": self.name,
            "offline": True,
            "generated_at": _iso_z(now),
            "current": current,
            "paused_after": self.paused_after,
            "required_certificates": [
                self._required_certificate_report(fingerprint, required[fingerprint],
                                                  snapshots)
                for fingerprint in sorted(required)
            ],
            "approvals": approval_report,
            "generations": generation_report,
            "candidate_targets": candidate_targets,
            "recommended_target": recommended_target,
            "skip_audit": self._skip_audit(required_fingerprints, required,
                                           snapshots, current),
            "status": status,
            "warnings": warnings,
            "missing_conditions": _dedupe_conditions(conditions),
        }
        return report

    def _required_certificates(self, snapshots, now, conditions):
        required = {}
        approved = []
        ignored = []
        seen_ids = set()
        for approval in self.approvals:
            approval_id = approval.get("id")
            if not isinstance(approval_id, _STRING_TYPES) or not approval_id:
                conditions.append(_condition(
                    "invalid_approval",
                    "approval record is missing a string id",
                    approval=repr(approval_id),
                ))
                continue
            if approval_id in seen_ids:
                conditions.append(_condition(
                    "duplicate_approval",
                    "duplicate approval id: %s" % approval_id,
                    approval=approval_id,
                ))
                continue
            seen_ids.add(approval_id)

            status_value = approval.get("status") or ""
            status = status_value.lower() if isinstance(status_value, _STRING_TYPES) else ""
            if status != "approved":
                ignored.append({"id": approval_id, "reason": "status=%s" % (status or "missing")})
                continue

            try:
                valid_from = parse_timestamp(approval["valid_from"]) \
                    if approval.get("valid_from") else None
                valid_until = parse_timestamp(approval["valid_until"]) \
                    if approval.get("valid_until") else None
            except (ValueError, TypeError) as exc:
                conditions.append(_condition(
                    "invalid_approval_timestamp",
                    "approval %s has an invalid validity timestamp: %s" %
                    (approval_id, exc),
                    approval=approval_id,
                ))
                continue

            if valid_from is not None and now < valid_from:
                ignored.append({"id": approval_id, "reason": "not_yet_valid"})
                continue
            if valid_until is not None and now > valid_until:
                ignored.append({"id": approval_id, "reason": "expired"})
                continue

            try:
                fingerprint = normalize_fingerprint(approval.get("certificate_sha256"))
            except (ValueError, TypeError) as exc:
                conditions.append(_condition(
                    "invalid_approval_fingerprint",
                    "approval %s has an invalid certificate fingerprint: %s" %
                    (approval_id, exc),
                    approval=approval_id,
                ))
                continue

            holders = [generation_id for generation_id, snapshot in snapshots.items()
                       if fingerprint in snapshot.fingerprints]
            if not holders:
                conditions.append(_condition(
                    "approval_certificate_not_found",
                    "approval %s references a certificate not present in any generation" %
                    approval_id,
                    approval=approval_id,
                    certificate_sha256=fingerprint,
                ))

            generation_id = approval.get("generation")
            if generation_id and generation_id not in holders:
                conditions.append(_condition(
                    "approval_generation_mismatch",
                    "approval %s says the certificate is in %s, but it is not" %
                    (approval_id, generation_id),
                    approval=approval_id,
                    generation=generation_id,
                    certificate_sha256=fingerprint,
                ))

            record = required.get(fingerprint)
            if record is None:
                record = {"approvals": [], "scopes": []}
                required[fingerprint] = record
            if approval_id not in record["approvals"]:
                record["approvals"].append(approval_id)
            scope = approval.get("scope")
            if scope and scope not in record["scopes"]:
                record["scopes"].append(scope)
            approved.append(approval_id)

        return required, {
            "approved": sorted(approved),
            "ignored": ignored,
            "fixture": any(bool(approval.get("fixture", False)) for approval in self.approvals),
        }

    def _required_certificate_report(self, fingerprint, record, snapshots):
        aliases = []
        present_in = []
        for generation in self.generations:
            snapshot = snapshots[generation["id"]]
            certificate = snapshot.certificates.get(fingerprint)
            if certificate is None:
                continue
            present_in.append(generation["id"])
            for alias in certificate.aliases:
                if alias not in aliases:
                    aliases.append(alias)
        return {
            "sha256": fingerprint,
            "fingerprint": format_fingerprint(fingerprint),
            "aliases": aliases,
            "approvals": list(record["approvals"]),
            "scopes": list(record["scopes"]),
            "present_in": present_in,
        }

    def _skip_audit(self, required, required_records, snapshots, current):
        rows = []
        generations = self.generations[:self.index[current] + 1]
        for from_index, from_generation in enumerate(generations):
            for to_index, to_generation in enumerate(generations):
                if abs(from_index - to_index) <= 1:
                    continue
                if to_index > from_index:
                    skipped = generations[from_index + 1:to_index]
                    direction = "forward"
                else:
                    skipped = generations[to_index + 1:from_index]
                    direction = "rollback"

                from_snapshot = snapshots[from_generation["id"]]
                to_snapshot = snapshots[to_generation["id"]]
                lost = sorted(required.difference(to_snapshot.fingerprints))
                skip_caused = []
                for fingerprint in lost:
                    present_in_skipped = [
                        generation["id"] for generation in skipped
                        if fingerprint in snapshots[generation["id"]].fingerprints
                    ]
                    # If the certificate existed in the source, the destination
                    # removed it. If it existed only in a skipped generation,
                    # skipping is the reason it cannot be carried forward.
                    if (present_in_skipped and
                            fingerprint not in from_snapshot.fingerprints):
                        aliases = []
                        for generation in generations:
                            certificate = snapshots[generation["id"]].certificates.get(
                                fingerprint)
                            if certificate is not None:
                                for alias in certificate.aliases:
                                    if alias not in aliases:
                                        aliases.append(alias)
                        skip_caused.append({
                            "sha256": fingerprint,
                            "fingerprint": format_fingerprint(fingerprint),
                            "aliases": aliases,
                            "present_in_skipped": present_in_skipped,
                            "approvals": list(required_records[fingerprint]["approvals"]),
                        })
                if lost:
                    rows.append({
                        "from": from_generation["id"],
                        "to": to_generation["id"],
                        "direction": direction,
                        "skipped": [generation["id"] for generation in skipped],
                        "lost_required": lost,
                        "skip_caused": skip_caused,
                    })
        return rows

    def plan(self, target=None, current=None, allow_unverified=False,
             destination=None, now=None):
        current = current or self.current
        if current not in self.index:
            raise ManifestError("current generation is not in the ledger: %s" % current)
        audit = self.audit(now=now, current=current)
        warnings = list(audit["warnings"])
        snapshots = self.snapshots()
        if target is not None and target not in self.index:
            raise ManifestError("rollback target is not in the ledger: %s" % target)

        requested_target = target
        target = target or audit["recommended_target"]
        target_index = self.index[target] if target else None
        current_index = self.index[current]
        involved_ids = {current}
        if target is not None:
            involved_ids.add(target)
        if target_index is not None and target_index <= current_index:
            involved_ids.update(generation["id"] for generation in
                                self.generations[target_index:current_index + 1])

        # A missing future generation should be visible in the audit, but it
        # must not block a rollback that only touches the current ancestry.
        store_condition_codes = {
            "store_unavailable", "store_parse_failed", "store_integrity_failed"
        }
        conditions = [
            condition for condition in audit["missing_conditions"]
            if condition.get("code") not in store_condition_codes or
            condition.get("generation") is None or
            condition.get("generation") in involved_ids
        ]
        if target is None:
            # Without a target we cannot narrow the store failures to a
            # rollback ancestry; keep the full audit evidence.
            conditions = list(audit["missing_conditions"])

        if target is None:
            conditions.append(_condition(
                "no_covering_generation",
                "cannot choose a rollback target because no generation covers all active approvals",
                current=current,
            ))

        if target is not None:
            if target_index > current_index:
                conditions.append(_condition(
                    "target_after_current",
                    "rollback target %s is newer than current %s" % (target, current),
                    target=target,
                    current=current,
                ))
            target_snapshot = snapshots[target]
            if target_snapshot.error:
                conditions.append(target_snapshot.error)
            target_missing = sorted(set(audit_required(audit)).difference(
                target_snapshot.fingerprints))
            if target_missing:
                conditions.append(_condition(
                    "target_missing_required_trust",
                    "rollback target does not cover all active approvals",
                    generation=target,
                    certificates=target_missing,
                ))

        steps = []
        if target is not None and target_index is not None and target_index <= current_index:
            for index in range(current_index, target_index, -1):
                source = self.generations[index]
                destination_generation = self.generations[index - 1]
                destination_snapshot = snapshots[destination_generation["id"]]
                if destination_snapshot.error:
                    conditions.append(destination_snapshot.error)
                missing = sorted(set(audit_required(audit)).difference(
                    destination_snapshot.fingerprints))
                if missing:
                    conditions.append(_condition(
                        "step_would_drop_required_trust",
                        "rolling back to %s would drop required certificates" %
                        destination_generation["id"],
                        generation=destination_generation["id"],
                        certificates=missing,
                    ))
                steps.append({
                    "index": len(steps) + 1,
                    "action": "restore",
                    "from_generation": source["id"],
                    "to_generation": destination_generation["id"],
                    "store": destination_snapshot.path,
                    "store_type": destination_snapshot.store_type,
                    "file_sha256": destination_snapshot.file_sha256,
                    "depends_on": destination_generation.get("depends_on"),
                    "required_coverage": "complete" if not missing else "incomplete",
                    "missing_required": missing,
                })

        if not allow_unverified:
            checked_ids = {current}
            if target:
                checked_ids.add(target)
            checked_ids.update(step["to_generation"] for step in steps)
            for generation_id in sorted(checked_ids, key=lambda value: self.index[value]):
                snapshot = snapshots[generation_id]
                if not snapshot.error and not snapshot.integrity_verified:
                    conditions.append(_condition(
                        "store_integrity_unverified",
                        "store integrity was not verified; provide a password or allow_unverified",
                        generation=generation_id,
                    ))

        conditions = _dedupe_conditions(conditions)
        if conditions:
            status = "blocked"
        elif target == current:
            status = "noop"
        else:
            status = "ready"

        commands = []
        if destination and status == "ready":
            for step in steps:
                commands.append("cp -p %s %s" % (_quote(step["store"]), _quote(destination)))
            commands.append(
                "python -m jks.migration verify --ledger %s --generation %s --now %s" %
                (_quote(os.path.abspath(self.manifest_path)), _quote(target),
                 _quote(audit["generated_at"])))
        elif destination is None and status == "ready":
            warnings.append("no destination supplied; plan steps are logical only")

        return {
            "command": "plan",
            "ledger": self.manifest_path,
            "name": self.name,
            "offline": True,
            "generated_at": audit["generated_at"],
            "current": current,
            "requested_target": requested_target,
            "target": target,
            "status": status,
            "executable": status in ("ready", "noop"),
            "destination": destination,
            "required_certificates": audit["required_certificates"],
            "recommended_target": audit["recommended_target"],
            "candidate_targets": audit["candidate_targets"],
            "steps": steps,
            "commands": commands,
            "verification": {
                "action": "verify",
                "generation": target,
                "required_certificates": [item["sha256"] for item in
                                           audit["required_certificates"]],
            } if target is not None else None,
            "skip_audit": audit["skip_audit"],
            "generations": audit["generations"],
            "warnings": warnings,
            "missing_conditions": conditions,
        }

    def verify(self, generation, allow_unverified=False, now=None):
        audit = self.audit(now=now)
        if generation not in self.index:
            raise ManifestError("generation is not in the ledger: %s" % generation)
        snapshot = self._load_generation(self.generations[self.index[generation]])
        conditions = [
            condition for condition in audit["missing_conditions"]
            if condition.get("generation") in (None, generation) and
            condition.get("code") != "no_covering_generation"
        ]
        if snapshot.error:
            if snapshot.error not in conditions:
                conditions.append(snapshot.error)
        if not allow_unverified and not snapshot.integrity_verified:
            conditions.append(_condition(
                "store_integrity_unverified",
                "store integrity was not verified; provide a password or allow_unverified",
                generation=generation,
            ))
        required = set(item["sha256"] for item in audit["required_certificates"])
        missing = sorted(required.difference(snapshot.fingerprints))
        if missing:
            conditions.append(_condition(
                "generation_missing_required_trust",
                "generation does not cover all active approvals",
                generation=generation,
                certificates=missing,
            ))
        return {
            "command": "verify",
            "ledger": self.manifest_path,
            "name": self.name,
            "offline": True,
            "generated_at": audit["generated_at"],
            "generation": generation,
            "store": snapshot.path,
            "store_type": snapshot.store_type,
            "file_sha256": snapshot.file_sha256,
            "integrity_verified": snapshot.integrity_verified,
            "certificates": [snapshot.certificates[key].as_dict()
                             for key in sorted(snapshot.certificates)],
            "required_certificates": audit["required_certificates"],
            "status": "ok" if not conditions else "blocked",
            "warnings": audit["warnings"],
            "missing_conditions": _dedupe_conditions(conditions),
        }


def audit_required(audit):
    """Return required certificate fingerprints from an audit report."""
    return [item["sha256"] for item in audit["required_certificates"]]


def _read_json(path):
    try:
        with open(path, "rb") as handle:
            raw = handle.read()
    except (IOError, OSError) as exc:
        raise ManifestError("could not read %s: %s" % (path, exc))
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ManifestError("could not parse JSON in %s: %s" % (path, exc))


def _extract_approvals(document, source):
    if isinstance(document, dict):
        approvals = document.get("approvals")
    else:
        approvals = document
    if not isinstance(approvals, list):
        raise ManifestError("approvals in %s must be a list" % source)
    for approval in approvals:
        if not isinstance(approval, dict):
            raise ManifestError("each approval in %s must be an object" % source)
    return approvals


def _resolve_path(manifest_path, value):
    if os.path.isabs(value):
        return os.path.normpath(value)
    base_dir = os.path.dirname(os.path.abspath(manifest_path)) \
        if manifest_path else os.getcwd()
    return os.path.normpath(os.path.join(base_dir, value))


def _quote(value):
    try:
        from shlex import quote
    except ImportError:  # Python 2
        from pipes import quote
    return quote(value)


def _short_fingerprint(value):
    value = normalize_fingerprint(value)
    return "%s...%s" % (value[:12], value[-8:])


def format_audit(report):
    lines = []
    lines.append("Trust-store migration ledger: %s" % report["name"])
    lines.append("Mode: offline (no network or service calls)")
    lines.append("Current generation: %s" % report["current"])
    if report.get("paused_after"):
        lines.append("Queue pause recorded after: %s" % report["paused_after"])
    lines.append("Required trust anchors: %d" % len(report["required_certificates"]))
    for certificate in report["required_certificates"]:
        lines.append("  %s  aliases=%s  approvals=%s" % (
            _short_fingerprint(certificate["sha256"]),
            ",".join(certificate["aliases"]) or "<none>",
            ",".join(certificate["approvals"]),
        ))
    lines.append("Generation coverage:")
    for generation in report["generations"]:
        if generation["missing_required"]:
            lines.append("  %-6s incomplete; missing %d (%s)" % (
                generation["id"], len(generation["missing_required"]),
                ", ".join(_short_fingerprint(value)
                          for value in generation["missing_required"])))
        else:
            lines.append("  %-6s complete" % generation["id"])
    lines.append("Recommended rollback target: %s" %
                 (report["recommended_target"] or "<none>"))
    lines.append("Status: %s" % report["status"].upper())
    _append_skip_audit(lines, report["skip_audit"])
    _append_conditions(lines, report["missing_conditions"])
    if report["warnings"]:
        lines.append("Warnings:")
        lines.extend("  - %s" % warning for warning in report["warnings"])
    return "\n".join(lines)


def format_plan(report):
    lines = []
    lines.append("Trust-store rollback plan: %s" % report["name"])
    lines.append("Mode: offline (no network or service calls)")
    lines.append("Current generation: %s" % report["current"])
    lines.append("Rollback target: %s" % (report["target"] or "<none>"))
    lines.append("Status: %s" % report["status"].upper())
    if report["steps"]:
        lines.append("Steps:")
        for step in report["steps"]:
            lines.append("  %d. %s -> %s  (%s)" % (
                step["index"], step["from_generation"], step["to_generation"],
                step["store"]))
            lines.append("     required coverage: %s" % step["required_coverage"])
    if report["commands"]:
        lines.append("Commands (not executed by this tool):")
        lines.extend("  %s" % command for command in report["commands"])
    _append_skip_audit(lines, report["skip_audit"])
    _append_conditions(lines, report["missing_conditions"])
    if report["warnings"]:
        lines.append("Warnings:")
        lines.extend("  - %s" % warning for warning in report["warnings"])
    return "\n".join(lines)


def format_verify(report):
    lines = []
    lines.append("Trust-store verification: %s" % report["name"])
    lines.append("Mode: offline (no network or service calls)")
    lines.append("Generation: %s" % report["generation"])
    lines.append("Store: %s" % report["store"])
    lines.append("Certificates: %d" % len(report["certificates"]))
    lines.append("Status: %s" % report["status"].upper())
    _append_conditions(lines, report["missing_conditions"])
    if report.get("warnings"):
        lines.append("Warnings:")
        lines.extend("  - %s" % warning for warning in report["warnings"])
    return "\n".join(lines)


def _append_skip_audit(lines, rows):
    skip_rows = [row for row in rows if row["skip_caused"]]
    if not skip_rows:
        return
    lines.append("Skipped-generation trust loss:")
    for row in skip_rows:
        for item in row["skip_caused"]:
            lines.append("  %s -> %s (%s; skips %s): dropping %s from %s" % (
                row["from"], row["to"], row["direction"],
                ",".join(row["skipped"]),
                "%s [%s]" % (_short_fingerprint(item["sha256"]),
                              ",".join(item.get("aliases", [])) or "<no alias>"),
                ",".join(item["present_in_skipped"])))


def _append_conditions(lines, conditions):
    if not conditions:
        return
    lines.append("Missing conditions:")
    for condition in conditions:
        lines.append("  - %s: %s" % (condition["code"], condition["message"]))
        if condition.get("generation"):
            lines.append("    generation: %s" % condition["generation"])
        if condition.get("approval"):
            lines.append("    approval: %s" % condition["approval"])
        if condition.get("certificates"):
            lines.append("    certificates: %s" % ", ".join(
                _short_fingerprint(value) for value in condition["certificates"]))


def _emit(report, json_output, formatter):
    if json_output:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(formatter(report))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m jks.migration",
        description="Offline Java trust-store migration ledger and rollback planner.")
    subparsers = parser.add_subparsers(dest="command")

    audit_parser = subparsers.add_parser("audit", help="audit coverage and skip losses")
    _add_common_arguments(audit_parser)
    audit_parser.add_argument("--current", help="override the current generation")

    plan_parser = subparsers.add_parser("plan", help="produce a rollback plan")
    _add_common_arguments(plan_parser)
    plan_parser.add_argument("--current", help="override the current generation")
    plan_parser.add_argument("--to", dest="target", help="requested rollback target")
    plan_parser.add_argument("--destination", help="restore path used to emit commands")

    verify_parser = subparsers.add_parser("verify", help="verify one generation")
    _add_common_arguments(verify_parser)
    verify_parser.add_argument("--generation", required=True,
                               help="generation to verify")

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2

    try:
        ledger = MigrationLedger.from_file(args.ledger, now=args.now)
        if args.command == "audit":
            report = ledger.audit(now=args.now, current=args.current)
            _emit(report, args.json, format_audit)
            return 0 if report["status"] != "blocked" else 2
        if args.command == "plan":
            report = ledger.plan(target=args.target, current=args.current,
                                 allow_unverified=args.allow_unverified,
                                 destination=args.destination, now=args.now)
            _emit(report, args.json, format_plan)
            return 0 if report["status"] in ("ready", "noop") else 2
        if args.command == "verify":
            report = ledger.verify(args.generation,
                                   allow_unverified=args.allow_unverified,
                                   now=args.now)
            _emit(report, args.json, format_verify)
            return 0 if report["status"] == "ok" else 2
    except (ManifestError, jks.KeystoreException, ValueError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    return 2


def _add_common_arguments(parser):
    parser.add_argument("--ledger", required=True, help="path to ledger manifest JSON")
    parser.add_argument("--now", help="evaluate approvals at this ISO-8601 timestamp")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--allow-unverified", action="store_true",
                        help="allow stores with no password supplied; a failed integrity check still blocks")


if __name__ == "__main__":
    sys.exit(main())

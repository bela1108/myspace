# SPDX-License-Identifier: Apache-2.0
import collections
import datetime
import fnmatch
import hashlib
import json
import os


class ExemptionPolicyError(ValueError):
    pass


class ExemptionPolicy:
    def __init__(self, data=None, source=None, today=None):
        self.data = data or {}
        self.source = source
        self.today = today or datetime.date.today()
        self.exemptions = self._parse_exemptions()
        self.summary = {
            item["id"]: {
                "total": item["quota"],
                "used": 0,
                "remaining": item["quota"],
                "exceeded": 0,
                "finding_ids": [],
            }
            for item in self.exemptions
        }

    @classmethod
    def from_file(cls, filename, today=None):
        try:
            with open(filename, encoding="utf-8") as stream:
                data = json.load(stream)
        except OSError as exc:
            raise ExemptionPolicyError(
                "Could not read exemption policy."
            ) from exc
        except json.JSONDecodeError as exc:
            raise ExemptionPolicyError(
                "Exemption policy must contain valid JSON."
            ) from exc
        return cls(data, source=filename, today=today)

    @property
    def freeze(self):
        return bool(self.data.get("freeze", False))

    def match(self, finding):
        for exemption in self.exemptions:
            if self._matches_exemption(exemption, finding):
                return exemption
        return None

    def cover(self, finding, is_new=False):
        exemption = self.match(finding)
        if exemption is None:
            return None

        record = self.summary[exemption["id"]]
        record["total"] = exemption["quota"]
        finding_id = stable_finding_id(finding)

        if self.freeze and is_new:
            record["exceeded"] += 1
            record["finding_ids"].append(finding_id)
            record["remaining"] = max(
                record["total"] - record["used"], 0
            )
            return ExemptionDecision(exemption, finding_id, False, "frozen")

        if record["used"] >= exemption["quota"]:
            record["exceeded"] += 1
            record["finding_ids"].append(finding_id)
            record["remaining"] = 0
            return ExemptionDecision(exemption, finding_id, False, "quota")

        record["used"] += 1
        record["remaining"] = record["total"] - record["used"]
        record["finding_ids"].append(finding_id)
        return ExemptionDecision(exemption, finding_id, True, "covered")

    def violations(self):
        violations = []
        for exemption_id, record in sorted(self.summary.items()):
            if record["exceeded"]:
                violations.append(
                    {
                        "exemption_id": exemption_id,
                        "used": record["used"],
                        "quota": record["total"],
                        "exceeded": record["exceeded"],
                        "finding_ids": record["finding_ids"],
                    }
                )
        return violations

    def as_summary(self):
        by_id = {item["id"]: item for item in self.exemptions}
        entries = []
        for exemption_id in sorted(set(by_id) | set(self.summary)):
            exemption = by_id.get(exemption_id, {})
            record = self.summary[exemption_id]
            record["total"] = exemption.get("quota", record["total"])
            entries.append(
                {
                    "id": exemption_id,
                    "scope": exemption.get("scope"),
                    "quota": record["total"],
                    "used": record["used"],
                    "remaining": record["remaining"],
                    "exceeded": record["exceeded"],
                    "approval_source": exemption.get("approval_source"),
                    "expires_on": exemption.get("expires_on"),
                    "finding_ids": record["finding_ids"],
                }
            )
        return {
            "source": self.source,
            "freeze": self.freeze,
            "exemptions": entries,
            "violations": self.violations(),
        }

    def _parse_exemptions(self):
        if not isinstance(self.data, dict):
            raise ExemptionPolicyError("Exemption policy must be an object.")

        exemptions = self.data.get("exemptions", [])
        if not isinstance(exemptions, list):
            raise ExemptionPolicyError(
                "Exemption policy field 'exemptions' must be a list."
            )

        parsed = []
        seen = set()
        required = {
            "id",
            "scope",
            "quota",
            "approval_source",
            "expires_on",
        }
        for item in exemptions:
            self._validate_exemption(item, required, seen)
            parsed.append(
                {
                    "id": item["id"],
                    "scope": item["scope"],
                    "quota": int(item["quota"]),
                    "approval_source": item["approval_source"],
                    "expires_on": item["expires_on"],
                    "test_ids": set(item.get("test_ids", []) or []),
                }
            )
        return parsed

    def _validate_exemption(self, item, required, seen):
        if not isinstance(item, dict):
            raise ExemptionPolicyError("Each exemption must be an object.")
        missing = sorted(required - set(item))
        if missing:
            raise ExemptionPolicyError(
                "Exemption %s is missing: %s"
                % (item.get("id", "<unknown>"), ", ".join(missing))
            )
        if item["id"] in seen:
            raise ExemptionPolicyError(
                "Duplicate exemption id: %s" % item["id"]
            )
        seen.add(item["id"])

        if not isinstance(item["scope"], str) or not item["scope"].strip():
            raise ExemptionPolicyError(
                "Exemption %s has an invalid scope." % item["id"]
            )
        if not isinstance(item["quota"], int) or item["quota"] < 1:
            raise ExemptionPolicyError(
                "Exemption %s quota must be a positive integer."
                % item["id"]
            )
        if not isinstance(item["approval_source"], str):
            raise ExemptionPolicyError(
                "Exemption %s has an invalid approval source." % item["id"]
            )
        if not isinstance(item["expires_on"], str):
            raise ExemptionPolicyError(
                "Exemption %s has an invalid expiration date." % item["id"]
            )
        try:
            expires = datetime.date.fromisoformat(item["expires_on"])
        except ValueError as exc:
            raise ExemptionPolicyError(
                "Exemption %s expiration must use YYYY-MM-DD."
                % item["id"]
            ) from exc
        if expires < self.today:
            raise ExemptionPolicyError(
                "Exemption %s expired on %s."
                % (item["id"], item["expires_on"])
            )
        test_ids = item.get("test_ids", []) or []
        if not isinstance(test_ids, list) or not all(
            isinstance(value, str) for value in test_ids
        ):
            raise ExemptionPolicyError(
                "Exemption %s test_ids must be strings." % item["id"]
            )

    def _matches_exemption(self, exemption, finding):
        path = normalize_path(finding.fname)
        scope = normalize_path(exemption["scope"])
        if any(char in scope for char in "*?["):
            path_parts = path.split("/")
            scope_parts = scope.split("/")
            matched = len(path_parts) == len(scope_parts) and all(
                fnmatch.fnmatchcase(path_part, scope_part)
                for path_part, scope_part in zip(
                    path_parts, scope_parts
                )
            )
        else:
            directory = scope.rstrip("/")
            path_parts = path.split("/")
            matched = path == directory or directory in path_parts[:-1]
        if not matched:
            return False
        if exemption["test_ids"] and finding.test_id not in exemption[
            "test_ids"
        ]:
            return False
        return True


class ExemptionDecision:
    def __init__(self, exemption, finding_id, covered, reason):
        self.exemption = exemption
        self.finding_id = finding_id
        self.covered = covered
        self.reason = reason

    def as_dict(self):
        return {
            "id": self.exemption["id"],
            "scope": self.exemption["scope"],
            "finding_id": self.finding_id,
            "covered": self.covered,
            "reason": self.reason,
            "approval_source": self.exemption["approval_source"],
            "expires_on": self.exemption["expires_on"],
        }


def normalize_path(path):
    if not path:
        return ""
    return os.path.normpath(path).replace(os.sep, "/").lstrip("./")


def stable_finding_id(finding):
    payload = "\x1f".join(
        [
            normalize_path(finding.fname),
            getattr(finding, "qualname", ""),
            finding.test_id,
            finding.test,
            finding.text,
            str(finding.severity),
            str(finding.confidence),
            str(finding.cwe.id),
        ]
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    return "BF-%s" % digest


def stable_finding_key(finding):
    qualname = getattr(finding, "qualname", "")
    return (
        normalize_path(finding.fname),
        qualname,
        finding.test_id,
        finding.test,
        finding.text,
        str(finding.severity),
        str(finding.confidence),
        finding.cwe.id,
    )


def legacy_finding_key(finding):
    key = stable_finding_key(finding)
    return tuple(item for index, item in enumerate(key) if index != 1)


def call_scoped_finding_key(finding):
    key = stable_finding_key(finding)
    return key[:1] + (finding.test_id, finding.test) + key[3:]


def match_stable_findings(baseline, results):
    baseline_keys = collections.Counter()
    legacy_keys = collections.Counter()
    call_scoped_keys = collections.Counter()
    for item in baseline:
        baseline_keys[stable_finding_key(item)] += 1
        if not getattr(item, "qualname", ""):
            legacy_keys[legacy_finding_key(item)] += 1
        else:
            call_scoped_keys[call_scoped_finding_key(item)] += 1
    matched = []
    unmatched = []

    for finding in results:
        key = stable_finding_key(finding)
        legacy_key = legacy_finding_key(finding)
        call_scoped_key = call_scoped_finding_key(finding)
        if (
            baseline_keys[key] > 0
            or legacy_keys[legacy_key] > 0
            or call_scoped_keys[call_scoped_key] > 0
        ):
            if baseline_keys[key] > 0:
                baseline_keys[key] -= 1
            elif legacy_keys[legacy_key] > 0:
                legacy_keys[legacy_key] -= 1
            else:
                call_scoped_keys[call_scoped_key] -= 1
            matched.append(finding)
        else:
            unmatched.append(finding)
    return matched, unmatched

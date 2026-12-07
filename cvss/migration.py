from __future__ import unicode_literals

import re
from concurrent.futures import ThreadPoolExecutor

try:
    from collections import OrderedDict
except ImportError:
    from ordereddict import OrderedDict

from .constants3 import METRICS_ABBREVIATIONS as METRICS3_ABBREVIATIONS
from .constants3 import METRICS_VALUES as METRICS3_VALUES
from .constants4 import METRICS as METRICS4_ORDER
from .cvss3 import CVSS3
from .cvss4 import CVSS4


MIGRATION_RULE_VERSION = "cvss-v3.1-to-v4.0/2026-12-08.v1"

DIRECT = "direct"
EXPLICIT_UNDEFINED = "explicit_undefined"
HISTORICAL_DEFAULT = "historical_default"
PROVISIONAL = "provisional"
NO_DIRECT_EQUIVALENT = "no_direct_equivalent"

RETAIN_APPROVAL = "retain_approval"
REQUIRE_REASSESSMENT = "require_reassessment"

BLOCKING_STATUSES = (PROVISIONAL, NO_DIRECT_EQUIVALENT)

DIRECT_METRICS = OrderedDict(
    [
        ("AV", "AV"),
        ("AC", "AC"),
        ("PR", "PR"),
        ("C", "VC"),
        ("I", "VI"),
        ("A", "VA"),
        ("CR", "CR"),
        ("IR", "IR"),
        ("AR", "AR"),
        ("MAV", "MAV"),
        ("MAC", "MAC"),
        ("MPR", "MPR"),
        ("MC", "MVC"),
        ("MI", "MVI"),
        ("MA", "MVA"),
    ]
)

OPTIONAL_METRICS = [
    "E",
    "RL",
    "RC",
    "CR",
    "IR",
    "AR",
    "MAV",
    "MAC",
    "MPR",
    "MUI",
    "MS",
    "MC",
    "MI",
    "MA",
]


class CVSS31MigrationReport(object):
    def __init__(self, source_vector, target_vector, source, target, evidence):
        self.rule_version = MIGRATION_RULE_VERSION
        self.source_vector = source_vector
        self.target_vector = target_vector
        self.source = source
        self.target = target
        self.evidence = evidence
        self.reassessment_metrics = self._get_reassessment_metrics()
        self.disposition = (
            REQUIRE_REASSESSMENT if self.reassessment_metrics else RETAIN_APPROVAL
        )
        self.action = self.disposition

    def _get_reassessment_metrics(self):
        metrics = []
        for item in self.evidence:
            if (
                item["status"] in BLOCKING_STATUSES
                and item["source_metric"] not in metrics
            ):
                metrics.append(item["source_metric"])
        return metrics

    def summary(self):
        status_counts = OrderedDict()
        for status in (
            DIRECT,
            EXPLICIT_UNDEFINED,
            HISTORICAL_DEFAULT,
            PROVISIONAL,
            NO_DIRECT_EQUIVALENT,
        ):
            status_counts[status] = len(
                [item for item in self.evidence if item["status"] == status]
            )

        return OrderedDict(
            [
                ("rule_version", self.rule_version),
                ("source_vector", self.source_vector),
                ("target_vector", self.target_vector),
                ("disposition", self.disposition),
                ("reassessment_metrics", list(self.reassessment_metrics)),
                ("source_scores", self.source.scores()),
                ("target_scores", self.target.scores()),
                ("evidence_status_counts", status_counts),
            ]
        )

    def as_dict(self):
        return OrderedDict(
            [
                ("rule_version", self.rule_version),
                ("source_vector", self.source_vector),
                ("target_vector", self.target_vector),
                ("disposition", self.disposition),
                ("action", self.action),
                ("reassessment_metrics", list(self.reassessment_metrics)),
                ("source_scores", self.source.scores()),
                ("source_severities", self.source.severities()),
                ("target_scores", self.target.scores()),
                ("target_severities", self.target.severities()),
                ("evidence", [OrderedDict(item) for item in self.evidence]),
            ]
        )


def migrate_cvss31_vector(vector):
    """
    Migrates a CVSS:3.1 vector to a valid CVSS:4.0 vector and returns auditable evidence.
    """
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Only CVSS:3.1 vectors can be migrated")

    original_metrics = _parse_original_metrics(vector)
    target_vector = _build_target_vector(original_metrics)
    with ThreadPoolExecutor(max_workers=2) as executor:
        source_future = executor.submit(CVSS3, vector)
        target_future = executor.submit(CVSS4, target_vector)
        source = source_future.result()
        target = target_future.result()

    evidence = _build_evidence(original_metrics)
    return CVSS31MigrationReport(vector, target_vector, source, target, evidence)


def migrate_cvss31_vectors_from_text(text):
    """
    Parses CVSS:3.1 vectors from arbitrary text and migrates each unique vector once.
    """
    reports = []
    seen = set()
    pattern = re.compile(r"CVSS:3\.1/[A-Za-z:/]{26,}")
    for match in pattern.findall(text):
        try:
            report = migrate_cvss31_vector(match)
        except Exception:
            continue
        if report.source.clean_vector() not in seen:
            seen.add(report.source.clean_vector())
            reports.append(report)
    return reports


def _build_target_vector(original_metrics):
    target_metrics = OrderedDict()
    for source_metric, source_value in original_metrics.items():
        target_value = _target_value(source_metric, source_value)
        target_metric = _target_metric(source_metric, source_value)
        if target_metric is not None and target_value is not None:
            target_metrics[target_metric] = target_value

    target_metrics.setdefault("AT", "N")
    if original_metrics.get("S") in ("U", "C"):
        target_metrics.setdefault("SC", "N")
        target_metrics.setdefault("SI", "N")
        target_metrics.setdefault("SA", "N")

    ordered_metrics = OrderedDict()
    for metric in METRICS4_ORDER:
        if metric in target_metrics:
            ordered_metrics[metric] = target_metrics[metric]

    return "CVSS:4.0/" + "/".join(
        "{0}:{1}".format(metric, value) for metric, value in ordered_metrics.items()
    )


def _parse_original_metrics(vector):
    original_metrics = OrderedDict()
    if not vector.startswith("CVSS:3.1/"):
        return original_metrics

    for field in vector.split("/")[1:]:
        if ":" not in field:
            continue
        metric, value = field.split(":", 1)
        if metric in METRICS3_VALUES and value in METRICS3_VALUES[metric]:
            original_metrics[metric] = value
    return original_metrics


def _build_evidence(original_metrics):
    evidence = []

    for source_metric in METRICS3_ABBREVIATIONS:
        if source_metric not in original_metrics:
            if source_metric in OPTIONAL_METRICS:
                evidence.append(
                    _evidence_item(
                        source_metric,
                        None,
                        _target_metric(source_metric, None),
                        None,
                        HISTORICAL_DEFAULT,
                        "optional-metric-omitted",
                    )
                )
            continue

        source_value = original_metrics[source_metric]
        status = _status(source_metric, source_value)
        target_metric = _target_metric(source_metric, source_value)
        target_value = _target_value(source_metric, source_value)
        evidence.append(
            _evidence_item(
                source_metric,
                source_value,
                target_metric,
                target_value,
                status,
                _rule_name(source_metric, source_value, status),
            )
        )

    evidence.append(
        _evidence_item(
            None, None, "AT", "N", HISTORICAL_DEFAULT, "attack-requirement-default"
        )
    )
    if original_metrics.get("S") in ("U", "C"):
        for target_metric in ("SC", "SI", "SA"):
            evidence.append(
                _evidence_item(
                    "S",
                    original_metrics["S"],
                    target_metric,
                    "N",
                    DIRECT if original_metrics["S"] == "U" else HISTORICAL_DEFAULT,
                    "scope-to-subsequent-impact-default",
                )
            )

    return evidence


def _evidence_item(
    source_metric, source_value, target_metric, target_value, status, rule
):
    return OrderedDict(
        [
            ("source_metric", source_metric),
            ("source_value", source_value),
            ("target_metric", target_metric),
            ("target_value", target_value),
            ("status", status),
            ("rule", rule),
            ("rule_version", MIGRATION_RULE_VERSION),
        ]
    )


def _status(metric, value):
    if value == "X":
        return EXPLICIT_UNDEFINED
    if metric in DIRECT_METRICS:
        return DIRECT
    if metric == "UI":
        return DIRECT if value == "N" else PROVISIONAL
    if metric == "S":
        return DIRECT if value == "U" else NO_DIRECT_EQUIVALENT
    if metric == "E":
        return DIRECT if value == "P" else NO_DIRECT_EQUIVALENT
    if metric in ("RL", "RC"):
        return NO_DIRECT_EQUIVALENT
    if metric == "MUI":
        return DIRECT if value == "N" else PROVISIONAL
    if metric == "MS":
        return DIRECT if value == "U" else NO_DIRECT_EQUIVALENT
    return NO_DIRECT_EQUIVALENT


def _target_metric(metric, value):
    if metric in DIRECT_METRICS and value != "X":
        return DIRECT_METRICS[metric]
    if metric == "UI" and value != "X":
        return "UI"
    if metric == "E" and value == "P":
        return "E"
    if metric == "MUI" and value != "X":
        return "MUI"
    return None


def _target_value(metric, value):
    if value == "X":
        return None
    if metric == "UI" and value == "R":
        return "A"
    if metric == "MUI" and value == "R":
        return "A"
    if metric in DIRECT_METRICS:
        return value
    if metric == "UI" and value == "N":
        return value
    if metric == "E" and value == "P":
        return value
    if metric == "MUI" and value == "N":
        return value
    return None


def _rule_name(metric, value, status):
    if status == EXPLICIT_UNDEFINED:
        return "explicit-not-defined-retained"
    if status == HISTORICAL_DEFAULT:
        return "historical-default"
    if metric in ("UI", "MUI") and value == "R":
        return "required-user-interaction-to-active"
    if metric == "S" and value == "C":
        return "scope-changed-has-no-v4-equivalent"
    if metric in ("RL", "RC"):
        return "temporal-metric-removed"
    if metric == "E" and status == NO_DIRECT_EQUIVALENT:
        return "exploit-maturity-semantics-changed"
    if metric == "MS":
        return "modified-scope-to-subsequent-system-impact"
    return "same-metric-same-value"

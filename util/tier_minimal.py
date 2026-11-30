#!/usr/bin/env python3
"""Find the smallest set of CVSS metrics that explains a tier change.

The script compares two vectors, treats the metrics on which they differ as the
only metrics that may be re-scored, and enumerates subsets of those metrics.
Every candidate vector is scored by the ``cvss`` package itself; no scoring
formula is reimplemented here.

For CVSS 3.x the disposition score defaults to the environmental score, because
that is the score which can mix base, temporal and environmental metrics.  For
CVSS 4.0 the package exposes one macrovector score; when threat/environmental
metrics are present that score already includes them (CVSS-BTE).

Examples::

    python util/tier_minimal.py
    python util/tier_minimal.py --baseline '<vector>' --target '<vector>'
    python util/tier_minimal.py --allow S,I,CR,MI --groups base,environmental
"""

from __future__ import print_function, unicode_literals

import argparse
import sys
from collections import OrderedDict
from itertools import combinations

from cvss import CVSS3, CVSS4, __version__
from cvss.constants3 import (
    ENVIRONMENTAL_METRICS as ENVIRONMENTAL_METRICS3,
    METRICS_ABBREVIATIONS as METRICS_ABBREVIATIONS3,
    METRICS_MANDATORY as METRICS_MANDATORY3,
    TEMPORAL_METRICS as TEMPORAL_METRICS3,
)
from cvss.constants4 import METRICS as METRICS4, METRICS_MANDATORY as METRICS_MANDATORY4

SAMPLE_BASELINE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
SAMPLE_TARGET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N/CR:H/MI:L"

ENVIRONMENTAL_METRICS4 = [
    "CR",
    "IR",
    "AR",
    "MAV",
    "MAC",
    "MAT",
    "MPR",
    "MUI",
    "MVC",
    "MVI",
    "MVA",
    "MSC",
    "MSI",
    "MSA",
]
THREAT_METRICS4 = ["E"]
SUPPLEMENTAL_METRICS4 = ["S", "AU", "R", "V", "RE", "U"]


def metric_groups(version):
    """Return the CVSS metric groups in vector order."""
    if version == 3:
        return OrderedDict(
            [
                ("base", list(METRICS_MANDATORY3)),
                ("temporal", list(TEMPORAL_METRICS3)),
                ("environmental", list(ENVIRONMENTAL_METRICS3)),
            ]
        )
    return OrderedDict(
        [
            ("base", list(METRICS_MANDATORY4)),
            ("threat", list(THREAT_METRICS4)),
            ("environmental", list(ENVIRONMENTAL_METRICS4)),
            ("supplemental", list(SUPPLEMENTAL_METRICS4)),
        ]
    )


def metric_order(version):
    if version == 3:
        return list(METRICS_ABBREVIATIONS3)
    return list(METRICS4)


def group_lookup(version):
    lookup = {}
    for group, metrics in metric_groups(version).items():
        for metric in metrics:
            lookup[metric] = group
    return lookup


def parse_vector(vector):
    """Split a vector into its prefix and explicitly supplied metrics."""
    if vector.startswith("CVSS:3."):
        version = 3
    elif vector.startswith("CVSS:4.0/"):
        version = 4
    else:
        raise ValueError(
            "Only CVSS 3.x and CVSS 4.0 vectors are supported, got: {0}".format(vector)
        )

    prefix, separator, body = vector.partition("/")
    if not separator or not body:
        raise ValueError("Malformed vector: {0}".format(vector))

    metrics = OrderedDict()
    valid_metrics = set(metric_order(version))
    for field in body.split("/"):
        metric, separator, value = field.partition(":")
        if not separator or not metric or not value:
            raise ValueError("Malformed field {0!r} in vector {1}".format(field, vector))
        if metric in metrics:
            raise ValueError("Duplicate metric {0} in vector {1}".format(metric, vector))
        if metric not in valid_metrics:
            raise ValueError("Unknown metric {0} in vector {1}".format(metric, vector))
        metrics[metric] = value
    return prefix, version, metrics


def build_vector(prefix, metrics, order):
    fields = ["{0}:{1}".format(metric, metrics[metric]) for metric in order if metric in metrics]
    return prefix + "/" + "/".join(fields)


class Scored(object):
    """A vector plus the score selected for disposition decisions."""

    def __init__(self, vector, channel):
        self.vector = vector
        if vector.startswith("CVSS:3."):
            self.version = 3
            self.obj = CVSS3(vector)
            self.channel = channel
        elif vector.startswith("CVSS:4.0/"):
            self.version = 4
            self.obj = CVSS4(vector)
            self.channel = "base"
        else:
            raise ValueError("Unsupported vector: {0}".format(vector))

    def score(self):
        if self.version == 3:
            index = {"base": 0, "temporal": 1, "environmental": 2}[self.channel]
            scores = (
                self.obj.base_score,
                self.obj.temporal_score,
                self.obj.environmental_score,
            )
            return scores[index], self.obj.severities()[index]
        return self.obj.base_score, self.obj.severity

    def all_scores(self):
        if self.version == 3:
            scores = (
                self.obj.base_score,
                self.obj.temporal_score,
                self.obj.environmental_score,
            )
            severities = self.obj.severities()
            return list(zip(("base", "temporal", "environmental"), scores, severities))
        return [("combined", self.obj.base_score, self.obj.severity)]


def format_score(score):
    return "{0:.1f}".format(float(score))


def format_delta(delta):
    return "{0:+.1f}".format(float(delta))


def apply_subset(prefix, order, baseline, target, subset):
    metrics = OrderedDict(baseline)
    for metric in subset:
        if metric in target:
            metrics[metric] = target[metric]
        else:
            metrics.pop(metric, None)
    return build_vector(prefix, metrics, order)


def disputed_metrics(baseline, target, order):
    disputed = []
    for metric in order:
        left = baseline.get(metric, "X")
        right = target.get(metric, "X")
        if left != right:
            disputed.append(metric)
    return disputed


def enumerate_minimal(prefix, order, baseline, target, candidates, channel, max_size):
    base_scored = Scored(build_vector(prefix, baseline, order), channel)
    target_scored = Scored(build_vector(prefix, target, order), channel)
    base_score, base_tier = base_scored.score()
    target_score, target_tier = target_scored.score()

    singles = []
    for metric in candidates:
        vector = apply_subset(prefix, order, baseline, target, (metric,))
        score, tier = Scored(vector, channel).score()
        singles.append(
            {
                "metrics": (metric,),
                "vector": vector,
                "score": score,
                "tier": tier,
                "delta": float(score) - float(base_score),
            }
        )

    minimal = []
    limit = len(candidates) if max_size is None else min(max_size, len(candidates))
    for size in range(0, limit + 1):
        for subset in combinations(candidates, size):
            chosen = set(subset)
            if any(set(found["metrics"]).issubset(chosen) for found in minimal):
                continue
            vector = apply_subset(prefix, order, baseline, target, subset)
            score, tier = Scored(vector, channel).score()
            if tier == target_tier:
                minimal.append(
                    {
                        "metrics": subset,
                        "vector": vector,
                        "score": score,
                        "tier": tier,
                        "delta": float(score) - float(base_score),
                    }
                )

    return {
        "baseline_score": base_score,
        "baseline_tier": base_tier,
        "target_score": target_score,
        "target_tier": target_tier,
        "singles": singles,
        "minimal": minimal,
    }


def pair_interactions(prefix, order, baseline, target, candidates, singles, channel):
    """Compare joint effects with the sum of the singleton effects."""
    base_vector = build_vector(prefix, baseline, order)
    base_score = float(Scored(base_vector, channel).score()[0])
    single_delta = {item["metrics"][0]: item["delta"] for item in singles}
    rows = []
    for left, right in combinations(candidates, 2):
        vector = apply_subset(prefix, order, baseline, target, (left, right))
        score, tier = Scored(vector, channel).score()
        actual = float(score) - base_score
        additive = single_delta[left] + single_delta[right]
        if abs(actual - max(single_delta[left], single_delta[right])) < 0.05:
            effect = "masked"
        elif actual > additive + 0.15:
            effect = "synergy"
        elif actual < additive - 0.15:
            effect = "sub-additive"
        else:
            effect = "additive"
        rows.append(
            {
                "metrics": (left, right),
                "score": score,
                "tier": tier,
                "actual_delta": actual,
                "additive_delta": additive,
                "effect": effect,
                "vector": vector,
            }
        )
    return rows


def print_report(result, interactions, args, version):
    print("cvss library version: {0}".format(__version__))
    print("CVSS version: {0}".format("3.x" if version == 3 else "4.0"))
    print("score channel: {0}".format("base" if version == 4 else args.channel))
    if version == 4:
        print("note: CVSS 4.0 exposes one macrovector score; present threat/environmental")
        print("      metrics are already included in it.")
    print()

    print(
        "Baseline: {0} -> {1} {2}".format(
            format_score(result["baseline_score"]), result["baseline_tier"], args.baseline
        )
    )
    print(
        "Target:   {0} -> {1} {2}".format(
            format_score(result["target_score"]), result["target_tier"], args.target
        )
    )
    for label, vector in (("Baseline", args.baseline), ("Target", args.target)):
        scored = Scored(vector, args.channel)
        print(
            "{0} scores:  {1}".format(
                label,
                ", ".join(
                    "{0}={1} ({2})".format(name, format_score(score), tier)
                    for name, score, tier in scored.all_scores()
                ),
            )
        )
    print()

    print("Disputed metrics: {0}".format(", ".join(args._disputed) or "none"))
    print("Allowed candidates: {0}".format(", ".join(args._candidates) or "none"))
    if args._skipped:
        print("Skipped (not allowed/not score-affecting): {0}".format(", ".join(args._skipped)))
    print()

    print("Single-metric rescoring:")
    for item in result["singles"]:
        print(
            "  {0:<3} {1:>4} {2:<7} {3:<8} {4}".format(
                ",".join(item["metrics"]),
                format_score(item["score"]),
                item["tier"],
                format_delta(item["delta"]),
                "FLIPS" if item["tier"] == result["target_tier"] else "",
            )
        )
    if not any(item["tier"] == result["target_tier"] for item in result["singles"]):
        print("  -> no single metric reaches the target tier")
    print()

    minimal = result["minimal"]
    if not minimal:
        print("No subset of the allowed metrics reaches the target tier.")
        return

    min_size = min(len(item["metrics"]) for item in minimal)
    print("Inclusion-minimal combinations (minimum size = {0}):".format(min_size))
    for item in minimal:
        print(
            "  {0:<14} {1:>4} {2:<7} {3:<8} {4}".format(
                ",".join(item["metrics"]),
                format_score(item["score"]),
                item["tier"],
                format_delta(item["delta"]),
                item["vector"],
            )
        )
    print()

    print("Pair interactions (joint effect vs. sum of singleton effects):")
    for row in interactions:
        print(
            "  {0:<7} {1:>4} actual {2:<7} additive {3:<7} {4}".format(
                ",".join(row["metrics"]),
                format_score(row["score"]),
                format_delta(row["actual_delta"]),
                format_delta(row["additive_delta"]),
                row["effect"],
            )
        )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", default=SAMPLE_BASELINE, help="reviewer 1 vector")
    parser.add_argument("--target", default=SAMPLE_TARGET, help="reviewer 2 vector")
    parser.add_argument(
        "--channel",
        choices=("base", "temporal", "environmental"),
        default="environmental",
        help="CVSS 3.x score used for the disposition tier (default: environmental)",
    )
    parser.add_argument(
        "--allow",
        default=None,
        help="comma-separated metrics that may be re-scored (default: all disputed metrics)",
    )
    parser.add_argument(
        "--groups",
        default=None,
        help="comma-separated metric groups allowed to be mixed (default: all scoring groups)",
    )
    parser.add_argument("--max-size", type=int, default=None, help="maximum subset size to try")
    args = parser.parse_args(argv)

    try:
        base_prefix, base_version, baseline = parse_vector(args.baseline)
        target_prefix, target_version, target = parse_vector(args.target)
    except ValueError as error:
        parser.error(str(error))

    if base_version != target_version or base_prefix != target_prefix:
        parser.error("Both vectors must use the same CVSS version and prefix")
    version = base_version
    order = metric_order(version)
    lookup = group_lookup(version)

    disputed = disputed_metrics(baseline, target, order)
    default_groups = [group for group in metric_groups(version) if group != "supplemental"]
    allowed_groups = (
        [item.strip() for item in args.groups.split(",") if item.strip()]
        if args.groups
        else default_groups
    )
    allow = (
        [item.strip() for item in args.allow.split(",") if item.strip()]
        if args.allow
        else list(disputed)
    )

    candidates = []
    skipped = []
    for metric in disputed:
        if metric not in allow:
            skipped.append(metric + " (not in --allow)")
            continue
        group = lookup.get(metric)
        if group not in allowed_groups:
            skipped.append(metric + " (group " + str(group) + " not allowed)")
            continue
        if group == "supplemental":
            skipped.append(metric + " (supplemental, does not affect score)")
            continue
        candidates.append(metric)
    for metric in allow:
        if metric not in disputed:
            skipped.append(metric + " (not disputed by the reviewers)")

    args._disputed = disputed
    args._candidates = candidates
    args._skipped = skipped

    if len(candidates) > 16 and args.max_size is None:
        parser.error(
            "{0} disputed metrics would require an exponential search; "
            "pass --max-size to bound it".format(len(candidates))
        )

    result = enumerate_minimal(
        base_prefix, order, baseline, target, candidates, args.channel, args.max_size
    )
    interactions = pair_interactions(
        base_prefix, order, baseline, target, candidates, result["singles"], args.channel
    )
    print_report(result, interactions, args, version)
    return 0 if result["minimal"] else 1


if __name__ == "__main__":
    sys.exit(main())

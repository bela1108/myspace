"""Deterministic offline replay of 256 calibration curves."""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from mpmath.calculus.calibration_audit import (
    CONFIRMED_UNIQUE,
    INSUFFICIENT_EVIDENCE,
    MULTIPLE_AUTHORIZED_ROOTS,
    NO_AUTHORIZED_ROOT,
    NO_ROOT,
    TANGENT_EVIDENCE,
    audit_batch,
    audit_calibration_threshold,
)

try:
    import mpmath as mpmath_module
except ImportError:
    mpmath_module = None

CALIBRATION_RANGE = (1e-12, 1e8)
T_LOW = -12.0
T_HIGH = 8.0
REPLAY_SEED = 20261209
CASE_COUNT = 256
RELATIVE_ERROR_LIMIT = 1e-9
MEAN_EVALUATION_LIMIT = 250.0

STATUS_LABELS = {
    CONFIRMED_UNIQUE: "已确认唯一交点",
    MULTIPLE_AUTHORIZED_ROOTS: "多个合格交点",
    TANGENT_EVIDENCE: "相切/重根证据",
    NO_AUTHORIZED_ROOT: "授权区间无交点",
    NO_ROOT: "标定区域无交点",
    INSUFFICIENT_EVIDENCE: "证据不足",
}


@dataclass(frozen=True)
class ReplayCase:
    case_id: str
    category: str
    curve: Callable[[float], float]
    calibration_range: tuple[float, float]
    authorized_range: tuple[float, float]
    expected_status: str
    expected_threshold: float | None
    reference_log10: float | None
    reference_roots: tuple[float, ...]
    start_readings: tuple[float, ...]
    description: str


def _x_from_t(t_value: float) -> float:
    return 10.0 ** t_value


def _clamp_t(t_value: float) -> float:
    return min(T_HIGH, max(T_LOW, t_value))


def _authorized_from_t(
    center_t: float, left_width: float, right_width: float
) -> tuple[tuple[float, float], float, float]:
    left_t = _clamp_t(center_t - left_width)
    right_t = _clamp_t(center_t + right_width)
    if right_t <= left_t:
        right_t = min(T_HIGH, left_t + 1e-12)
    return (_x_from_t(left_t), _x_from_t(right_t)), left_t, right_t


def build_replay_cases(seed: int = REPLAY_SEED) -> list[ReplayCase]:
    rng = random.Random(seed)
    cases: list[ReplayCase] = []

    def add_case(**fields: Any) -> None:
        cases.append(
            ReplayCase(
                case_id=f"CAL-{len(cases) + 1:03d}",
                calibration_range=CALIBRATION_RANGE,
                **fields,
            )
        )

    for simple_index in range(194):
        if simple_index == 0:
            t_root = T_LOW
        elif simple_index == 1:
            t_root = rng.uniform(T_LOW + 0.001, T_LOW + 0.1)
        elif simple_index == 2:
            t_root = rng.uniform(T_LOW + 0.1, T_LOW + 0.3)
        elif simple_index == 191:
            t_root = rng.uniform(T_HIGH - 0.3, T_HIGH - 0.1)
        elif simple_index == 192:
            t_root = rng.uniform(T_HIGH - 0.1, T_HIGH - 0.001)
        elif simple_index == 193:
            t_root = T_HIGH
        else:
            t_root = rng.uniform(T_LOW, T_HIGH)
        root_x = _x_from_t(t_root)
        kind = rng.randrange(5)
        scale = rng.choice((0.25, 1.0, 2.0, 4.0))
        if kind == 0:
            curve = lambda x, t=t_root, s=scale: s * (math.log10(x) - t)
        elif kind == 1:
            steepness = rng.uniform(1.5, 4.0)
            curve = lambda x, t=t_root, k=steepness: math.tanh(
                k * (math.log10(x) - t)
            )
        elif kind == 2:
            curve = lambda x, t=t_root: (math.log10(x) - t) * (
                math.log10(x) - (t + 30.0)
            )
        elif kind == 3:
            curve = lambda x, r=root_x: (x - r) / max(1.0, abs(r))
        else:
            denominator = max(1.0, abs(root_x)) ** 2
            curve = lambda x, r=root_x, d=denominator: (
                (x - r) * (x + r + 1.0) / d
            )
        authorized, _, _ = _authorized_from_t(
            t_root, rng.uniform(0.35, 1.8), rng.uniform(0.35, 1.8)
        )
        start_readings = (
            _x_from_t(
                _clamp_t(
                    t_root
                    + rng.choice((-1.0, 1.0)) * rng.uniform(0.2, 1.0)
                )
            ),
            root_x,
            _x_from_t(
                _clamp_t(
                    t_root
                    + rng.choice((-1.0, 1.0)) * rng.uniform(1.5, 4.0)
                )
            ),
        )
        add_case(
            category="simple_unique",
            curve=curve,
            authorized_range=authorized,
            expected_status=CONFIRMED_UNIQUE,
            expected_threshold=root_x,
            reference_log10=t_root,
            reference_roots=(root_x,),
            start_readings=start_readings,
            description="one robust crossing in the full calibration span",
        )

    for _ in range(24):
        separation = rng.uniform(1.2, 5.2)
        side = rng.choice((-1.0, 1.0))
        if side > 0:
            t_authorized = rng.uniform(
                T_LOW + 1.0, T_HIGH - separation - 0.4
            )
            t_other = t_authorized + separation
        else:
            t_authorized = rng.uniform(
                T_LOW + separation + 0.4, T_HIGH - 1.0
            )
            t_other = t_authorized - separation
        authorized_x = _x_from_t(t_authorized)
        other_x = _x_from_t(t_other)
        width = rng.uniform(0.25, 0.7)
        if side > 0:
            left_width = rng.uniform(0.3, 1.0)
            right_width = min(width, separation / 2.0 - 0.12)
        else:
            left_width = min(width, separation / 2.0 - 0.12)
            right_width = rng.uniform(0.3, 1.0)
        authorized, _, _ = _authorized_from_t(
            t_authorized, left_width, right_width
        )
        amplitude = rng.choice((0.5, 1.0, 2.0))
        curve = lambda x, ta=t_authorized, to=t_other, a=amplitude: a * (
            math.log10(x) - ta
        ) * (math.log10(x) - to)
        add_case(
            category="authorized_branch_choice",
            curve=curve,
            authorized_range=authorized,
            expected_status=CONFIRMED_UNIQUE,
            expected_threshold=authorized_x,
            reference_log10=t_authorized,
            reference_roots=(authorized_x, other_x),
            start_readings=(
                other_x,
                authorized_x,
                _x_from_t((t_authorized + t_other) / 2.0),
            ),
            description="two crossings; only one lies in the authorized interval",
        )

    for _ in range(12):
        root_count = rng.choice((2, 2, 3))
        center_t = rng.uniform(-8.8, 6.2)
        span = rng.uniform(0.9, 3.2)
        root_ts = []
        for index in range(root_count):
            base = center_t + (
                index - (root_count - 1) / 2.0
            ) * span / (root_count - 1)
            root_ts.append(base + rng.uniform(-0.07, 0.07))
        root_ts.sort()
        half_span = (max(root_ts) - min(root_ts)) / 2.0
        authorized, _, _ = _authorized_from_t(
            sum(root_ts) / len(root_ts),
            half_span + rng.uniform(0.4, 0.9),
            half_span + rng.uniform(0.4, 0.9),
        )
        root_xs = tuple(_x_from_t(t) for t in root_ts)
        curve = lambda x, ts=tuple(root_ts): math.prod(
            (math.log10(x) - t) for t in ts
        )
        add_case(
            category="multiple_authorized_roots",
            curve=curve,
            authorized_range=authorized,
            expected_status=MULTIPLE_AUTHORIZED_ROOTS,
            expected_threshold=None,
            reference_log10=None,
            reference_roots=root_xs,
            start_readings=(
                root_xs[0],
                root_xs[-1],
                root_xs[len(root_xs) // 2],
            ),
            description="at least two distinct crossings inside authorization",
        )

    for _ in range(6):
        separation_t = rng.uniform(8e-5, 2.5e-4)
        center_t = rng.uniform(-10.5, 5.5)
        first_t = center_t - separation_t / 2.0
        second_t = center_t + separation_t / 2.0
        first_x, second_x = _x_from_t(first_t), _x_from_t(second_t)
        authorized, _, _ = _authorized_from_t(
            center_t, rng.uniform(0.4, 0.8), rng.uniform(0.4, 0.8)
        )
        curve = lambda x, a=first_t, b=second_t: (
            math.log10(x) - a
        ) * (math.log10(x) - b)
        add_case(
            category="close_coincident_roots",
            curve=curve,
            authorized_range=authorized,
            expected_status=MULTIPLE_AUTHORIZED_ROOTS,
            expected_threshold=None,
            reference_log10=None,
            reference_roots=(first_x, second_x),
            start_readings=(first_x, second_x, _x_from_t(center_t)),
            description="two close roots require local resolution and no single issue",
        )

    for _ in range(8):
        tangent_t = rng.uniform(-11.0, 7.0)
        tangent_x = _x_from_t(tangent_t)
        coefficient = rng.choice((0.25, 1.0, 4.0))
        sign = rng.choice((-1.0, 1.0))
        curve = lambda x, t=tangent_t, a=coefficient, s=sign: s * a * (
            math.log10(x) - t
        ) ** 2
        authorized, _, _ = _authorized_from_t(
            tangent_t, rng.uniform(0.8, 2.2), rng.uniform(0.8, 2.2)
        )
        add_case(
            category="tangent_contact",
            curve=curve,
            authorized_range=authorized,
            expected_status=TANGENT_EVIDENCE,
            expected_threshold=None,
            reference_log10=tangent_t,
            reference_roots=(tangent_x,),
            start_readings=(
                tangent_x,
                _x_from_t(_clamp_t(tangent_t + 0.5)),
                _x_from_t(_clamp_t(tangent_t - 0.5)),
            ),
            description="even-multiplicity contact has no sign-changing bracket",
        )

    for index in range(8):
        if index < 4:
            if index % 2 == 0:
                curve = lambda x: x + 1.0
                description = "positive linear curve has no positive calibration root"
            else:
                curve = lambda x: 1.0 + 0.2 * math.sin(2.0 * math.log10(x))
                description = "bounded positive oscillation has no intersection"
            authorized = (
                _x_from_t(rng.uniform(-8.0, -3.0)),
                _x_from_t(rng.uniform(2.0, 7.0)),
            )
            add_case(
                category="no_root",
                curve=curve,
                authorized_range=authorized,
                expected_status=NO_ROOT,
                expected_threshold=None,
                reference_log10=None,
                reference_roots=(),
                start_readings=(
                    authorized[0],
                    (authorized[0] + authorized[1]) / 2.0,
                    authorized[1],
                ),
                description=description,
            )
        else:
            low_side = index % 2 == 0
            if low_side:
                root_t = rng.uniform(-11.8, -10.2)
                auth_left_t, auth_right_t = -8.0, rng.uniform(1.0, 5.0)
            else:
                root_t = rng.uniform(6.2, 7.8)
                auth_left_t, auth_right_t = rng.uniform(-8.0, -4.0), 3.0
            root_x = _x_from_t(root_t)
            authorized = (_x_from_t(auth_left_t), _x_from_t(auth_right_t))
            curve = lambda x, t=root_t: math.log10(x) - t
            add_case(
                category="root_outside_authorization",
                curve=curve,
                authorized_range=authorized,
                expected_status=NO_AUTHORIZED_ROOT,
                expected_threshold=None,
                reference_log10=root_t,
                reference_roots=(root_x,),
                start_readings=(root_x, authorized[0], authorized[1]),
                description="a root exists but business authorization excludes it",
            )

    for _ in range(4):
        gap_center_t = rng.uniform(-10.0, 6.0)
        gap_half_width = rng.uniform(0.11, 0.16)

        def curve(
            x: float, center: float = gap_center_t, half: float = gap_half_width
        ) -> float:
            t_value = math.log10(x)
            if abs(t_value - center) < half:
                return float("nan")
            return t_value - center

        authorized, _, _ = _authorized_from_t(
            gap_center_t, rng.uniform(0.5, 1.2), rng.uniform(0.5, 1.2)
        )
        add_case(
            category="nonfinite_evidence_gap",
            curve=curve,
            authorized_range=authorized,
            expected_status=INSUFFICIENT_EVIDENCE,
            expected_threshold=None,
            reference_log10=gap_center_t,
            reference_roots=(_x_from_t(gap_center_t),),
            start_readings=(
                _x_from_t(gap_center_t),
                authorized[0],
                authorized[1],
            ),
            description="a calibration segment returns non-finite evidence",
        )

    if len(cases) != CASE_COUNT:
        raise RuntimeError(f"expected {CASE_COUNT} cases, built {len(cases)}")
    return cases


def _high_precision_relative_error(
    case: ReplayCase, actual: float | None, reference_context: Any
) -> float | None:
    if actual is None or case.reference_log10 is None:
        return None
    if reference_context is not None and mpmath_module is not None:
        reference = reference_context.power(
            10, reference_context.mpf(repr(case.reference_log10))
        )
        got = reference_context.mpf(actual)
        return float(abs(got - reference) / abs(reference))
    reference = _x_from_t(case.reference_log10)
    return abs(actual - reference) / max(abs(reference), 1e-300)


def isolation_check() -> dict[str, Any]:
    def broken_curve(_x: float) -> float:
        raise RuntimeError("isolated calibration evaluation failure")

    def unique_curve(x: float) -> float:
        return math.log10(x)

    def empty_curve(x: float) -> float:
        return x + 1.0

    reports = audit_batch(
        [
            ("ISOLATION-BROKEN", broken_curve, CALIBRATION_RANGE, (1e-6, 1e6)),
            ("ISOLATION-UNIQUE", unique_curve, CALIBRATION_RANGE, (1e-6, 1e6)),
            ("ISOLATION-EMPTY", empty_curve, CALIBRATION_RANGE, (1.0, 1e6)),
        ]
    )
    statuses = [report.status for report in reports]
    return {
        "passed": statuses
        == [INSUFFICIENT_EVIDENCE, CONFIRMED_UNIQUE, NO_ROOT],
        "statuses": statuses,
    }


def run_replay(
    cases: list[ReplayCase] | None = None,
    *,
    start_variants: bool = True,
) -> dict[str, Any]:
    cases = cases or build_replay_cases()
    reference_context = None
    if mpmath_module is not None:
        reference_context = mpmath_module.MPContext()
        reference_context.dps = 80

    records: list[dict[str, Any]] = []
    started = time.perf_counter()
    start_invariant_all = True

    for case in cases:
        canonical = audit_calibration_threshold(
            case.curve,
            case.calibration_range,
            case.authorized_range,
            case_id=case.case_id,
            initial_reading=case.start_readings[0],
        )
        start_invariant = True
        if start_variants:
            for reading in case.start_readings[1:]:
                variant = audit_calibration_threshold(
                    case.curve,
                    case.calibration_range,
                    case.authorized_range,
                    case_id=case.case_id,
                    initial_reading=reading,
                )
                same_status = variant.status == canonical.status
                if canonical.threshold is None or variant.threshold is None:
                    same_value = canonical.threshold == variant.threshold
                else:
                    scale = max(
                        abs(canonical.threshold), abs(variant.threshold), 1e-300
                    )
                    same_value = (
                        abs(canonical.threshold - variant.threshold) / scale
                        < 1e-12
                    )
                if not (same_status and same_value):
                    start_invariant = False
                    start_invariant_all = False

        relative_error = _high_precision_relative_error(
            case, canonical.threshold, reference_context
        )
        expected_match = canonical.status == case.expected_status
        records.append(
            {
                "case_id": case.case_id,
                "category": case.category,
                "expected_status": case.expected_status,
                "actual_status": canonical.status,
                "status_label": STATUS_LABELS[canonical.status],
                "expected_threshold": case.expected_threshold,
                "threshold": canonical.threshold,
                "relative_reference_error": relative_error,
                "function_evaluations": canonical.function_evaluations,
                "start_invariant": start_invariant,
                "expected_status_match": expected_match,
                "authorized_range": list(case.authorized_range),
                "reference_roots": list(case.reference_roots),
                "found_roots": [
                    {
                        "x": root.x,
                        "method": root.method,
                        "tangent": root.tangent,
                        "in_authorized": root.in_authorized,
                        "crossing": root.crossing,
                        "residual": root.residual,
                    }
                    for root in canonical.roots
                ],
                "reasons": canonical.reasons,
                "warnings": canonical.warnings,
            }
        )

    elapsed = time.perf_counter() - started
    status_counts = Counter(record["actual_status"] for record in records)
    expected_counts = Counter(record["expected_status"] for record in records)
    evaluation_counts = [record["function_evaluations"] for record in records]
    confirmed_records = [
        record for record in records if record["actual_status"] == CONFIRMED_UNIQUE
    ]
    errors = [
        record["relative_reference_error"]
        for record in confirmed_records
        if record["relative_reference_error"] is not None
    ]
    isolation = isolation_check()
    expected_matches = sum(record["expected_status_match"] for record in records)
    mean_evaluations = sum(evaluation_counts) / len(evaluation_counts)
    mean_confirmed_evaluations = (
        sum(record["function_evaluations"] for record in confirmed_records)
        / len(confirmed_records)
        if confirmed_records
        else 0.0
    )
    worst_error = max(errors, default=0.0)
    mean_error = sum(errors) / len(errors) if errors else 0.0
    passed = (
        len(cases) == CASE_COUNT
        and expected_matches == CASE_COUNT
        and worst_error < RELATIVE_ERROR_LIMIT
        and mean_evaluations < MEAN_EVALUATION_LIMIT
        and start_invariant_all
        and isolation["passed"]
    )

    return {
        "passed": passed,
        "case_count": len(cases),
        "seed": REPLAY_SEED,
        "calibration_span": list(CALIBRATION_RANGE),
        "elapsed_seconds": elapsed,
        "status_counts": dict(status_counts),
        "expected_status_counts": dict(expected_counts),
        "expected_status_matches": expected_matches,
        "confirmed_count": len(confirmed_records),
        "max_confirmed_relative_error": worst_error,
        "mean_confirmed_relative_error": mean_error,
        "relative_error_limit": RELATIVE_ERROR_LIMIT,
        "mean_function_evaluations": mean_evaluations,
        "mean_confirmed_function_evaluations": mean_confirmed_evaluations,
        "max_function_evaluations": max(evaluation_counts, default=0),
        "mean_evaluation_limit": MEAN_EVALUATION_LIMIT,
        "start_variants_per_case": 3 if start_variants else 1,
        "start_invariance_passed": start_invariant_all,
        "batch_isolation": isolation,
        "records": records,
    }


def write_markdown_report(summary: dict[str, Any], path: Path) -> None:
    category_stats: dict[str, dict[str, Any]] = {}
    for record in summary["records"]:
        stats = category_stats.setdefault(
            record["category"],
            {"count": 0, "evaluations": 0, "status": record["actual_status"]},
        )
        stats["count"] += 1
        stats["evaluations"] += record["function_evaluations"]

    lines = [
        "# 标定阈值回放审核报告",
        "",
        f"- 结果：{'PASS' if summary['passed'] else 'FAIL'}",
        f"- 随机种子：{summary['seed']}",
        f"- 曲线数量：{summary['case_count']}",
        f"- 标定跨度：{summary['calibration_span'][0]:.0e} 至 "
        f"{summary['calibration_span'][1]:.0e}",
        f"- 状态与预期一致：{summary['expected_status_matches']}/{summary['case_count']}",
        f"- 已确认唯一交点：{summary['confirmed_count']} 条",
        f"- 最大相对参考误差：{summary['max_confirmed_relative_error']:.3e} "
        f"（限制 < {summary['relative_error_limit']:.0e}）",
        f"- 平均函数评估：{summary['mean_function_evaluations']:.2f}/条 "
        f"（限制 < {summary['mean_evaluation_limit']:.0f}；最大值 "
        f"{summary['max_function_evaluations']}）",
        f"- 三起点变换一致性：{summary['start_invariance_passed']}",
        f"- 相邻曲线隔离：{summary['batch_isolation']['passed']} "
        f"（{summary['batch_isolation']['statuses']}）",
        "",
        "## 状态分布",
        "",
        "| 状态 | 数量 | 含义 |",
        "| --- | ---: | --- |",
    ]
    for status, count in sorted(summary["status_counts"].items()):
        lines.append(f"| {status} | {count} | {STATUS_LABELS[status]} |")
    lines.extend(
        [
            "",
            "## 夹具类别",
            "",
            "| 类别 | 数量 | 实际状态 | 平均评估次数 |",
            "| --- | ---: | --- | ---: |",
        ]
    )
    for category, stats in sorted(category_stats.items()):
        mean_evaluations = stats["evaluations"] / stats["count"]
        lines.append(
            f"| {category} | {stats['count']} | {stats['status']} "
            f"| {mean_evaluations:.1f} |"
        )
    lines.extend(
        [
            "",
            "## 裁决口径",
            "",
            "- confirmed_unique 仅用于授权区间内存在一个有括号和局部斜率证据的简单交点。",
            "- multiple_authorized_roots 表示授权区间内有多个可区分交点，不签发阈值。",
            "- tangent_evidence 表示相切或偶重接触，不能用低残差冒充唯一 crossing。",
            "- no_authorized_root / no_root 分别表示根在授权外或全区域无交点。",
            "- insufficient_evidence 表示非有限评估、预算缺口或无法排除隐藏交点。",
            "- 逐案例证据见 calibration_audit_results.csv 与 calibration_audit_report.json。",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")


def write_reports(
    summary: dict[str, Any], output_dir: Path
) -> tuple[Path, Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "calibration_audit_report.json"
    csv_path = output_dir / "calibration_audit_results.csv"
    markdown_path = output_dir / "calibration_audit_report.md"
    json_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    fields = [
        "case_id",
        "category",
        "expected_status",
        "actual_status",
        "status_label",
        "expected_threshold",
        "threshold",
        "relative_reference_error",
        "function_evaluations",
        "start_invariant",
        "expected_status_match",
    ]
    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for record in summary["records"]:
            writer.writerow(record)
    write_markdown_report(summary, markdown_path)
    return json_path, csv_path, markdown_path


def print_summary(
    summary: dict[str, Any],
    json_path: Path,
    csv_path: Path,
    markdown_path: Path,
) -> None:
    print(f"cases: {summary['case_count']}")
    print(f"status counts: {summary['status_counts']}")
    print(
        "expected status matches: "
        f"{summary['expected_status_matches']}/{summary['case_count']}"
    )
    print(
        "confirmed roots: "
        f"{summary['confirmed_count']}; max relative error: "
        f"{summary['max_confirmed_relative_error']:.3e} "
        f"(limit {summary['relative_error_limit']:.0e})"
    )
    print(
        "function evaluations/curve: "
        f"mean={summary['mean_function_evaluations']:.2f}, "
        f"confirmed-mean={summary['mean_confirmed_function_evaluations']:.2f}, "
        f"max={summary['max_function_evaluations']} "
        f"(mean limit {summary['mean_evaluation_limit']:.0f})"
    )
    print(f"start invariance: {summary['start_invariance_passed']}")
    print(f"adjacent-curve isolation: {summary['batch_isolation']}")
    print(f"elapsed: {summary['elapsed_seconds']:.2f}s")
    print(f"json report: {json_path}")
    print(f"csv report: {csv_path}")
    print(f"markdown report: {markdown_path}")
    print("RESULT: PASS" if summary["passed"] else "RESULT: FAIL")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts"),
        help="directory for JSON and CSV evidence",
    )
    parser.add_argument("--seed", type=int, default=REPLAY_SEED)
    parser.add_argument("--no-start-variants", action="store_true")
    args = parser.parse_args(argv)
    cases = build_replay_cases(args.seed)
    summary = run_replay(cases, start_variants=not args.no_start_variants)
    json_path, csv_path, markdown_path = write_reports(summary, args.output_dir)
    print_summary(summary, json_path, csv_path, markdown_path)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

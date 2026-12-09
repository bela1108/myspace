"""160 组离线数据回放与产物生成。

回放矩阵为 10 个样本量节点（1e4–1e7）× 16 个比例阈值，共 160 组；
每组在阈值相邻两侧探针上比较 float 窗口引擎与 mpmath 高精度参考，
并执行分组/百分比一致性、复杂度扫描、朴素整段对照与独立交叉校验。
"""

from __future__ import annotations

import csv
import json
import random
import time
from dataclasses import asdict
from fractions import Fraction
from pathlib import Path
from typing import Any, Sequence

from .counts import (
    AuditDataError,
    boundary_counts,
    count_verdict,
    normalize_material,
    percent_text,
    parse_limit,
)
from .discrete import (
    REFERENCE_REL_TOL,
    binomial_window,
    exact_binomial_tail_fraction,
    exact_hypergeometric_tail_fraction,
    hypergeometric_window,
    mpmath_beta_binom_tail,
    naive_whole_segment_binomial,
    relative_error,
)
from .report import write_report
from .verdict import audit_material

REPLAY_SEED = 20261209
#: 10 个样本量节点，端点恰为 1e4 与 1e7。
N_LEVELS: list[int] = [
    10_000,
    15_000,
    30_000,
    100_000,
    300_000,
    1_000_000,
    3_000_000,
    5_000_000,
    7_000_000,
    10_000_000,
]
#: 16 个比例阈值，从稀疏 1e-4 到 1/2。
P_LEVELS: list[Fraction] = [
    Fraction(1, 10_000),
    Fraction(1, 5_000),
    Fraction(1, 2_000),
    Fraction(1, 1_000),
    Fraction(1, 500),
    Fraction(1, 200),
    Fraction(1, 100),
    Fraction(3, 200),
    Fraction(1, 50),
    Fraction(1, 20),
    Fraction(1, 10),
    Fraction(1, 8),
    Fraction(3, 20),
    Fraction(1, 4),
    Fraction(3, 10),
    Fraction(1, 2),
]
DEFAULT_OUTDIR = Path("reports")
DEFAULT_REPORT = Path("归档报告.md")


def split_batches(n: int, k: int, rng: random.Random, batch_count: int) -> list[dict[str, int]]:
    """把 ``(n,k)`` 确定性拆成 ``batch_count`` 个整数短批，计数严格可加。"""
    batch_count = max(1, min(batch_count, n))
    if batch_count == 1:
        return [{"n": n, "k": k}]
    cuts = sorted(rng.sample(range(1, n), batch_count - 1))
    bounds = [0, *cuts, n]
    sizes = [bounds[i + 1] - bounds[i] for i in range(batch_count)]
    raw = [k * size / n for size in sizes]
    base = [int(value) for value in raw]
    remainder = k - sum(base)
    order = sorted(range(batch_count), key=lambda i: raw[i] - base[i], reverse=True)
    for offset in range(remainder):
        base[order[offset % batch_count]] += 1
    batches = [{"n": size, "k": defects} for size, defects in zip(sizes, base)]
    assert sum(b["n"] for b in batches) == n
    assert sum(b["k"] for b in batches) == k
    return batches


def build_dataset(seed: int = REPLAY_SEED) -> dict[str, Any]:
    """生成 160 组确定性离线回放数据。"""
    groups: list[dict[str, Any]] = []
    index = 0
    for n in N_LEVELS:
        for limit in P_LEVELS:
            boundary = boundary_counts(n, limit)
            k_obs = boundary.last_compliant if index % 2 == 0 else boundary.first_over
            population_total = max(10**12, n * 10**6)
            population_defects = (limit.numerator * population_total) // limit.denominator
            rng = random.Random(seed * 1_000_003 + index)
            batch_count = 3 + rng.randrange(5)
            batches = split_batches(n, k_obs, rng, batch_count)
            groups.append(
                {
                    "group_id": f"G{index:03d}",
                    "n": n,
                    "limit_fraction": f"{limit.numerator}/{limit.denominator}",
                    "limit_percent": percent_text(limit, digits=18),
                    "population_total": population_total,
                    "population_defects": population_defects,
                    "observed_k": k_obs,
                    "boundary_last_compliant": boundary.last_compliant,
                    "boundary_first_over": boundary.first_over,
                    "batch_count": len(batches),
                    "batches": batches,
                    "design_side": "threshold_compliant_side" if index % 2 == 0
                    else "threshold_over_side",
                }
            )
            index += 1
    return {
        "schema": "archive-audit-replay-data/1",
        "seed": seed,
        "description": "归档抽查离散概率参考 160 组离线回放数据（10 个 n 节点 × 16 个阈值）",
        "n_levels": N_LEVELS,
        "p_levels": [f"{f.numerator}/{f.denominator}" for f in P_LEVELS],
        "groups": groups,
    }


def _probe_error_rows(verdict) -> list[dict[str, Any]]:
    rows = []
    for probe in verdict.probes:
        rows.append(
            {
                "count": probe.count,
                "side": probe.side,
                "candidate": probe.tail_fast,
                "reference": probe.tail_reference,
                "error": probe.relative_error,
            }
        )
    return rows


def _window_metrics(verdict) -> dict[str, Any]:
    errors = [p.relative_error for p in verdict.probes if p.relative_error is not None]
    finite = [e for e in errors if e != float("inf")]
    return {
        "status": verdict.status,
        "reference_covered": verdict.reference_covered,
        "max_relative_error": verdict.max_reference_rel_error,
        "max_probe_error": max(finite) if finite else None,
        "terms": verdict.terms_evaluated,
        "engine_time_ms": verdict.engine_time_ms,
        "observed_tail": verdict.observed_tail,
        "boundary_first_over_tail": verdict.boundary_tail_first_over,
        "probe_errors": _probe_error_rows(verdict),
        "explanations": verdict.explanations,
    }


def _invariance_checks(group: dict[str, Any], canonical_ruling: str) -> dict[str, Any]:
    n = group["n"]
    k = group["observed_k"]
    limit = parse_limit(group["limit_fraction"])
    pooled_n, pooled_k = normalize_material({"n": n, "k": k})
    batch_n, batch_k = normalize_material({"batches": group["batches"]})
    regroup_rng = random.Random(REPLAY_SEED + 777 + int(group["group_id"][1:]))
    regrouped = split_batches(n, k, regroup_rng, 4)
    reg_n, reg_k = normalize_material({"batches": regrouped})
    percent_limit = group["limit_percent"]
    pct_limit = parse_limit(percent_limit)

    rulings = {
        "pooled_fraction": count_verdict(pooled_n, pooled_k, limit),
        "stored_batches": count_verdict(batch_n, batch_k, limit),
        "regrouped_batches": count_verdict(reg_n, reg_k, limit),
        "percent_text": count_verdict(n, k, pct_limit),
    }
    batch_audit = audit_material(
        {"batches": group["batches"]}, limit, model="binomial", run_reference=False
    )
    regroup_audit = audit_material(
        {"batches": regrouped}, limit, model="binomial", run_reference=False
    )
    percent_audit = audit_material(
        {"n": n, "k": k}, percent_limit, model="binomial", run_reference=False
    )
    tail_exact = (
        batch_audit.observed_tail is not None
        and regroup_audit.observed_tail is not None
        and batch_audit.observed_tail == regroup_audit.observed_tail
    )
    percent_tail_delta = None
    if percent_audit.observed_tail is not None:
        canonical = audit_material(
            {"n": n, "k": k}, limit, model="binomial", run_reference=False
        )
        if canonical.observed_tail is not None:
            percent_tail_delta = abs(
                percent_audit.observed_tail - canonical.observed_tail
            )
    ok = (
        all(ruling == canonical_ruling for ruling in rulings.values())
        and pooled_n == batch_n == reg_n == n
        and pooled_k == batch_k == reg_k == k
        and tail_exact
    )
    return {
        "ok": ok,
        "checks": 4,
        "rulings": rulings,
        "pooled_counts": [pooled_n, pooled_k],
        "batch_counts": [batch_n, batch_k],
        "regroup_counts": [reg_n, reg_k],
        "batch_tail_identical": tail_exact,
        "percent_tail_abs_delta": percent_tail_delta,
        "percent_limit_parsed": f"{pct_limit.numerator}/{pct_limit.denominator}",
    }


def complexity_probe() -> list[dict[str, Any]]:
    """固定 n=1e6、p=1%，扫描总人口 N，证明窗口项数不随 N 增长。"""
    n = 1_000_000
    limit = Fraction(1, 100)
    boundary = boundary_counts(n, limit)
    probes = [boundary.last_compliant, boundary.first_over]
    rows = []
    for population_total in [10**6, 10**9, 10**12, 10**15, 10**18]:
        k_total = (limit.numerator * population_total) // limit.denominator
        started = time.perf_counter()
        result = hypergeometric_window(population_total, k_total, n, probes)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        tail_probe = boundary.first_over if boundary.first_over in result.tails \
            else boundary.last_compliant
        rows.append(
            {
                "N": population_total,
                "K": k_total,
                "k_digits": len(str(k_total)),
                "n": n,
                "terms": result.terms,
                "window_lo": result.window_lo,
                "window_hi": result.window_hi,
                "time_ms": elapsed_ms,
                "tail_probe": tail_probe,
                "tail": result.tails[tail_probe],
                "truncated": result.truncated,
            }
        )
    return rows


def naive_contrast_rows(dataset: dict[str, Any]) -> list[dict[str, Any]]:
    """挑选跨规模代表组，运行朴素整段直算对照。"""
    groups = dataset["groups"]
    selected_indices = [ni * 16 for ni in range(len(N_LEVELS))] + [15, 159]
    rows = []
    for index in selected_indices:
        group = groups[index]
        limit = parse_limit(group["limit_fraction"])
        k0 = group["boundary_first_over"]
        contrast = naive_whole_segment_binomial(group["n"], limit, k0)
        row = asdict(contrast)
        row["group_id"] = group["group_id"]
        row["limit"] = group["limit_fraction"]
        rows.append(row)
    return rows


def cross_validate() -> dict[str, Any]:
    """精确分数 / Beta 公式 / SciPy 三类独立参考交叉校验。"""
    exact_rows: list[dict[str, Any]] = []
    exact_cases: list[tuple[str, Any, Fraction, Sequence[int]]] = [
        ("binomial", 200, Fraction(1, 100), [1, 2, 3]),
        ("binomial", 300, Fraction(1, 3), [99, 100, 101]),
        ("binomial", 120, Fraction(1, 4), [29, 30, 31]),
        ("binomial", 50, Fraction(1, 500), [0, 1]),
    ]
    for kind, size, limit, probes in exact_cases:
        window = binomial_window(size, limit, probes)
        for probe in probes:
            exact = exact_binomial_tail_fraction(
                size, limit.numerator, limit.denominator, probe
            )
            candidate = window.tails[probe]
            error = relative_error(candidate, float(exact))
            exact_rows.append(
                {"kind": kind, "size": size, "param": str(limit), "k": probe,
                 "candidate": candidate, "exact": float(exact), "error": error}
            )
    hyper_exact_cases = [
        (2_000, 20, 200, [1, 2, 3]),
        (500, 125, 100, [24, 25, 26]),
    ]
    for n_total, k_total, n_sample, probes in hyper_exact_cases:
        window = hypergeometric_window(n_total, k_total, n_sample, probes)
        for probe in probes:
            exact = exact_hypergeometric_tail_fraction(
                n_total, k_total, n_sample, probe
            )
            candidate = window.tails[probe]
            error = relative_error(candidate, float(exact))
            exact_rows.append(
                {"kind": "hypergeometric", "size": f"N={n_total},n={n_sample}",
                 "param": f"K={k_total}", "k": probe, "candidate": candidate,
                 "exact": float(exact), "error": error}
            )

    beta_rows: list[dict[str, Any]] = []
    beta_cases = [
        (10_000, Fraction(1, 10_000), [1, 2]),
        (100_000, Fraction(1, 100), [999, 1000, 1001]),
        (5_000, Fraction(1, 2), [2499, 2500, 2501]),
        (2_000, Fraction(1, 3), [666, 667, 668]),
    ]
    for n, limit, probes in beta_cases:
        window = binomial_window(n, limit, probes)
        for probe in probes:
            reference = mpmath_beta_binom_tail(n, probe, limit, dps=80)
            candidate = window.tails[probe]
            error = relative_error(candidate, reference)
            beta_rows.append(
                {"n": n, "p": str(limit), "k": probe, "candidate": candidate,
                 "reference": float(reference), "error": error}
            )

    scipy_binom_rows: list[dict[str, Any]] = []
    try:
        from scipy.stats import binom as scipy_binom

        for n in N_LEVELS:
            limit = Fraction(1, 100)
            boundary = boundary_counts(n, limit)
            probes = [boundary.last_compliant, boundary.first_over]
            window = binomial_window(n, limit, probes)
            max_error = 0.0
            for probe in probes:
                scipy_value = float(scipy_binom.sf(probe - 1, n, float(limit)))
                error = relative_error(window.tails[probe], scipy_value)
                max_error = max(max_error, error)
            scipy_binom_rows.append(
                {"n": n, "p": "1/100", "max_error": max_error}
            )
    except Exception as error:  # pragma: no cover - 外部 oracle 缺失时记录
        scipy_binom_rows = [{"error": f"scipy binom unavailable: {error}"}]

    scipy_hyper_rows: list[dict[str, Any]] = []
    try:
        from scipy.stats import hypergeom as scipy_hyper

        hyper_cases = [
            (100_000, 1_000, 10_000, 100),
            (1_000_000, 10_000, 10_000, 100),
            (10**9, 10**7, 10**5, 1000),
            (10**12, 10**10, 10**7, 100_000),
        ]
        for n_total, k_total, n_sample, first_over in hyper_cases:
            probes = [first_over - 1, first_over]
            window = hypergeometric_window(n_total, k_total, n_sample, probes)
            candidate = window.tails[first_over]
            scipy_value = float(
                scipy_hyper.sf(first_over - 1, n_total, k_total, n_sample)
            )
            if scipy_value == 0.0:
                error = None
                note = "SciPy 返回精确 0 端点（极端规模路径退化）"
            else:
                error = relative_error(candidate, scipy_value)
                note = None
            scipy_hyper_rows.append(
                {"N": n_total, "K": k_total, "n": n_sample, "k": first_over,
                 "candidate": candidate, "scipy": scipy_value, "error": error,
                 "note": note}
            )
    except Exception as error:  # pragma: no cover
        scipy_hyper_rows = [{"error": f"scipy hyper unavailable: {error}"}]

    return {
        "exact": {"rows": exact_rows, "max_error": max(r["error"] for r in exact_rows)},
        "beta": {"rows": beta_rows, "max_error": max(r["error"] for r in beta_rows)},
        "scipy_binom": {"rows": scipy_binom_rows,
                        "max_error": max((r.get("max_error", 0.0) for r in scipy_binom_rows), default=0.0)},
        "scipy_hyper": {"rows": scipy_hyper_rows},
    }


def edge_case_records() -> list[dict[str, Any]]:
    """故意构造缺计数/退化/越界材料，验证明确解释且永不通过。"""
    cases = [
        ("missing_k", {"n": 1000}, "1%"),
        ("missing_n", {"k": 10}, "1%"),
        ("percentage_only", {"rate": "1.2%"}, "1%"),
        ("non_discrete_count", {"n": 100, "k": 3.5}, "1%"),
        ("negative_count", {"n": -5, "k": 0}, "1%"),
        ("k_exceeds_n", {"n": 10, "k": 11}, "1%"),
        ("empty_batches", {"batches": []}, "1%"),
        ("limit_over_range", {"n": 100, "k": 1}, "150%"),
        ("hyper_missing_K", {"n": 1000, "k": 10}, "1%"),
        ("degenerate_p0_compliant", {"n": 1000, "k": 0}, "0"),
        ("degenerate_p0_over", {"n": 1000, "k": 1}, "0"),
        ("degenerate_p1", {"n": 1000, "k": 999}, "1"),
    ]
    records = []
    for name, material, limit in cases:
        kwargs = {}
        if name == "hyper_missing_K":
            kwargs = {"population_total": 10**12, "model": "hypergeometric"}
        verdict = audit_material(material, limit, group_id=name, **kwargs)
        records.append(
            {
                "name": name,
                "material": material,
                "limit": limit,
                "status": verdict.status,
                "reason_code": verdict.reason_code,
                "count_verdict": verdict.count_verdict,
                "reference_covered": verdict.reference_covered,
                "explanations": verdict.explanations,
            }
        )
    return records


def run_replay(
    dataset: dict[str, Any],
    outdir: str | Path = DEFAULT_OUTDIR,
    *,
    write_artifacts: bool = True,
    render_markdown: bool = True,
    report_path: str | Path = DEFAULT_REPORT,
    reference_dps: int = 70,
    error_tol: float = REFERENCE_REL_TOL,
) -> dict[str, Any]:
    """执行全部回放、校验并写出产物，返回可直接 JSON 序列化的报告载荷。"""
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    groups_data = dataset["groups"]
    started = time.perf_counter()
    results: list[dict[str, Any]] = []
    worst_probes: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}
    ruling_counts: dict[str, int] = {}
    invariance_failures = 0
    invariance_checks_total = 0
    overall_max_error = 0.0

    for group in groups_data:
        gid = group["group_id"]
        limit = parse_limit(group["limit_fraction"])
        n = group["n"]
        k = group["observed_k"]
        n_total = group["population_total"]
        k_total = group["population_defects"]

        bin_verdict = audit_material(
            {"n": n, "k": k}, limit, model="binomial",
            reference_dps=reference_dps, error_tol=error_tol, group_id=gid,
        )
        hyp_verdict = audit_material(
            {"n": n, "k": k}, limit, model="hypergeometric",
            population_total=n_total, population_defects=k_total,
            reference_dps=reference_dps, error_tol=error_tol, group_id=gid,
        )
        invariance = _invariance_checks(group, bin_verdict.count_verdict or "")
        if not invariance["ok"]:
            invariance_failures += 1
        invariance_checks_total += invariance["checks"]

        status_counts[bin_verdict.status] = status_counts.get(bin_verdict.status, 0) + 1
        ruling = bin_verdict.count_verdict or "unknown"
        ruling_counts[ruling] = ruling_counts.get(ruling, 0) + 1

        for model_name, verdict in (("binomial", bin_verdict), ("hypergeometric", hyp_verdict)):
            metrics = _window_metrics(verdict)
            for row in metrics["probe_errors"]:
                if row["error"] is None:
                    continue
                error_value = float(row["error"])
                if error_value != float("inf"):
                    overall_max_error = max(overall_max_error, error_value)
                worst_probes.append(
                    {
                        "group_id": gid,
                        "model": model_name,
                        "count": row["count"],
                        "side": row["side"],
                        "candidate": row["candidate"],
                        "reference": row["reference"],
                        "error": error_value,
                    }
                )

        results.append(
            {
                "group_id": gid,
                "n": n,
                "limit": group["limit_fraction"],
                "limit_percent": group["limit_percent"],
                "population_total": n_total,
                "population_defects": k_total,
                "observed_k": k,
                "design_side": group["design_side"],
                "boundary": {
                    "last_compliant": group["boundary_last_compliant"],
                    "first_over": group["boundary_first_over"],
                },
                "count_verdict": ruling,
                "binomial": _window_metrics(bin_verdict),
                "hypergeometric": _window_metrics(hyp_verdict),
                "invariance": invariance,
            }
        )

    worst_probes.sort(key=lambda item: item["error"], reverse=True)
    by_n_level = []
    for level_index, n in enumerate(N_LEVELS):
        level_groups = results[level_index * len(P_LEVELS):(level_index + 1) * len(P_LEVELS)]
        bin_max = max(g["binomial"]["max_probe_error"] or 0.0 for g in level_groups)
        hyp_max = max(g["hypergeometric"]["max_probe_error"] or 0.0 for g in level_groups)
        max_terms = max(
            max(g["binomial"]["terms"] or 0, g["hypergeometric"]["terms"] or 0)
            for g in level_groups
        )
        over_count = sum(1 for g in level_groups if g["count_verdict"] == "over_proportion")
        by_n_level.append(
            {"n": n, "bin_max_err": bin_max, "hyp_max_err": hyp_max,
             "max_terms": max_terms, "over_count": over_count}
        )

    complexity = complexity_probe()
    naive = naive_contrast_rows(dataset)
    cross = cross_validate()
    edge_cases = edge_case_records()

    accuracy_pass = sum(
        1
        for g in results
        if (g["binomial"]["max_probe_error"] is not None
            and g["binomial"]["max_probe_error"] < error_tol
            and g["hypergeometric"]["max_probe_error"] is not None
            and g["hypergeometric"]["max_probe_error"] < error_tol
            and g["binomial"]["reference_covered"]
            and g["hypergeometric"]["reference_covered"])
    )
    total_elapsed = time.perf_counter() - started

    complexity_terms = [row["terms"] for row in complexity]
    summary = {
        "groups_total": len(groups_data),
        "accuracy_gate": error_tol,
        "accuracy_pass_groups": accuracy_pass,
        "max_overall_rel_error": overall_max_error,
        "count_verdict_counts": ruling_counts,
        "status_counts": status_counts,
        "invariance_failures": invariance_failures,
        "invariance_checked": invariance_checks_total,
        "worst_probes": worst_probes[:10],
        "by_n_level": by_n_level,
        "complexity_terms_span": f"{min(complexity_terms)}–{max(complexity_terms)}",
        "replay_elapsed_seconds": total_elapsed,
        "cross_validation_max_errors": {
            "exact": cross["exact"]["max_error"],
            "beta": cross["beta"]["max_error"],
            "scipy_binom": cross["scipy_binom"]["max_error"],
        },
        "edge_cases_total": len(edge_cases),
        "edge_cases_non_pass": sum(
            1 for record in edge_cases if record["status"] != "pass"
        ),
    }
    meta = {
        "schema": dataset.get("schema", "archive-audit-replay/1"),
        "seed": dataset.get("seed", REPLAY_SEED),
        "n_min": min(N_LEVELS),
        "n_max": max(N_LEVELS),
        "n_levels": N_LEVELS,
        "p_levels_text": [percent_text(f, digits=6) for f in P_LEVELS],
        "reference_dps": reference_dps,
        "python_version": __import__("sys").version.split()[0],
        "mpmath_version": __import__("mpmath").__version__,
    }
    payload = {
        "meta": meta,
        "summary": summary,
        "groups": results,
        "by_n_level": by_n_level,
        "complexity": complexity,
        "naive": naive,
        "cross_checks": cross,
        "edge_cases": edge_cases,
    }

    if write_artifacts:
        _write_artifacts(payload, out)
        if render_markdown:
            write_report(payload, report_path)
    return payload


def _write_artifacts(payload: dict[str, Any], out: Path) -> None:
    (out / "replay_results_160.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    summary = dict(payload["summary"])
    summary.pop("worst_probes", None)
    summary.pop("by_n_level", None)
    (out / "replay_summary.json").write_text(
        json.dumps({"meta": payload["meta"], "summary": summary},
                   ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    with (out / "replay_results_160.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "group_id", "n", "limit", "limit_percent", "population_total",
            "population_defects", "observed_k", "design_side",
            "last_compliant", "first_over", "count_verdict",
            "bin_status", "bin_max_rel_err", "bin_terms", "bin_time_ms",
            "hyp_status", "hyp_max_rel_err", "hyp_terms", "hyp_time_ms",
            "invariance_ok",
        ])
        for group in payload["groups"]:
            writer.writerow([
                group["group_id"], group["n"], group["limit"], group["limit_percent"],
                group["population_total"], group["population_defects"],
                group["observed_k"], group["design_side"],
                group["boundary"]["last_compliant"], group["boundary"]["first_over"],
                group["count_verdict"],
                group["binomial"]["status"], group["binomial"]["max_relative_error"],
                group["binomial"]["terms"],
                f"{group['binomial']['engine_time_ms']:.4f}",
                group["hypergeometric"]["status"],
                group["hypergeometric"]["max_relative_error"],
                group["hypergeometric"]["terms"],
                f"{group['hypergeometric']['engine_time_ms']:.4f}",
                group["invariance"]["ok"],
            ])
    (out / "complexity_probe.json").write_text(
        json.dumps(payload["complexity"], ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    (out / "naive_contrast.json").write_text(
        json.dumps(payload["naive"], ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    (out / "cross_validation.json").write_text(
        json.dumps(payload["cross_checks"], ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    (out / "edge_cases.json").write_text(
        json.dumps(payload["edge_cases"], ensure_ascii=False, indent=2, allow_nan=False),
        encoding="utf-8",
    )


def write_dataset(dataset: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return target

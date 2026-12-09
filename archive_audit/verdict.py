"""抽查裁决编排：精确计数边界 + 离散概率参考覆盖证据。

裁决层级：

1. **计数超界裁决（权威、恒定）**：用整数交叉相乘判断 ``k/n`` 是否
   超过精确阈值 ``limit``。重新分组、改用百分比书写都不改变它；
2. **离散概率覆盖（准入条件）**：在阈值两侧探针上用窗口递推计算
   二项/超几何尾概率，并与 mpmath 高精度参考比较，最大相对误差
   小于 :data:`archive_audit.discrete.REFERENCE_REL_TOL` 才视为
   “确实经过离散概率参考覆盖”；
3. **结论**：计数超界且覆盖通过 -> ``reject_over_limit``；
   计数未超界且覆盖通过 -> ``pass``；计数缺失/不自洽 ->
   ``inconclusive``；概率覆盖失败 -> ``reference_unverified``
   （任何情况下都不得按“通过”处理）。
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Sequence

from .counts import (
    AuditDataError,
    Boundary,
    count_verdict,
    exact_rate_percent,
    normalize_material,
    parse_limit,
)
from .discrete import (
    REFERENCE_REL_TOL,
    WindowResult,
    binomial_window,
    hypergeometric_window,
    mpmath_binomial_window,
    mpmath_hypergeometric_window,
    relative_error,
)

#: 裁决状态常量。
PASS = "pass"
REJECT_OVER_LIMIT = "reject_over_limit"
INCONCLUSIVE = "inconclusive"
REFERENCE_UNVERIFIED = "reference_unverified"

#: 模型常量。
MODEL_BINOMIAL = "binomial"
MODEL_HYPERGEOMETRIC = "hypergeometric"


@dataclass
class ProbeEvidence:
    count: int
    side: str
    tail_fast: float
    tail_reference: float | None
    relative_error: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "side": self.side,
            "tail_probability": self.tail_fast,
            "tail_reference": self.tail_reference,
            "relative_error": self.relative_error,
        }


@dataclass
class AuditVerdict:
    """一份抽查材料的完整可审计裁决。"""

    status: str
    count_verdict: str | None
    n: int | None
    k: int | None
    limit: str | None
    limit_percent: str | None
    observed_rate_percent: str | None
    boundary: dict[str, Any] | None
    model: str | None
    probes: list[ProbeEvidence] = field(default_factory=list)
    observed_tail: float | None = None
    boundary_tail_first_over: float | None = None
    max_reference_rel_error: float | None = None
    reference_covered: bool = False
    terms_evaluated: int | None = None
    engine_time_ms: float | None = None
    explanations: list[str] = field(default_factory=list)
    reason_code: str | None = None
    risk_assessment: dict[str, Any] | None = None
    group_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "group_id": self.group_id,
            "status": self.status,
            "count_verdict": self.count_verdict,
            "reference_covered": self.reference_covered,
            "n": self.n,
            "k": self.k,
            "observed_rate_percent": self.observed_rate_percent,
            "limit": self.limit,
            "limit_percent": self.limit_percent,
            "boundary": self.boundary,
            "model": self.model,
            "observed_tail_probability_under_threshold": self.observed_tail,
            "first_over_tail_probability": self.boundary_tail_first_over,
            "max_reference_relative_error": self.max_reference_rel_error,
            "terms_evaluated": self.terms_evaluated,
            "engine_time_ms": self.engine_time_ms,
            "probes": [probe.to_dict() for probe in self.probes],
            "risk_assessment": self.risk_assessment,
            "reason_code": self.reason_code,
            "explanations": self.explanations,
        }


def _inconclusive(
    error: AuditDataError,
    *,
    group_id: str | None = None,
    limit: Any = None,
) -> AuditVerdict:
    limit_text = None
    limit_percent = None
    try:
        limit_f = parse_limit(limit)
        limit_text = f"{limit_f.numerator}/{limit_f.denominator}"
        from .counts import percent_text

        limit_percent = percent_text(limit_f)
    except Exception:
        pass
    return AuditVerdict(
        status=INCONCLUSIVE,
        count_verdict=None,
        n=None,
        k=None,
        limit=limit_text,
        limit_percent=limit_percent,
        observed_rate_percent=None,
        boundary=None,
        model=None,
        reason_code=error.code,
        explanations=[
            f"[{error.code}] {error.message}",
            "该记录未经过离散概率参考覆盖，按归档规则不得判定为通过；"
            "请补齐源数据中的整数计数后重新回放。",
        ],
        group_id=group_id,
    )


def _side_label(count: int, boundary: Boundary, observed: int) -> str:
    if count == observed:
        return "observed"
    if count == boundary.last_compliant:
        return "threshold_last_compliant"
    if count == boundary.first_over:
        return "threshold_first_over"
    if count < boundary.last_compliant:
        return "below_threshold_neighbor"
    return "above_threshold_neighbor"


def _risk_assessment(
    observed_tail: float, alpha: float | None) -> dict[str, Any] | None:
    if alpha is None:
        return None
    if not 0.0 < alpha < 1.0:
        raise ValueError("风险水平 alpha 必须位于 (0,1)。")
    return {
        "alpha": alpha,
        "tail_probability": observed_tail,
        "statistically_significant_exceedance": observed_tail < alpha,
        "note": (
            "尾概率是阈值分布下出现不小于观测计数的概率，仅作抽样风险证据；"
            "归档超界裁决以精确整数计数边界为准，二者不可互相替代。"
        ),
    }


def audit_material(
    material: Any,
    limit: Any,
    *,
    population_total: int | None = None,
    population_defects: int | None = None,
    model: str = "auto",
    alpha: float | None = None,
    run_reference: bool = True,
    reference_dps: int = 70,
    error_tol: float = REFERENCE_REL_TOL,
    group_id: str | None = None,
) -> AuditVerdict:
    """对一份抽查材料执行完整裁决。

    参数
    ----
    material:
        ``{'n':..,'k':..}``、批次字典列表，或批次 ``(n,k)`` 列表。
    limit:
        比例阈值，支持分数/小数/百分比字符串，见
        :func:`archive_audit.counts.parse_limit`。
    population_total / population_defects:
        有限总体 ``N`` 与总体偏差计数 ``K``。二者齐备且 ``model='auto'``
        时使用超几何离散参考；否则使用二项参考。
    model:
        ``'auto'``、``'binomial'`` 或 ``'hypergeometric'``。
    alpha:
        可选单侧风险水平；提供时额外给出统计显著性说明，不改变计数裁决。
    """
    try:
        limit_f = parse_limit(limit)
        n_int, k_int = normalize_material(material)
    except AuditDataError as error:
        return _inconclusive(error, group_id=group_id, limit=limit)

    boundary = None
    try:
        from .counts import boundary_counts

        boundary = boundary_counts(n_int, limit_f)
        ruling = count_verdict(n_int, k_int, limit_f)
    except AuditDataError as error:
        return _inconclusive(error, group_id=group_id, limit=limit)

    explanations: list[str] = []
    use_hyper = model == MODEL_HYPERGEOMETRIC
    if model == "auto":
        use_hyper = population_total is not None and population_defects is not None
    if model not in ("auto", MODEL_BINOMIAL, MODEL_HYPERGEOMETRIC):
        return _inconclusive(
            AuditDataError("invalid_model", f"未知模型 {model!r}。"),
            group_id=group_id,
            limit=limit,
        )

    if use_hyper:
        if population_total is None or population_defects is None:
            return _inconclusive(
                AuditDataError(
                    "missing_population_counts",
                    "请求有限总体超几何参考，但源数据未同时包含总人口 N 与总体偏差计数 K；"
                    "不能用阈值反推的 K 冒充源数据计数。请改用二项参考，或补齐 N、K。",
                ),
                group_id=group_id,
                limit=limit,
            )
        try:
            n_total = int(population_total)
            k_total = int(population_defects)
        except (TypeError, ValueError):
            return _inconclusive(
                AuditDataError("invalid_population_counts", "N、K 必须是整数计数。"),
                group_id=group_id,
                limit=limit,
            )
        if not (0 <= k_total <= n_total) or n_int > n_total:
            return _inconclusive(
                AuditDataError(
                    "population_counts_inconsistent",
                    f"有限总体计数不自洽：N={n_total}, K={k_total}, 样本 n={n_int}。",
                ),
                group_id=group_id,
                limit=limit,
            )
        model_name = MODEL_HYPERGEOMETRIC
        explanations.append(
            f"采用有限总体超几何离散参考 Hypergeom(N={n_total}, K={k_total}, n={n_int})，"
            "对应无放回抽查；递推窗口项数与总人口 N 无关。"
        )
        sampling_fraction = n_int / n_total if n_total else 0.0
        explanations.append(
            f"抽查比例 n/N={sampling_fraction:.3e} 极小；超几何分布在 n/N→0 时"
            "收敛到阈值 p=K/N（此处约 "
            f"{k_total / n_total:.12g}）的二项分布。"
        )
    else:
        model_name = MODEL_BINOMIAL
        explanations.append(
            f"采用二项离散参考 Bin(n={n_int}, p={limit_f.numerator}/{limit_f.denominator})；"
            "抽查比例极小或过程抽样时，这是与离散计数匹配的参考分布。"
        )
        if population_total is not None and population_defects is None:
            explanations.append(
                "源数据给出了总人口 N 但未包含总体偏差计数 K，无法构造超几何参考；"
                "按“不臆造所需计数”原则回退到二项参考，并在此明确记录该缺失。"
            )
        elif population_total is None:
            explanations.append(
                "源数据未提供有限总人口 N；本裁决不依赖 N，计算量不随总人口线性增长。"
            )

    if limit_f == 0:
        explanations.append(
            "阈值 p=0 是退化有限概率边界：参考分布恒为 X=0；k=0 时尾概率为 1，"
            "k>=1 时尾概率精确为 0，无需浮点近似。"
        )
    elif limit_f == 1:
        explanations.append(
            "阈值 p=1 是退化有限概率边界：参考分布恒为 X=n；任何合法 k<=n 都不超界，"
            "尾概率按支撑端点精确取 0/1。"
        )

    probes = boundary.side_probes(extra=1)
    if k_int not in probes:
        probes = sorted(set(probes) | {k_int})

    started = time.perf_counter()
    if model_name == MODEL_BINOMIAL:
        fast: WindowResult = binomial_window(n_int, limit_f, probes)
        reference: WindowResult | None = (
            mpmath_binomial_window(n_int, limit_f, probes, dps=reference_dps)
            if run_reference
            else None
        )
    else:
        fast = hypergeometric_window(n_total, k_total, n_int, probes)
        reference = (
            mpmath_hypergeometric_window(
                n_total, k_total, n_int, probes, dps=reference_dps
            )
            if run_reference
            else None
        )
    engine_time_ms = (time.perf_counter() - started) * 1000.0

    evidence: list[ProbeEvidence] = []
    max_error: float | None = 0.0 if reference is not None else None
    covered = reference is not None and not fast.truncated and not reference.truncated
    for probe in fast.probes:
        fast_value = float(fast.tails[probe])
        ref_value = None
        error = None
        if reference is not None and probe in reference.tails:
            ref_mp = reference.tails[probe]
            ref_value = float(ref_mp)
            error = relative_error(fast_value, ref_mp)
            if math_is_finite(error):
                max_error = max(max_error or 0.0, error)
            elif error == math_inf():
                max_error = math_inf()
            if error is None or error > error_tol:
                covered = False
        else:
            covered = False
        evidence.append(
            ProbeEvidence(
                count=probe,
                side=_side_label(probe, boundary, k_int),
                tail_fast=fast_value,
                tail_reference=ref_value,
                relative_error=error,
            )
        )

    observed_tail = float(fast.tails[k_int]) if k_int in fast.tails else None
    first_over = boundary.first_over
    boundary_tail = (
        float(fast.tails[first_over]) if first_over in fast.tails else None
    )

    if reference is not None:
        if max_error is None or max_error > error_tol or not covered:
            status = REFERENCE_UNVERIFIED
            explanations.append(
                f"离散概率参考未通过 {error_tol:.0e} 相对误差门控"
                f"（最大误差 {max_error}）；该材料不得通过抽查。"
            )
        else:
            status = (
                REJECT_OVER_LIMIT if ruling == "over_proportion" else PASS
            )
            explanations.append(
                f"全部 {len(evidence)} 个阈值侧探针均由离散分布窗口递推覆盖，"
                f"与 {reference.arithmetic} 参考的最大相对误差为 "
                f"{max_error:.3e}（门限 {error_tol:.0e}），参考覆盖成立。"
            )
    else:
        status = REFERENCE_UNVERIFIED
        explanations.append("未运行离散概率参考；按准入规则不能判定通过。")

    risk = None
    if alpha is not None and observed_tail is not None:
        try:
            risk = _risk_assessment(observed_tail, alpha)
        except ValueError as error:
            return _inconclusive(
                AuditDataError("invalid_alpha", str(error)),
                group_id=group_id,
                limit=limit,
            )

    boundary_dict = {
        "last_compliant_count": boundary.last_compliant,
        "first_over_count": boundary.first_over,
        "threshold_fraction": boundary.limit_canonical,
        "threshold_percent": boundary.limit_percent,
        "note": (
            "last_compliant 是满足 k/n<=limit 的最大整数；"
            "first_over 是首个 k/n>limit 的整数。"
        ),
    }
    return AuditVerdict(
        status=status,
        count_verdict=ruling,
        n=n_int,
        k=k_int,
        limit=boundary.limit_canonical,
        limit_percent=boundary.limit_percent,
        observed_rate_percent=exact_rate_percent(n_int, k_int),
        boundary=boundary_dict,
        model=model_name,
        probes=evidence,
        observed_tail=observed_tail,
        boundary_tail_first_over=boundary_tail,
        max_reference_rel_error=max_error if math_is_finite(max_error) else None,
        reference_covered=covered,
        terms_evaluated=fast.terms,
        engine_time_ms=engine_time_ms,
        explanations=explanations,
        risk_assessment=risk,
        group_id=group_id,
    )


def math_is_finite(value: Any) -> bool:
    import math

    return isinstance(value, (int, float)) and math.isfinite(float(value))


def math_inf() -> float:
    import math

    return math.inf

"""离散概率参考：二项分布与超几何分布的稳定尾概率计算。

设计要点（对应归档回放的硬性要求）：

- 不在 ``0..n`` 整段上直接累加 PMF。大样本、小抽查比例时，
  ``P(X=0)=(1-p)^n`` 会下溢为 0，从端点递推会让整段结果坍缩成
  0/1 一个端点；
- 改为在阈值计数附近建立**短窗口**，用相邻 PMF 比值递推相对权重，
  再以窗口内权重总和归一化。锚点 PMF 的绝对大小被消去，
  窗口只覆盖质量集中区域，项数为 ``O(sqrt(n p (1-p)) log(1/eps))``，
  与总人口数 ``N`` 无关；
- 同一套递推算法分别用 ``float64``（生产快速路径）与
  ``mpmath`` 高精度（可靠参考路径）执行；
- 小样本另有精确整数分数参考与 mpmath 不完全 Beta 独立公式交叉校验。
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Callable, Sequence

import mpmath as mp

from .counts import parse_limit

#: 回放裁决要求的参考相对误差上限。
REFERENCE_REL_TOL = 1e-8
#: float 窗口向外扩展的相对权重停止阈值（相对窗口峰值）。
FLOAT_WEIGHT_STOP = 1e-16
#: 窗口最大项数保护；正常参数下远不会触及。
MAX_WINDOW_TERMS = 200_000


@dataclass
class WindowResult:
    """一次短窗口递推的结果。

    ``tails[p] = P(X >= p)``，``pmfs[p] = P(X = p)``；
    高精度参考路径中值为 mpmath 任意精度数，快速路径中为 float。
    """

    tails: dict[int, Any]
    pmfs: dict[int, Any]
    terms: int
    window_lo: int
    window_hi: int
    mode_hint: int
    truncated: bool = False
    arithmetic: str = "float64"
    stop_eps: Any = FLOAT_WEIGHT_STOP
    probes: list[int] = field(default_factory=list)


@dataclass
class NaiveContrast:
    """刻意朴素的整段直算对照结果（仅用于揭示端点坍缩，不用于裁决）。"""

    n: int
    k0: int
    p0: float
    cdf_below: float
    tail: float
    iterations: int
    underflowed: bool
    collapsed_endpoint: bool
    note: str


def _window_core(
    ratio: Callable[[int], Any],
    support_lo: int,
    support_hi: int,
    mode_hint: int,
    probes: Sequence[int],
    *,
    stop_eps: Any,
    sum_fn: Callable[[Any], Any],
    arithmetic: str,
    max_terms: int = MAX_WINDOW_TERMS,
) -> WindowResult:
    """相对权重窗口递推的通用核心，float 与 mpmath 共用。

    ``ratio(k)`` 必须返回 ``P(X=k)/P(X=k-1)``。
    权重以模式附近的锚点为 1，沿比值向两侧扩展；
    扩展至少覆盖全部探针，直到边缘权重相对峰值足够小。
    """
    valid_probes = sorted({int(p) for p in probes if support_lo <= p <= support_hi})
    if not valid_probes:
        valid_probes = [max(support_lo, min(support_hi, int(mode_hint)))]
    must_lo = valid_probes[0]
    must_hi = valid_probes[-1]
    anchor = max(support_lo, min(support_hi, int(mode_hint)))

    weights: dict[int, Any] = {anchor: 1}
    peak = 1
    truncated = False

    k = anchor
    while k < support_hi:
        next_k = k + 1
        weights[next_k] = weights[k] * ratio(next_k)
        k = next_k
        if weights[k] > peak:
            peak = weights[k]
        if k >= must_hi and weights[k] / peak < stop_eps:
            break
        if len(weights) > max_terms:
            truncated = True
            break

    k = anchor
    while k > support_lo:
        weights[k - 1] = weights[k] / ratio(k)
        k -= 1
        if weights[k] > peak:
            peak = weights[k]
        if k <= must_lo and weights[k] / peak < stop_eps:
            break
        if len(weights) > max_terms:
            truncated = True
            break

    total = sum_fn(weights.values())
    tails: dict[int, Any] = {}
    pmfs: dict[int, Any] = {}
    for probe in valid_probes:
        tail_weight = sum_fn(
            weight for count, weight in weights.items() if count >= probe
        )
        tails[probe] = tail_weight / total
        if probe in weights:
            pmfs[probe] = weights[probe] / total
    return WindowResult(
        tails=tails,
        pmfs=pmfs,
        terms=len(weights),
        window_lo=min(weights),
        window_hi=max(weights),
        mode_hint=anchor,
        truncated=truncated,
        arithmetic=arithmetic,
        stop_eps=stop_eps,
        probes=valid_probes,
    )


def _binomial_ratio(n: int, odds: Any) -> Callable[[int], Any]:
    def ratio(k: int) -> Any:
        return (n - k + 1) / k * odds

    return ratio


def binomial_window(
    n: int,
    limit: Fraction | str | float | int,
    probes: Sequence[int],
    *,
    rel_stop: float = FLOAT_WEIGHT_STOP,
    max_terms: int = MAX_WINDOW_TERMS,
) -> WindowResult:
    """float64 二项分布 ``Bin(n, limit)`` 的窗口尾概率。"""
    limit_f = parse_limit(limit)
    n_int = int(n)
    if limit_f == 0:
        return _degenerate_window(n_int, 0, probes, "float64")
    if limit_f == 1:
        return _degenerate_window(n_int, n_int, probes, "float64")
    p_float = float(limit_f)
    odds = p_float / (1.0 - p_float)
    mode_hint = int((n_int + 1) * p_float)
    return _window_core(
        _binomial_ratio(n_int, odds),
        0,
        n_int,
        mode_hint,
        probes,
        stop_eps=rel_stop,
        sum_fn=math.fsum,
        arithmetic="float64-binomial",
        max_terms=max_terms,
    )


def hypergeometric_window(
    population_total: int,
    population_defects: int,
    sample_n: int,
    probes: Sequence[int],
    *,
    rel_stop: float = FLOAT_WEIGHT_STOP,
    max_terms: int = MAX_WINDOW_TERMS,
) -> WindowResult:
    """float64 超几何分布 ``Hypergeom(N, K, n)`` 的窗口尾概率。

    ``N`` 为总人口、``K`` 为总体中偏差计数、``n`` 为抽查样本量。
    递推比值只含 O(1) 次大整数运算，循环项数不随 ``N`` 增长。
    """
    n_total = int(population_total)
    k_total = int(population_defects)
    n_sample = int(sample_n)
    if not (0 <= k_total <= n_total):
        raise ValueError(f"总体偏差计数 K={k_total} 不在 [0, N={n_total}] 内。")
    if not (0 <= n_sample <= n_total):
        raise ValueError(f"抽查样本量 n={n_sample} 不在 [0, N={n_total}] 内。")
    support_lo = max(0, n_sample - (n_total - k_total))
    support_hi = min(n_sample, k_total)
    if support_lo == support_hi:
        return _degenerate_window(n_sample, support_lo, probes, "float64-hypergeometric")
    mode_hint = ((n_sample + 1) * (k_total + 1)) // (n_total + 2)

    def ratio(k: int) -> float:
        return (
            (k_total - k + 1)
            / k
            * (n_sample - k + 1)
            / (n_total - k_total - n_sample + k)
        )

    return _window_core(
        ratio,
        support_lo,
        support_hi,
        mode_hint,
        probes,
        stop_eps=rel_stop,
        sum_fn=math.fsum,
        arithmetic="float64-hypergeometric",
        max_terms=max_terms,
    )


def _degenerate_window(
    n: int, fixed_count: int, probes: Sequence[int], arithmetic: str
) -> WindowResult:
    """处理 ``p=0``/``p=1`` 或超几何支撑退化为单点的有限概率边界。"""
    valid_probes = sorted({int(p) for p in probes if 0 <= p <= n})
    requested = sorted({int(p) for p in probes})
    tails = {}
    pmfs = {}
    for probe in requested:
        tails[probe] = 1.0 if probe <= fixed_count else 0.0
        pmfs[probe] = 1.0 if probe == fixed_count else 0.0
    return WindowResult(
        tails=tails,
        pmfs=pmfs,
        terms=1,
        window_lo=fixed_count,
        window_hi=fixed_count,
        mode_hint=fixed_count,
        arithmetic=arithmetic + "-degenerate",
        stop_eps=0.0,
        probes=valid_probes,
    )


def _mp_context(dps: int) -> mp.MPContext:
    ctx = mp.MPContext()
    ctx.dps = dps
    return ctx


def mpmath_binomial_window(
    n: int,
    limit: Fraction | str | float | int,
    probes: Sequence[int],
    *,
    dps: int = 70,
    stop_decades: int = 30,
    max_terms: int = MAX_WINDOW_TERMS,
) -> WindowResult:
    """mpmath 高精度二项窗口参考（可靠参考路径）。"""
    ctx = _mp_context(dps)
    limit_f = parse_limit(limit)
    n_int = int(n)
    if limit_f == 0:
        return _mp_degenerate(n_int, 0, probes, ctx)
    if limit_f == 1:
        return _mp_degenerate(n_int, n_int, probes, ctx)
    p_value = ctx.mpf(limit_f.numerator) / ctx.mpf(limit_f.denominator)
    odds = p_value / (1 - p_value)
    mode_hint = int((n_int + 1) * float(limit_f))

    def ratio(k: int) -> Any:
        return ctx.mpf(n_int - k + 1) / k * odds

    return _window_core(
        ratio,
        0,
        n_int,
        mode_hint,
        probes,
        stop_eps=ctx.mpf(10) ** (-stop_decades),
        sum_fn=ctx.fsum,
        arithmetic=f"mpmath{dps}dps-binomial",
        max_terms=max_terms,
    )


def mpmath_hypergeometric_window(
    population_total: int,
    population_defects: int,
    sample_n: int,
    probes: Sequence[int],
    *,
    dps: int = 70,
    stop_decades: int = 30,
    max_terms: int = MAX_WINDOW_TERMS,
) -> WindowResult:
    """mpmath 高精度超几何窗口参考。"""
    ctx = _mp_context(dps)
    n_total = int(population_total)
    k_total = int(population_defects)
    n_sample = int(sample_n)
    support_lo = max(0, n_sample - (n_total - k_total))
    support_hi = min(n_sample, k_total)
    if support_lo == support_hi:
        return _mp_degenerate(n_sample, support_lo, probes, ctx)
    mode_hint = ((n_sample + 1) * (k_total + 1)) // (n_total + 2)

    def ratio(k: int) -> Any:
        return (
            ctx.mpf(k_total - k + 1)
            / k
            * ctx.mpf(n_sample - k + 1)
            / ctx.mpf(n_total - k_total - n_sample + k)
        )

    return _window_core(
        ratio,
        support_lo,
        support_hi,
        mode_hint,
        probes,
        stop_eps=ctx.mpf(10) ** (-stop_decades),
        sum_fn=ctx.fsum,
        arithmetic=f"mpmath{dps}dps-hypergeometric",
        max_terms=max_terms,
    )


def _mp_degenerate(n: int, fixed_count: int, probes: Sequence[int], ctx: mp.MPContext) -> WindowResult:
    valid_probes = sorted({int(p) for p in probes if 0 <= p <= n})
    one = ctx.mpf(1)
    zero = ctx.mpf(0)
    requested = sorted({int(p) for p in probes})
    tails = {probe: (one if probe <= fixed_count else zero) for probe in requested}
    pmfs = {probe: (one if probe == fixed_count else zero) for probe in requested}
    return WindowResult(
        tails=tails,
        pmfs=pmfs,
        terms=1,
        window_lo=fixed_count,
        window_hi=fixed_count,
        mode_hint=fixed_count,
        arithmetic=f"mpmath{ctx.dps}dps-degenerate",
        stop_eps=zero,
        probes=valid_probes,
    )


def mpmath_beta_binom_tail(
    n: int, k0: int, limit: Fraction | str | float | int, *, dps: int = 80
) -> mp.mpf:
    """独立公式参考：正则化不完全 Beta 给出的二项上尾 ``P(X >= k0)``。

    恒等式 ``P(X >= k) = I_p(k, n-k+1)``。大参数下 mpmath 的
    ``betainc`` 可能很慢，因此该参考只在中等样本量的交叉校验中使用。
    """
    ctx = _mp_context(dps)
    limit_f = parse_limit(limit)
    n_int = int(n)
    k_int = int(k0)
    if k_int <= 0:
        return ctx.mpf(1)
    if k_int > n_int:
        return ctx.mpf(0)
    p_value = ctx.mpf(limit_f.numerator) / ctx.mpf(limit_f.denominator)
    return ctx.betainc(k_int, n_int - k_int + 1, 0, p_value, regularized=True)


def exact_binomial_tail_fraction(
    n: int, numerator: int, denominator: int, k0: int
) -> Fraction:
    """小样本精确二项上尾（Python 大整数分数，作为金标准参考）。

    阈值 ``p = numerator/denominator``，
    ``P(X >= k0) = Σ C(n,k) a^k (b-a)^(n-k) / b^n``。
    仅用于 ``n`` 较小的测试，不在 1e4..1e7 回放中使用。
    """
    n_int = int(n)
    a = int(numerator)
    b = int(denominator)
    if not (0 <= a <= b and b > 0):
        raise ValueError("阈值分数必须满足 0 <= a <= b 且 b>0。")
    start = max(0, int(k0))
    numerator_sum = 0
    for k in range(start, n_int + 1):
        numerator_sum += (
            math.comb(n_int, k) * (a**k) * ((b - a) ** (n_int - k))
        )
    return Fraction(numerator_sum, b**n_int)


def exact_hypergeometric_tail_fraction(
    population_total: int, population_defects: int, sample_n: int, k0: int
) -> Fraction:
    """小总体精确超几何上尾（大整数分数金标准）。"""
    n_total = int(population_total)
    k_total = int(population_defects)
    n_sample = int(sample_n)
    support_lo = max(0, n_sample - (n_total - k_total))
    support_hi = min(n_sample, k_total)
    numerator_sum = 0
    for k in range(support_lo, support_hi + 1):
        if k >= k0:
            numerator_sum += math.comb(k_total, k) * math.comb(
                n_total - k_total, n_sample - k
            )
    return Fraction(numerator_sum, math.comb(n_total, n_sample))


def naive_whole_segment_binomial(
    n: int,
    limit: Fraction | str | float | int,
    k0: int,
) -> NaiveContrast:
    """刻意朴素的整段递推对照：从 ``k=0`` 的直接 float PMF 扫到阈值。

    当 ``(1-p)^n`` 下溢为 0 时，从端点启动的递推永远为 0，
    整段 CDF 坍缩、尾概率只剩 ``1`` 这个端点。该函数仅用于
    回放中的退化对照，绝不参与归档裁决。
    """
    limit_f = parse_limit(limit)
    n_int = int(n)
    k_int = int(k0)
    p_float = float(limit_f)
    p0 = (1.0 - p_float) ** n_int
    underflowed = p0 == 0.0
    odds = p_float / (1.0 - p_float) if p_float < 1.0 else math.inf
    pmf = p0
    cdf_below = 0.0
    for k in range(k_int):
        if k > 0 and not underflowed:
            pmf = pmf * (n_int - k + 1) / k * odds
        cdf_below += pmf
    tail = 1.0 - cdf_below
    collapsed = underflowed or tail == 0.0 or tail == 1.0
    if underflowed:
        note = (
            f"P(X=0)=(1-p)^n={p0!r} 已下溢为 0；从整段端点递推得到的 CDF "
            f"全为 0，尾概率坍缩为端点 1，无法分出阈值两侧。"
        )
    elif collapsed:
        note = f"整段直算尾概率坍缩为端点 {tail!r}，丢失阈值附近的离散结构。"
    else:
        note = "整段直算未发生端点坍缩；仍扫描了 O(k0) 项，且未做窗口归一化保护。"
    return NaiveContrast(
        n=n_int,
        k0=k_int,
        p0=p0,
        cdf_below=cdf_below,
        tail=tail,
        iterations=k_int,
        underflowed=underflowed,
        collapsed_endpoint=collapsed,
        note=note,
    )


def relative_error(candidate: float, reference: Any) -> float:
    """计算候选值相对高精度参考的相对误差；参考为 0 时按绝对一致性判定。"""
    ref_float = float(reference)
    if ref_float == 0.0:
        return 0.0 if candidate == 0.0 else math.inf
    return abs(candidate - ref_float) / abs(ref_float)

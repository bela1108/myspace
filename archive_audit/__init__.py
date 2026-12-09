"""归档抽查离散概率裁决工具包。

模块提供：

- :mod:`archive_audit.counts`：整数离散计数、精确比例阈值与分组归并；
- :mod:`archive_audit.discrete`：二项/超几何离散分布的窗口递推尾概率，
  以及 mpmath 高精度参考、精确整数参考与朴素整段对照；
- :mod:`archive_audit.verdict`：把计数边界裁决与离散概率覆盖证据组合成
  可审计的抽查结论；
- :mod:`archive_audit.replay`：160 组离线数据回放、一致性/复杂度校验与
  归档报告渲染。
"""

from .counts import (
    AuditDataError,
    Batch,
    Boundary,
    as_count,
    boundary_counts,
    count_verdict,
    normalize_material,
    parse_limit,
    percent_text,
    pool_batches,
    validate_counts,
)
from .discrete import (
    WindowResult,
    binomial_window,
    exact_binomial_tail_fraction,
    exact_hypergeometric_tail_fraction,
    hypergeometric_window,
    mpmath_binomial_window,
    mpmath_beta_binom_tail,
    mpmath_hypergeometric_window,
    naive_whole_segment_binomial,
)
from .verdict import AuditVerdict, audit_material

__version__ = "1.0.0"

__all__ = [
    "AuditDataError",
    "AuditVerdict",
    "Batch",
    "Boundary",
    "WindowResult",
    "as_count",
    "audit_material",
    "binomial_window",
    "boundary_counts",
    "count_verdict",
    "exact_binomial_tail_fraction",
    "exact_hypergeometric_tail_fraction",
    "hypergeometric_window",
    "mpmath_binomial_window",
    "mpmath_beta_binom_tail",
    "mpmath_hypergeometric_window",
    "naive_whole_segment_binomial",
    "normalize_material",
    "parse_limit",
    "percent_text",
    "pool_batches",
    "validate_counts",
]

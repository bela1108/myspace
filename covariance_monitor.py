"""Standalone entry point for the covariance drift monitor.

The implementation lives in
:mod:`pymanopt.tools.covariance_monitor`; this module keeps the common
repository-root import path convenient for monitoring scripts and tests.
"""

from pymanopt.tools.covariance_monitor import (
    DEFAULT_CONDITION_LIMIT,
    STATUS_ERROR,
    STATUS_INVALID,
    STATUS_NUMERICAL_ERROR,
    STATUS_OK,
    STATUS_RANK_DEFICIENT,
    BatchComparison,
    CovarianceBatchReport,
    CovarianceMonitorError,
    CovarianceNumericalError,
    CovariancePairReport,
    CovarianceRankDeficientError,
    CovarianceValidationError,
    compare_covariance_batches,
    compare_covariance_pairs,
    covariance_distance,
    evaluate_covariance_pair,
    high_precision_covariance_distance,
    main,
)

__all__ = [
    "DEFAULT_CONDITION_LIMIT",
    "STATUS_ERROR",
    "STATUS_INVALID",
    "STATUS_NUMERICAL_ERROR",
    "STATUS_OK",
    "STATUS_RANK_DEFICIENT",
    "BatchComparison",
    "CovarianceBatchReport",
    "CovarianceMonitorError",
    "CovarianceNumericalError",
    "CovariancePairReport",
    "CovarianceRankDeficientError",
    "CovarianceValidationError",
    "compare_covariance_batches",
    "compare_covariance_pairs",
    "covariance_distance",
    "evaluate_covariance_pair",
    "high_precision_covariance_distance",
    "main",
]


if __name__ == "__main__":
    raise SystemExit(main())

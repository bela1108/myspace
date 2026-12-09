r"""Coordinate-invariant comparison of covariance matrices.

The drift score is the affine-invariant Riemannian distance on symmetric
positive-definite matrices:

.. math::

    d(A, B) = \left\|\log\left(A^{-1/2} B A^{-1/2}\right)\right\|_F
            = \sqrt{\sum_i \log^2(\lambda_i)},

where :math:`\lambda_i` are the generalized eigenvalues of the pair
``(B, A)``.  The score is therefore unchanged by exchanging ``A`` and ``B``,
orthogonal channel permutations, and a common invertible congruence
``A -> T A T^T`` and ``B -> T B T^T``.  Singular covariance matrices are
reported as rank-deficient pairs instead of being assigned a misleading
finite distance.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Iterable

import numpy as np
from scipy.linalg import LinAlgError, eigh

__all__ = [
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
]

STATUS_OK = "ok"
STATUS_RANK_DEFICIENT = "rank_deficient"
STATUS_INVALID = "invalid"
STATUS_NUMERICAL_ERROR = "numerical_error"
STATUS_ERROR = "error"

DEFAULT_CONDITION_LIMIT = 1.0e8
_FLOAT_EPS = np.finfo(np.float64).eps
_AUTO_DISAGREEMENT_LIMIT = 1.0e-10
_HIGH_PRECISION_DPS = 70
_AUTO_HIGH_PRECISION_MAX_DIMENSION = 32


class CovarianceMonitorError(Exception):
    """Base class for covariance monitoring failures."""


class CovarianceValidationError(CovarianceMonitorError):
    """Raised when a covariance matrix has an unsupported shape or values."""


class CovarianceRankDeficientError(CovarianceMonitorError):
    """Raised when a covariance pair contains a genuinely singular matrix."""


class CovarianceNumericalError(CovarianceMonitorError):
    """Raised when the spectral distance cannot be computed reliably."""


@dataclass(frozen=True)
class CovariancePairReport:
    """Result for one covariance pair.

    Attributes:
        index: Position of the pair in a batch, when known.
        distance: Invariant drift distance, or ``None`` for a failed pair.
        status: One of the ``STATUS_*`` constants.
        rank_a: Numerical rank of the first covariance matrix.
        rank_b: Numerical rank of the second covariance matrix.
        condition_a: Finite relative condition number of ``A``.
        condition_b: Finite relative condition number of ``B``.
        warnings: Non-fatal numerical or conditioning warnings.
        error_type: Exception class name for a failed pair.
        message: Human-readable failure explanation.
    """

    index: int | None
    distance: float | None
    status: str
    rank_a: int | None = None
    rank_b: int | None = None
    condition_a: float | None = None
    condition_b: float | None = None
    warnings: tuple[str, ...] = ()
    error_type: str | None = None
    message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly dictionary representation."""
        return asdict(self)


@dataclass
class CovarianceBatchReport:
    """Ordered results for a batch of covariance pairs.

    The object behaves like the ordered ``distance`` array in numerical
    contexts and supports indexing and iteration.  Failed pairs contain
    ``NaN`` in ``distances`` and retain their detailed report in ``pairs``.
    """

    distances: np.ndarray
    pairs: list[CovariancePairReport]

    def __post_init__(self) -> None:
        self.distances = np.asarray(self.distances, dtype=np.float64)

    def __len__(self) -> int:
        return len(self.pairs)

    def __iter__(self):
        return iter(self.distances)

    def __getitem__(self, index):
        return self.distances[index]

    @property
    def count(self) -> int:
        """Number of pairs in the batch."""
        return len(self.pairs)

    @property
    def statuses(self) -> list[str]:
        """Ordered status for every pair."""
        return [report.status for report in self.pairs]

    @property
    def successful(self) -> list[CovariancePairReport]:
        """Reports for pairs with a finite distance."""
        return [report for report in self.pairs if report.status == STATUS_OK]

    @property
    def failures(self) -> list[CovariancePairReport]:
        """Reports for all non-OK pairs, including rank-deficient pairs."""
        return [report for report in self.pairs if report.status != STATUS_OK]

    @property
    def rank_deficient_pairs(self) -> list[CovariancePairReport]:
        """Reports for pairs where at least one covariance is rank deficient."""
        return [
            report
            for report in self.pairs
            if report.status == STATUS_RANK_DEFICIENT
        ]

    def to_dicts(self) -> list[dict[str, Any]]:
        """Return all pair reports as JSON-friendly dictionaries."""
        return [report.to_dict() for report in self.pairs]

    def to_dict(self) -> dict[str, Any]:
        """Return the complete batch as a JSON-friendly dictionary."""
        return {
            "distances": self.distances.tolist(),
            "pairs": self.to_dicts(),
        }


BatchComparison = CovarianceBatchReport


def _coerce_symmetric_matrix(value: Any, label: str) -> np.ndarray:
    array = np.asarray(value)
    if np.iscomplexobj(array):
        raise CovarianceValidationError(
            f"{label} must contain real covariance values; got complex data"
        )
    if not np.issubdtype(array.dtype, np.number):
        raise CovarianceValidationError(
            f"{label} must be a numeric matrix; got dtype {array.dtype}"
        )
    try:
        array = array.astype(np.float64, copy=False)
    except (TypeError, ValueError) as exc:
        raise CovarianceValidationError(
            f"{label} could not be converted to float64: {exc}"
        ) from exc
    if array.ndim != 2:
        raise CovarianceValidationError(
            f"{label} must be two-dimensional; got shape {array.shape}"
        )
    if array.shape[0] != array.shape[1]:
        raise CovarianceValidationError(
            f"{label} must be square; got shape {array.shape}"
        )
    if not np.all(np.isfinite(array)):
        raise CovarianceValidationError(
            f"{label} contains NaN or infinite values"
        )
    return 0.5 * (array + array.T)


def _spectral_diagnostics(matrix: np.ndarray) -> dict[str, float | int]:
    eigenvalues = np.linalg.eigvalsh(matrix)
    largest = float(eigenvalues[-1])
    smallest = float(eigenvalues[0])
    rank_tolerance = matrix.shape[0] * _FLOAT_EPS * max(abs(largest), 0.0)
    rank = int(np.count_nonzero(eigenvalues > rank_tolerance))
    if smallest > rank_tolerance and largest > 0.0:
        condition = largest / smallest
        condition_value: float | None = float(condition)
    else:
        condition_value = None
    return {
        "eigenvalues": eigenvalues,
        "largest": largest,
        "smallest": smallest,
        "rank_tolerance": rank_tolerance,
        "rank": rank,
        "condition": condition_value,
    }


def _generalized_log_norm(base: np.ndarray, other: np.ndarray) -> float:
    scale = max(
        float(np.max(np.abs(base))),
        float(np.max(np.abs(other))),
    )
    if not math.isfinite(scale) or scale <= 0.0:
        raise CovarianceNumericalError(
            "Cannot compute a covariance distance for an all-zero pair"
        )

    scaled_base = base / scale
    scaled_other = other / scale
    try:
        eigenvalues = eigh(
            scaled_other,
            scaled_base,
            eigvals_only=True,
            type=1,
            driver="gvd",
            check_finite=False,
        )
    except LinAlgError as exc:
        raise CovarianceNumericalError(
            "Generalized eigensolver failed while comparing covariances"
        ) from exc

    if not np.all(np.isfinite(eigenvalues)) or np.any(eigenvalues <= 0.0):
        raise CovarianceNumericalError(
            "Generalized covariance eigenvalues must be finite and positive"
        )

    log_eigenvalues = np.log(eigenvalues)
    return float(
        np.sqrt(
            np.sum(
                log_eigenvalues * log_eigenvalues,
                dtype=np.float64,
            )
        )
    )


def _airm_distance_float(
    matrix_a: np.ndarray,
    matrix_b: np.ndarray,
) -> tuple[float, float, tuple[str, ...]]:
    forward = _generalized_log_norm(matrix_a, matrix_b)
    reverse = _generalized_log_norm(matrix_b, matrix_a)
    distance = 0.5 * (forward + reverse)
    relative_disagreement = abs(forward - reverse) / max(
        forward,
        reverse,
        np.finfo(np.float64).tiny,
    )
    warnings: list[str] = []
    if relative_disagreement > 1.0e-10:
        warnings.append("orientation_spectrum_disagreement")

    return distance, relative_disagreement, tuple(warnings)


def high_precision_covariance_distance(
    matrix_a: Any,
    matrix_b: Any,
    *,
    dps: int = _HIGH_PRECISION_DPS,
) -> float:
    """Compute AIRM distance with arbitrary-precision spectral arithmetic.

    This serves as a high-precision reference and as a fallback when a
    float64 generalized spectrum is too sensitive to orientation.
    """
    try:
        import mpmath as mp
    except ImportError as exc:
        raise CovarianceMonitorError(
            "high_precision_covariance_distance requires mpmath"
        ) from exc

    covariance_a = _coerce_symmetric_matrix(matrix_a, "A")
    covariance_b = _coerce_symmetric_matrix(matrix_b, "B")
    if covariance_a.shape != covariance_b.shape:
        raise CovarianceValidationError(
            "Covariance matrices in a pair must have the same size: "
            f"{covariance_a.shape} != {covariance_b.shape}"
        )

    mp.mp.dps = int(dps)
    precision_a = mp.matrix(covariance_a.tolist())
    precision_b = mp.matrix(covariance_b.tolist())

    def inverse_square_root(matrix: Any) -> Any:
        eigenvalues, vectors = mp.eigsy(matrix)
        dimension = matrix.rows
        values = [eigenvalues[index, 0] for index in range(dimension)]
        if any(value <= 0 for value in values):
            raise CovarianceRankDeficientError(
                "High-precision AIRM requires positive-definite covariances"
            )
        roots = mp.diag([mp.mpf(1) / mp.sqrt(value) for value in values])
        return vectors * roots * vectors.T

    inverse_sqrt_a = inverse_square_root(precision_a)
    whitened_b = inverse_sqrt_a * precision_b * inverse_sqrt_a
    eigenvalues, _ = mp.eigsy(whitened_b)
    logs = [
        mp.log(eigenvalues[index, 0]) for index in range(covariance_a.shape[0])
    ]
    return float(mp.sqrt(sum(value * value for value in logs)))


def _airm_distance(
    matrix_a: np.ndarray,
    matrix_b: np.ndarray,
    *,
    precision: str,
) -> tuple[float, tuple[str, ...]]:
    float_distance, disagreement, warnings = _airm_distance_float(
        matrix_a,
        matrix_b,
    )
    if precision == "float64":
        return float_distance, warnings
    if precision == "high":
        return (
            high_precision_covariance_distance(matrix_a, matrix_b),
            ("high_precision",),
        )

    if disagreement <= _AUTO_DISAGREEMENT_LIMIT:
        return float_distance, warnings

    dimension = matrix_a.shape[0]
    if dimension > _AUTO_HIGH_PRECISION_MAX_DIMENSION:
        return float_distance, warnings

    try:
        high_distance = high_precision_covariance_distance(
            matrix_a,
            matrix_b,
        )
    except CovarianceMonitorError:
        return float_distance, warnings + ("high_precision_unavailable",)
    except Exception as exc:
        raise CovarianceNumericalError(
            "High-precision spectral refinement failed"
        ) from exc
    return high_distance, warnings + ("high_precision_refinement",)


def _error_report(
    index: int | None,
    error: CovarianceMonitorError,
) -> CovariancePairReport:
    if isinstance(error, CovarianceRankDeficientError):
        status = STATUS_RANK_DEFICIENT
    elif isinstance(error, CovarianceValidationError):
        status = STATUS_INVALID
    else:
        status = STATUS_NUMERICAL_ERROR
    return CovariancePairReport(
        index=index,
        distance=None,
        status=status,
        error_type=type(error).__name__,
        message=str(error),
    )


def _evaluate_pair(
    matrix_a: Any,
    matrix_b: Any,
    index: int | None,
    condition_limit: float,
    precision: str = "auto",
) -> CovariancePairReport:
    if not math.isfinite(condition_limit) or condition_limit <= 0.0:
        raise CovarianceValidationError(
            "condition_limit must be a positive finite number"
        )
    if precision not in {"auto", "float64", "high"}:
        raise CovarianceValidationError(
            "precision must be 'auto', 'float64', or 'high'"
        )

    covariance_a = _coerce_symmetric_matrix(matrix_a, "A")
    covariance_b = _coerce_symmetric_matrix(matrix_b, "B")
    if covariance_a.shape != covariance_b.shape:
        raise CovarianceValidationError(
            "Covariance matrices in a pair must have the same size: "
            f"{covariance_a.shape} != {covariance_b.shape}"
        )

    diagnostics_a = _spectral_diagnostics(covariance_a)
    diagnostics_b = _spectral_diagnostics(covariance_b)
    tolerance_a = float(diagnostics_a["rank_tolerance"])
    tolerance_b = float(diagnostics_b["rank_tolerance"])
    minimum_a = float(diagnostics_a["smallest"])
    minimum_b = float(diagnostics_b["smallest"])

    if minimum_a < -tolerance_a or minimum_b < -tolerance_b:
        return CovariancePairReport(
            index=index,
            distance=None,
            status=STATUS_INVALID,
            rank_a=int(diagnostics_a["rank"]),
            rank_b=int(diagnostics_b["rank"]),
            condition_a=diagnostics_a["condition"],
            condition_b=diagnostics_b["condition"],
            message="Covariance matrices must be positive semidefinite",
        )

    dimension = covariance_a.shape[0]
    rank_a = int(diagnostics_a["rank"])
    rank_b = int(diagnostics_b["rank"])
    if rank_a < dimension or rank_b < dimension:
        deficient = []
        if rank_a < dimension:
            deficient.append(f"A rank {rank_a}/{dimension}")
        if rank_b < dimension:
            deficient.append(f"B rank {rank_b}/{dimension}")
        return CovariancePairReport(
            index=index,
            distance=None,
            status=STATUS_RANK_DEFICIENT,
            rank_a=rank_a,
            rank_b=rank_b,
            condition_a=diagnostics_a["condition"],
            condition_b=diagnostics_b["condition"],
            message="True rank deficiency detected: " + "; ".join(deficient),
        )

    try:
        distance, spectral_warnings = _airm_distance(
            covariance_a,
            covariance_b,
            precision=precision,
        )
    except CovarianceNumericalError as exc:
        return _error_report(index, exc)

    warnings = list(spectral_warnings)
    condition_a = diagnostics_a["condition"]
    condition_b = diagnostics_b["condition"]
    if condition_a is not None and condition_a > condition_limit:
        warnings.append("condition_a_above_limit")
    if condition_b is not None and condition_b > condition_limit:
        warnings.append("condition_b_above_limit")

    return CovariancePairReport(
        index=index,
        distance=distance,
        status=STATUS_OK,
        rank_a=rank_a,
        rank_b=rank_b,
        condition_a=condition_a,
        condition_b=condition_b,
        warnings=tuple(warnings),
    )


def evaluate_covariance_pair(
    matrix_a: Any,
    matrix_b: Any,
    index: int | None = None,
    *,
    condition_limit: float = DEFAULT_CONDITION_LIMIT,
    precision: str = "auto",
) -> CovariancePairReport:
    """Evaluate one pair and never raise for pair-level data problems."""
    try:
        return _evaluate_pair(
            matrix_a,
            matrix_b,
            index,
            condition_limit,
            precision,
        )
    except CovarianceMonitorError as exc:
        return _error_report(index, exc)
    except Exception as exc:  # Keep one bad pair isolated from a batch.
        return CovariancePairReport(
            index=index,
            distance=None,
            status=STATUS_ERROR,
            error_type=type(exc).__name__,
            message=str(exc),
        )


def covariance_distance(
    matrix_a: Any,
    matrix_b: Any,
    *,
    condition_limit: float = DEFAULT_CONDITION_LIMIT,
    precision: str = "auto",
) -> float:
    """Return the invariant AIRM drift distance between two covariances.

    Raises:
        CovarianceValidationError: If either matrix is invalid.
        CovarianceRankDeficientError: If either matrix is singular.
        CovarianceNumericalError: If spectral computation fails.
    """
    report = _evaluate_pair(
        matrix_a,
        matrix_b,
        None,
        condition_limit,
        precision,
    )
    if report.status != STATUS_OK or report.distance is None:
        if report.status == STATUS_RANK_DEFICIENT:
            raise CovarianceRankDeficientError(report.message)
        if report.status == STATUS_INVALID:
            raise CovarianceValidationError(report.message)
        raise CovarianceNumericalError(report.message)
    return report.distance


def compare_covariance_pairs(
    pairs: Iterable[tuple[Any, Any]],
    *,
    condition_limit: float = DEFAULT_CONDITION_LIMIT,
    precision: str = "auto",
) -> CovarianceBatchReport:
    """Compare a lazy iterable of ``(A, B)`` covariance pairs in order."""
    reports: list[CovariancePairReport] = []
    distances: list[float] = []
    for index, pair in enumerate(pairs):
        try:
            matrix_a, matrix_b = pair
        except (TypeError, ValueError) as exc:
            report = CovariancePairReport(
                index=index,
                distance=None,
                status=STATUS_INVALID,
                error_type=type(exc).__name__,
                message="Each pair must contain exactly two matrices",
            )
        else:
            report = evaluate_covariance_pair(
                matrix_a,
                matrix_b,
                index,
                condition_limit=condition_limit,
                precision=precision,
            )
        reports.append(report)
        distances.append(
            report.distance
            if report.status == STATUS_OK and report.distance is not None
            else math.nan
        )
    return CovarianceBatchReport(np.asarray(distances), reports)


def compare_covariance_batches(
    batch_a: Any,
    batch_b: Any | None = None,
    *,
    condition_limit: float = DEFAULT_CONDITION_LIMIT,
    precision: str = "auto",
) -> CovarianceBatchReport:
    """Compare aligned batches of covariance matrices.

    The usual call uses two arrays of shape ``(pair_count, n, n)``.  A single
    pair can be passed as two ``n x n`` arrays.  A stacked array of shape
    ``(pair_count, 2, n, n)`` or an iterable of ``(A, B)`` pairs is accepted
    when ``batch_b`` is omitted.

    Pairs are processed one at a time.  Only output arrays and per-pair
    reports are retained between pairs, so a ``64 x 100 x 100`` batch does
    not require a second full batch of temporary matrices.
    """
    if batch_b is None:
        if (
            isinstance(batch_a, np.ndarray)
            and batch_a.ndim == 4
            and batch_a.shape[1] == 2
            and batch_a.shape[2] == batch_a.shape[3]
        ):
            return compare_covariance_pairs(
                (
                    (batch_a[index, 0], batch_a[index, 1])
                    for index in range(batch_a.shape[0])
                ),
                condition_limit=condition_limit,
                precision=precision,
            )
        return compare_covariance_pairs(
            batch_a,
            condition_limit=condition_limit,
            precision=precision,
        )

    array_a = np.asarray(batch_a)
    array_b = np.asarray(batch_b)
    if array_a.ndim == 2 and array_b.ndim == 2:
        if array_a.shape != array_b.shape:
            raise CovarianceValidationError(
                "Covariance matrices must have the same shape: "
                f"{array_a.shape} != {array_b.shape}"
            )
        return compare_covariance_pairs(
            [(array_a, array_b)],
            condition_limit=condition_limit,
            precision=precision,
        )

    if array_a.ndim != 3 or array_b.ndim != 3:
        raise CovarianceValidationError(
            "Batches must have shape (pair_count, n, n); got "
            f"{array_a.shape} and {array_b.shape}"
        )
    if array_a.shape != array_b.shape:
        raise CovarianceValidationError(
            "Covariance batches must have identical shapes: "
            f"{array_a.shape} != {array_b.shape}"
        )
    if array_a.shape[1] != array_a.shape[2]:
        raise CovarianceValidationError(
            f"Each covariance matrix must be square; got shape {array_a.shape}"
        )

    pair_count = array_a.shape[0]
    reports: list[CovariancePairReport] = []
    distances = np.empty(pair_count, dtype=np.float64)
    for index in range(pair_count):
        report = evaluate_covariance_pair(
            array_a[index],
            array_b[index],
            index,
            condition_limit=condition_limit,
            precision=precision,
        )
        reports.append(report)
        if report.status == STATUS_OK and report.distance is not None:
            distances[index] = report.distance
        else:
            distances[index] = math.nan
    return CovarianceBatchReport(distances, reports)


def main(argv: list[str] | None = None) -> int:
    """Run a small built-in invariant self-check."""
    import argparse

    parser = argparse.ArgumentParser(
        description="Compare covariance matrices with an invariant drift score."
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="run a three-dimensional invariant and rank-status check",
    )
    args = parser.parse_args(argv)
    if not args.self_check:
        parser.print_help()
        return 0

    rng = np.random.default_rng(20261210)
    orthogonal, _ = np.linalg.qr(rng.normal(size=(3, 3)))
    scaling = np.diag([1.0e3, 1.0e-3, 7.0])
    matrix_a = np.diag([0.35, 2.1, 7.8])
    matrix_b = np.diag([0.8, 3.3, 12.5])
    swapped = covariance_distance(matrix_b, matrix_a)
    reordered = covariance_distance(
        orthogonal @ matrix_a @ orthogonal.T,
        orthogonal @ matrix_b @ orthogonal.T,
    )
    rescaled = covariance_distance(
        scaling @ matrix_a @ scaling,
        scaling @ matrix_b @ scaling,
    )
    report = compare_covariance_batches(
        np.stack([matrix_a, np.zeros((3, 3))]),
        np.stack([matrix_b, matrix_b]),
    )
    print(
        "covariance self-check: "
        f"base={covariance_distance(matrix_a, matrix_b):.12f}, "
        f"swap={swapped:.12f}, orthogonal={reordered:.12f}, "
        f"units={rescaled:.12f}, "
        f"rank_status={report.pairs[1].status}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

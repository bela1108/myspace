import math
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mpmath.calculus.calibration_audit import (
    CONFIRMED_UNIQUE,
    INSUFFICIENT_EVIDENCE,
    MULTIPLE_AUTHORIZED_ROOTS,
    NO_ROOT,
    TANGENT_EVIDENCE,
    audit_batch,
    audit_calibration_threshold,
)

from calibration_replay import build_replay_cases, run_replay


TWO_ROOTS = lambda x: (x - 1.0) * (x - 3.0)
CALIBRATION_RANGE = (1e-12, 1e8)


def test_authorized_branch_is_start_invariant():
    reports = [
        audit_calibration_threshold(
            TWO_ROOTS,
            CALIBRATION_RANGE,
            (0.5, 2.0),
            case_id=f"start-{start}",
            initial_reading=start,
        )
        for start in (0.0, 2.6, 4.0)
    ]

    assert all(report.status == CONFIRMED_UNIQUE for report in reports)
    assert all(report.threshold == pytest.approx(1.0, rel=1e-9) for report in reports)
    assert len({report.threshold for report in reports}) == 1
    assert all(report.function_evaluations < 250 for report in reports)

    canonical = reports[0]
    assert any(root.x == pytest.approx(1.0, rel=1e-9) and root.in_authorized for root in canonical.roots)
    outside = [root for root in canonical.roots if root.x == pytest.approx(3.0, rel=1e-9)]
    assert len(outside) == 1
    assert outside[0].in_authorized is False


def test_multiple_authorized_roots_are_not_issued():
    report = audit_calibration_threshold(
        TWO_ROOTS, CALIBRATION_RANGE, (0.5, 4.5), case_id="two-authorized"
    )

    assert report.status == MULTIPLE_AUTHORIZED_ROOTS
    assert report.threshold is None
    assert sum(root.in_authorized and not root.tangent for root in report.roots) == 2
    assert report.function_evaluations < 250


def test_tangent_contact_is_explicitly_flagged():
    report = audit_calibration_threshold(
        lambda x: (x - 2.5) ** 2,
        CALIBRATION_RANGE,
        (1.0, 10.0),
        case_id="tangent",
    )

    assert report.status == TANGENT_EVIDENCE
    assert report.threshold is None
    tangent_roots = [root for root in report.roots if root.tangent]
    assert len(tangent_roots) == 1
    assert tangent_roots[0].x == pytest.approx(2.5, abs=1e-4)


def test_missing_evidence_and_batch_isolation():
    def gap_curve(x: float) -> float:
        t_value = math.log10(x)
        if abs(t_value - math.log10(1e-6)) < 0.12:
            return float("nan")
        return t_value - math.log10(1e-6)

    gap_report = audit_calibration_threshold(
        gap_curve, CALIBRATION_RANGE, (1e-9, 1e-3), case_id="gap"
    )
    assert gap_report.status == INSUFFICIENT_EVIDENCE
    assert gap_report.threshold is None

    def broken_curve(_x: float) -> float:
        raise RuntimeError("broken adjacent curve")

    reports = audit_batch(
        [
            ("broken", broken_curve, CALIBRATION_RANGE, (1e-6, 1e6)),
            ("empty", lambda x: x + 1.0, CALIBRATION_RANGE, (1.0, 1e6)),
            ("unique", lambda x: math.log10(x), CALIBRATION_RANGE, (1e-6, 1e6)),
        ]
    )
    assert [report.status for report in reports] == [
        INSUFFICIENT_EVIDENCE,
        NO_ROOT,
        CONFIRMED_UNIQUE,
    ]


def test_full_256_curve_replay_contract():
    cases = build_replay_cases()
    assert len(cases) == 256

    summary = run_replay(cases)

    assert summary["passed"] is True
    assert summary["expected_status_matches"] == 256
    assert summary["confirmed_count"] == 218
    assert summary["max_confirmed_relative_error"] < 1e-9
    assert summary["mean_function_evaluations"] < 250.0
    assert summary["start_invariance_passed"] is True
    assert summary["batch_isolation"]["passed"] is True

from __future__ import annotations

import csv
import io
from contextlib import contextmanager
from fractions import Fraction
from typing import TYPE_CHECKING
from unittest.mock import Mock, patch

import pytest

from dissect.etl.headers.logfile import LogfileHeader
from dissect.etl.headers.utils import select_event_header
from dissect.etl.precision import (
    UNKNOWN_PRECISION_MARKER,
    build_export,
    estimate_timestamp,
    resolve_clock_precision,
)

from .testutils import buffer_system_data

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.etl.headers.headers import Header

START_TIME = 0x01D70AB5FE85A7C6


def create_event() -> Header:
    marker_bytes = int.to_bytes(0xC0020000, 4, "little")
    event_data = marker_bytes + b"\xad\xde" + buffer_system_data()[6:].tobytes()
    return select_event_header(memoryview(event_data), Mock())


@contextmanager
def clock_header(
    flags: int,
    *,
    perf_freq: int = 10_000_000,
    cpu_speed_mhz: int = 2112,
    timer_resolution: int = 156250,
    start_time: int = START_TIME,
) -> Iterator[LogfileHeader]:
    with patch.object(
        LogfileHeader,
        "header",
        ReservedFlags=flags,
        PerfFreq=perf_freq,
        CpuSpeedInMHz=cpu_speed_mhz,
        TimerResolution=timer_resolution,
        StartTime=start_time,
    ):
        yield LogfileHeader(create_event())


@pytest.mark.parametrize(
    ("flags", "perf_freq", "cpu_speed_mhz", "expected_quantum_ns", "expected_confidence"),
    [
        (1, 10_000_000, 2112, Fraction(100), "measured_frequency"),
        (2, 0, 0, Fraction(100), "exact_filetime"),
        (3, 10_000_000, 2000, Fraction(1, 2), "nominal_cpu_frequency"),
        (3, 10_000_000, 100, Fraction(10), "nominal_cpu_frequency"),
    ],
)
def test_normal_clock_types_share_one_evidence_schema(
    flags: int,
    perf_freq: int,
    cpu_speed_mhz: int,
    expected_quantum_ns: Fraction,
    expected_confidence: str,
) -> None:
    with clock_header(flags, perf_freq=perf_freq, cpu_speed_mhz=cpu_speed_mhz) as header:
        precision = resolve_clock_precision(header)
        assert precision.known
        assert precision.marker is None
        assert precision.nanoseconds_per_tick == expected_quantum_ns
        assert precision.as_dict()["confidence"] == expected_confidence

        export = build_export(header, [("record", 2722959)])
        assert set(export.as_dict()) == {"source", "clock", "rows"}
        assert set(export.rows[0].as_dict()) == set(build_export(header, [("other", 1)]).rows[0].as_dict())
        assert not export.has_unknown_precision
        export.verify_containment()


def test_exact_scale_matches_legacy_for_fixture() -> None:
    with clock_header(1) as header:
        assert header.timestamp_scale_exact == Fraction(1, 1)
        assert float(header.timestamp_scale_exact) == header.timestamp_scale
        assert header.timestamp_base_exact == Fraction(132586490803526455)
        assert header.timestamp_base == 132586490803526455


def test_normal_record_microsecond_export() -> None:
    with clock_header(1) as header:
        estimate = estimate_timestamp(header, 2722959, "trace_logfile_header")

    assert estimate.known
    assert estimate.resolution_ns == 100
    assert estimate.microsecond_lo == 13258649080624941
    assert estimate.microsecond_hi == 13258649080624941
    assert estimate.display_microseconds == "13258649080624941"
    assert estimate.utc_display == "2021-02-24 14:04:40.624941"
    assert estimate.containment is True
    assert estimate.legacy_nanoseconds == estimate.nanoseconds


@pytest.mark.parametrize("perf_freq", [10, 30, 1_000, 10_000, 10_000_000])
def test_rounding_range_contains_raw_interval_and_is_minimal(perf_freq: int) -> None:
    with clock_header(1, perf_freq=perf_freq) as header:
        quantum = Fraction(10_000_000, perf_freq) * 100
        for delta in range(3000):
            estimate = estimate_timestamp(header, delta, f"d{delta}")
            start_ns = estimate.interval_start_ns
            end_ns = estimate.interval_end_ns
            assert start_ns is not None
            assert end_ns is not None
            assert estimate.containment is True
            assert estimate.microsecond_lo is not None
            assert estimate.microsecond_hi is not None
            assert estimate.microsecond_lo * 1000 <= start_ns
            assert end_ns <= (estimate.microsecond_hi + 1) * 1000
            # Removing either endpoint cell would lose part of the raw interval.
            assert start_ns < (estimate.microsecond_lo + 1) * 1000
            assert end_ns > estimate.microsecond_hi * 1000
            assert end_ns - start_ns == quantum


def test_coarse_precision_is_displayed_as_range() -> None:
    with clock_header(1, perf_freq=1_000) as header:
        estimate = estimate_timestamp(header, 2722959, "coarse")

    assert estimate.resolution_ns == 1_000_000
    assert estimate.is_range
    assert estimate.microsecond_hi - estimate.microsecond_lo >= 999
    assert "\u2013" in estimate.display_microseconds


@pytest.mark.parametrize("flags", [0, 4, 99])
def test_unknown_clock_retains_marker(flags: int) -> None:
    with clock_header(flags) as header:
        precision = resolve_clock_precision(header)
        estimate = estimate_timestamp(header, 2722959, "unknown")
        export = build_export(header, [("unknown", 2722959)])

    assert not precision.known
    assert precision.marker == UNKNOWN_PRECISION_MARKER
    assert precision.confidence == "unknown"
    assert precision.nanoseconds_per_tick is None
    assert estimate.nanoseconds is None
    assert estimate.microsecond_lo is None
    assert estimate.display_microseconds == "?"
    assert estimate.utc_display == "?"
    assert estimate.containment is None
    assert estimate.marker == UNKNOWN_PRECISION_MARKER
    assert export.has_unknown_precision
    export.verify_containment()


@pytest.mark.parametrize(("flags", "perf_freq", "cpu_speed_mhz"), [(1, 0, 2112), (3, 10_000_000, 0)])
def test_missing_frequency_is_unknown(flags: int, perf_freq: int, cpu_speed_mhz: int) -> None:
    with clock_header(flags, perf_freq=perf_freq, cpu_speed_mhz=cpu_speed_mhz) as header:
        estimate = estimate_timestamp(header, 1, "bad")

    assert not estimate.known
    assert estimate.marker == UNKNOWN_PRECISION_MARKER
    assert estimate.containment is None


def test_double_precision_view_reports_its_own_coarse_range() -> None:
    with clock_header(1) as header:
        estimate = estimate_timestamp(header, 2722959, "normal")

    view = estimate.double_precision_view
    assert view is not None
    assert view["nanoseconds_ulp_float64"] == 2048.0
    assert view["microsecond_is_range"] is True
    assert "\u2013" in view["microsecond_display"]
    assert float.fromhex(view["nanoseconds_float64_hex"]) == view["nanoseconds_float64"]
    assert float.fromhex(view["unix_seconds_float64_hex"]) == view["unix_seconds_float64"]
    # Seconds since the Unix epoch is a much better binary64 carrier here.
    assert view["unix_seconds_ulp_float64"] * 1_000 < 1_000


def test_export_csv_and_markdown() -> None:
    with clock_header(1) as header:
        export = build_export(header, [("a", 1), ("b", 2)], source="fixture")

    rows = list(csv.reader(io.StringIO(export.to_csv())))
    assert rows[0][0] == "record"
    assert [row[0] for row in rows[1:]] == ["a", "b"]

    markdown = export.to_markdown()
    assert "| record |" in markdown
    assert "performance_freq" in markdown
    assert "yes" in markdown


def test_unknown_export_markdown_keeps_marker() -> None:
    with clock_header(0) as header:
        export = build_export(header, [("unknown", 1)])

    markdown = export.to_markdown()
    assert "unknown" in markdown
    assert "?" in markdown
    assert "| ? |" in markdown


def test_etl_export_delegates() -> None:
    from dissect.etl import ETL

    with clock_header(1) as header:
        etl = ETL.__new__(ETL)
        etl.logfile_header = header
        export = etl.export_timestamps(iter([("trace_logfile_header", 2722959)]), source="FIRST_BUFFER")

    assert export.clock.name == "performance_freq"
    assert export.rows[0].utc_display == "2021-02-24 14:04:40.624941"

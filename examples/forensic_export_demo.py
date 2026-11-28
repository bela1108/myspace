"""Generate the precision-aware forensic export artifact for the bundled record.

The demo uses the single-buffer fixture shipped with the test suite so the
output is reproducible without a Windows ETL file. Use
``examples/export_timestamps.py`` for a real file.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import TYPE_CHECKING
from unittest.mock import Mock, patch

from dissect.etl import ETL
from dissect.etl.headers.logfile import LogfileHeader
from dissect.etl.headers.utils import select_event_header
from dissect.etl.precision import estimate_timestamp, resolve_clock_precision
from tests.testutils import FIRST_BUFFER, buffer_system_data

if TYPE_CHECKING:
    from dissect.etl.headers.headers import Header
    from dissect.etl.precision import ClockPrecision, TimestampEstimate

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "exports"
START_TIME = 0x01D70AB5FE85A7C6


def create_event() -> Header:
    marker_bytes = int.to_bytes(0xC0020000, 4, "little")
    event_data = marker_bytes + b"\xad\xde" + buffer_system_data()[6:].tobytes()
    return select_event_header(memoryview(event_data), Mock())


def synthetic_estimate(
    flags: int,
    time_delta: int,
    label: str,
    *,
    perf_freq: int = 10_000_000,
    cpu_speed_mhz: int = 2112,
) -> tuple[ClockPrecision, TimestampEstimate]:
    with patch.object(
        LogfileHeader,
        "header",
        ReservedFlags=flags,
        PerfFreq=perf_freq,
        CpuSpeedInMHz=cpu_speed_mhz,
        TimerResolution=156250,
        StartTime=START_TIME,
    ):
        header = LogfileHeader(create_event())  # type: ignore[arg-type]
        precision = resolve_clock_precision(header)
        estimate = estimate_timestamp(header, time_delta, label)
    return precision, estimate


def main() -> None:
    OUTPUT.mkdir(exist_ok=True)
    etl = ETL(io.BytesIO(FIRST_BUFFER))
    records = [(f"event[{index}]", event.header.time_delta) for index, event in enumerate(etl.buffer(0))]
    export = etl.export_timestamps(iter(records), source="tests/testutils.py:FIRST_BUFFER")
    export.verify_containment()

    row = export.rows[0]
    clock = export.clock.as_dict()
    row_dict = row.as_dict()

    conformance = []
    for flags, label, kwargs in [
        (1, "real fixture (PERFORMANCE_FREQ)", {"perf_freq": 10_000_000}),
        (2, "synthetic FILETIME", {}),
        (3, "synthetic CPU_FREQ", {"cpu_speed_mhz": 2112}),
    ]:
        precision, estimate = synthetic_estimate(flags, row.time_delta, label, **kwargs)
        conformance.append(
            {
                "label": label,
                "flags": flags,
                "mode": precision.name,
                "confidence": precision.confidence,
                "resolution_ns": str(estimate.resolution_ns),
                "microseconds": estimate.display_microseconds,
                "double64_microseconds": estimate.double_precision_view["microsecond_display"]
                if estimate.double_precision_view
                else None,
                "containment": estimate.containment,
            }
        )

    _, coarse = synthetic_estimate(1, row.time_delta, "coarse (PerfFreq=1000)", perf_freq=1_000)

    document = {
        "source": export.source,
        "clock": clock,
        "normal_record_export": export.as_dict(),
        "clock_mode_conformance": conformance,
        "coarse_example": coarse.as_dict(),
    }
    (OUTPUT / "normal_record_double_precision.json").write_text(json.dumps(document, indent=2) + "\n")

    view = row.double_precision_view or {}
    lines = [
        "# Precision-aware ETW timestamp export",
        "",
        f"Source: `{export.source}` (one real buffer, {len(export.rows)} records).",
        "",
        "All microsecond values are integer microseconds since 1601-01-01 UTC. The exact "
        "integer/Fraction values are authoritative; the binary64 view is provided for "
        "interoperability and is bounded to its own rounding interval.",
        "",
        "## Shared clock evidence",
        "",
        "| field | value |",
        "| --- | --- |",
    ]
    lines.extend(
        f"| {key} | {clock[key]} |"
        for key in [
            "mode",
            "raw_flags",
            "known",
            "marker",
            "confidence",
            "filetime_per_tick_exact",
            "nanoseconds_per_tick_exact",
            "microseconds_per_tick_exact",
            "perf_freq",
            "cpu_speed_mhz",
            "timer_resolution_ns",
        ]
    )

    lines += [
        "",
        "The system timer period (`timer_resolution_ns`) is reported separately. It is not used "
        "as the raw timestamp quantum; the `TimeDelta` tick quantum above is.",
        "",
        "The `confidence` field qualifies the quantum: FILETIME is exact, PERFORMANCE_FREQ follows the "
        "recorded counter frequency, and CPU_FREQ is nominal because a CPU cycle counter may vary with "
        "P-state/turbo. The CPU_FREQ quantum is therefore not independently validated wall-clock precision.",
        "",
        "## Microsecond table",
        "",
        export.to_markdown(),
        "## Normal record: double-precision forensic export",
        "",
        "| field | value |",
        "| --- | --- |",
        f"| raw TimeDelta | {row.time_delta} |",
        f"| exact FILETIME (100 ns) | {row_dict['filetime_exact']} |",
        f"| exact nanoseconds | {row_dict['nanoseconds_exact']} |",
        f"| binary64 nanoseconds | {view.get('nanoseconds_float64')} |",
        f"| binary64 ns hex | `{view.get('nanoseconds_float64_hex')}` |",
        f"| binary64 ns error | {view.get('nanoseconds_exact_error')} ns |",
        f"| binary64 ns ULP | {view.get('nanoseconds_ulp_float64')} ns |",
        f"| binary64 µs range | {view.get('microsecond_display')} |",
        f"| binary64 Unix seconds | {view.get('unix_seconds_float64')} |",
        f"| binary64 seconds hex | `{view.get('unix_seconds_float64_hex')}` |",
        f"| binary64 seconds ULP | {view.get('unix_seconds_ulp_float64')} s |",
        f"| binary64 seconds µs range | {view.get('unix_seconds_microsecond_display')} |",
        f"| exact µs range | {row.display_microseconds} |",
        f"| UTC | {row.utc_display} |",
        f"| legacy float-path error | {row_dict['legacy_error_ns_exact']} ns |",
        f"| containment proven | {row.containment} |",
        "",
        "At contemporary FILETIME magnitudes one binary64 nanosecond ULP is ~2 µs, so the "
        "double-only microsecond view is a range even though the raw 100 ns clock supports a "
        "single microsecond. The exact integer path is the forensic source of truth.",
        "",
        "## Clock-mode conformance (one export path)",
        "",
        "| clock type | flags | mode | confidence | quantum (ns) | µs | double64 µs | containment |",
        "| --- | ---: | --- | --- | ---: | ---: | ---: | --- |",
    ]
    for item in conformance:
        lines.append(
            f"| {item['label']} | {item['flags']} | {item['mode']} | {item['confidence']} | {item['resolution_ns']} | "
            f"{item['microseconds']} | {item['double64_microseconds']} | {item['containment']} |"
        )

    coarse_row = coarse.as_dict()
    lines += [
        "",
        "The FILETIME and CPU_FREQ rows are synthetic re-interpretations of the same raw header "
        "and `TimeDelta`, used only to show that all normal clock types share this evidence schema.",
        "",
        "## Coarse clock requires a range",
        "",
        f"A synthetic `PERFORMANCE_FREQ` clock with `PerfFreq=1000` has a {coarse.resolution_ns} ns quantum. "
        "It reuses the same raw header and `TimeDelta` so that only the quantum changes.",
        "",
        "| field | value |",
        "| --- | --- |",
        f"| exact ns interval | [{coarse_row['interval_start_ns_exact']}, {coarse_row['interval_end_ns_exact']}) |",
        f"| µs range | {coarse.display_microseconds} |",
        f"| UTC range | {coarse.utc_display} |",
        f"| containment proven | {coarse.containment} |",
        "",
        "## Not claimed",
        "",
        "- No sub-tick resolution is claimed for the raw clock.",
        "- No sub-ULP resolution is claimed for the binary64 view.",
        "- An unknown clock mode is never assigned `StartTime` or an invented scale; it keeps the "
        "`unknown` marker and no microsecond value.",
        "- The system timer period is not silently substituted for the timestamp quantum.",
        "",
    ]
    (OUTPUT / "normal_record_double_precision.md").write_text("\n".join(lines))

    print(f"wrote {OUTPUT / 'normal_record_double_precision.json'}")
    print(f"wrote {OUTPUT / 'normal_record_double_precision.md'}")


if __name__ == "__main__":
    main()

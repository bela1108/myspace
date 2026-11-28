# Precision-aware ETW timestamp export

Source: `tests/testutils.py:FIRST_BUFFER` (one real buffer, 3 records).

All microsecond values are integer microseconds since 1601-01-01 UTC. The exact integer/Fraction values are authoritative; the binary64 view is provided for interoperability and is bounded to its own rounding interval.

## Shared clock evidence

| field | value |
| --- | --- |
| mode | performance_freq |
| raw_flags | 1 |
| known | True |
| marker | None |
| confidence | measured_frequency |
| filetime_per_tick_exact | 1 |
| nanoseconds_per_tick_exact | 100 |
| microseconds_per_tick_exact | 1/10 |
| perf_freq | 10000000 |
| cpu_speed_mhz | 2112 |
| timer_resolution_ns | 15625000 |

The system timer period (`timer_resolution_ns`) is reported separately. It is not used as the raw timestamp quantum; the `TimeDelta` tick quantum above is.

The `confidence` field qualifies the quantum: FILETIME is exact, PERFORMANCE_FREQ follows the recorded counter frequency, and CPU_FREQ is nominal because a CPU cycle counter may vary with P-state/turbo. The CPU_FREQ quantum is therefore not independently validated wall-clock precision.

## Microsecond table

| record | time_delta | clock | resolution | microseconds | double64 µs | UTC | containment | marker |
| --- | ---: | --- | ---: | ---: | ---: | --- | --- | --- |
| event[0] | 2722959 | performance_freq | 100 ns | 13258649080624941 | 13258649080624940–13258649080624942 | 2021-02-24 14:04:40.624941 | yes |  |
| event[1] | 2722959 | performance_freq | 100 ns | 13258649080624941 | 13258649080624940–13258649080624942 | 2021-02-24 14:04:40.624941 | yes |  |
| event[2] | 2722959 | performance_freq | 100 ns | 13258649080624941 | 13258649080624940–13258649080624942 | 2021-02-24 14:04:40.624941 | yes |  |

## Normal record: double-precision forensic export

| field | value |
| --- | --- |
| raw TimeDelta | 2722959 |
| exact FILETIME (100 ns) | 132586490806249414 |
| exact nanoseconds | 13258649080624941400 |
| binary64 nanoseconds | 1.3258649080624941e+19 |
| binary64 ns hex | `0x1.70005e2ed86b1p+63` |
| binary64 ns error | -344 ns |
| binary64 ns ULP | 2048.0 ns |
| binary64 µs range | 13258649080624940–13258649080624942 |
| binary64 Unix seconds | 1614175480.6249413 |
| binary64 seconds hex | `0x1.80d973e27ff0ap+30` |
| binary64 seconds ULP | 2.384185791015625e-07 s |
| binary64 seconds µs range | 1614175480624941 |
| exact µs range | 13258649080624941 |
| UTC | 2021-02-24 14:04:40.624941 |
| legacy float-path error | 0 ns |
| containment proven | True |

At contemporary FILETIME magnitudes one binary64 nanosecond ULP is ~2 µs, so the double-only microsecond view is a range even though the raw 100 ns clock supports a single microsecond. The exact integer path is the forensic source of truth.

## Clock-mode conformance (one export path)

| clock type | flags | mode | confidence | quantum (ns) | µs | double64 µs | containment |
| --- | ---: | --- | --- | ---: | ---: | ---: | --- |
| real fixture (PERFORMANCE_FREQ) | 1 | performance_freq | measured_frequency | 100 | 13258649080624941 | 13258649080624940–13258649080624942 | True |
| synthetic FILETIME | 2 | filetime | exact_filetime | 100 | 13258649080624941 | 13258649080624940–13258649080624942 | True |
| synthetic CPU_FREQ | 3 | cpu_freq | nominal_cpu_frequency | 125/264 | 13258649080624941 | 13258649080624940–13258649080624942 | True |

The FILETIME and CPU_FREQ rows are synthetic re-interpretations of the same raw header and `TimeDelta`, used only to show that all normal clock types share this evidence schema.

## Coarse clock requires a range

A synthetic `PERFORMANCE_FREQ` clock with `PerfFreq=1000` has a 1000000 ns quantum. It reuses the same raw header and `TimeDelta` so that only the quantum changes.

| field | value |
| --- | --- |
| exact ns interval | [13258649080624941400, 13258649080625941400) |
| µs range | 13258649080624941–13258649080625941 |
| UTC range | 2021-02-24 14:04:40.624941 – 2021-02-24 14:04:40.625941 |
| containment proven | True |

## Not claimed

- No sub-tick resolution is claimed for the raw clock.
- No sub-ULP resolution is claimed for the binary64 view.
- An unknown clock mode is never assigned `StartTime` or an invented scale; it keeps the `unknown` marker and no microsecond value.
- The system timer period is not silently substituted for the timestamp quantum.

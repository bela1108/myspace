# API Reference

## KneeLocator

The primary class for knee/elbow point detection.

::: kneed.knee_locator.KneeLocator
    options:
      show_source: true
      members_order: source

## DataGenerator

Utility class for generating synthetic test data.

::: kneed.data_generator.DataGenerator
    options:
      show_source: true
      members_order: source

## find_shape

Utility function to auto-detect the curve direction and type.

::: kneed.shape_detector.find_shape
    options:
      show_source: true
      members_order: source

## Diagnostics

The diagnostic API keeps every observation and records the linear-time state
trajectory, including maximum/minimum overlap indices, detection deactivation
and reactivation events, raw threshold crossings, and deduplicated candidates.

::: kneed.knee_locator.diagnose_curve
    options:
      show_source: true
      members_order: source

::: kneed.diagnostics.DiagnosticTrace
    options:
      show_source: true
      members_order: source

::: kneed.diagnostics.CandidateTracePoint
    options:
      show_source: true
      members_order: source

::: kneed.diagnostics.ExtremumStateEvent
    options:
      show_source: true
      members_order: source

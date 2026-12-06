# Time projections and reports

Evidence can contain date and time values at a precision that is finer than
what an external audience is allowed to see. dfDateTime can project these
values onto coarser calendar components and generate audience specific
reports.

## Projections

A `TimeProjector` uses one approved time zone offset, in number of minutes
from UTC, and projects date and time values onto a day (`PRECISION_1_DAY`) or
an hour (`PRECISION_1_HOUR`). The normalized timestamp is shifted into the
approved time zone and truncated towards the coarser component, so minutes,
seconds and fractions of a second never survive in the projection.

```python
from dfdatetime import definitions
from dfdatetime import posix_time
from dfdatetime import time_projections

date_time_values = posix_time.PosixTime(timestamp=1710113400)
projector = time_projections.TimeProjector(time_zone_offset=60)

projections = projector.ProjectDateTimeValues(
    date_time_values, definitions.PRECISION_1_DAY)
projections[0].CopyToDateTimeString()
```

The timestamp `2024-03-10 23:30:00 UTC` crosses midnight in `UTC+01:00` and is
therefore projected onto the local day `2024-03-11`.

When more than one interpretation of a value is available, pass all of them to
`ProjectInterpretations`. The distinct projections are returned in
chronological order, while the internal times that separate them are not
disclosed.

When even the date is uncertain, model the confirmed bounds with a
`TimeRange` and project only the inclusive boundaries with `ProjectRange`.
Values inside the range are not enumerated.

## Audience reports

`TimeReportGenerator` builds two report kinds from `ReportRecord` objects.

* The public report groups records by their projected day or hour.
  Projections and identifiers are sorted using only public components, so the
  hidden internal time cannot be recovered from the report structure, ordering
  or error messages.
* The legal report keeps the same public projections for cross-reference and
  additionally retains the original date and time strings at their natural
  precision.

Changing the minutes of two objects while preserving their public dates
therefore leaves the public report identical, while the legal report still
contains both original values.

`DeduplicateDateTimeValues` merges representations that share the same
normalized timestamp and retains the coarsest natural precision, so duplicate
internal times are not counted more than once.

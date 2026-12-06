"""Audience specific date and time reports.

Reports turn evidence records with internal high precision times into
projections that are suitable for a specific audience. A public report only
contains day or hour projections and deduplicates records that share the same
projection. A legal report additionally retains the original date and time
values at their natural precision.

The structure and ordering of a public report depends only on the projected
values, never on the hidden internal time.
"""

from dfdatetime import definitions
from dfdatetime import time_projections


class ReportRecord:
    """Evidence record and its date and time interpretations.

    Attributes:
      identifier (str): stable identifier of the evidence object, which must
          not reveal date and time information.
      date_time_values_list (list[DateTimeValues]): available interpretations
          of the internal date and time value. A single unambiguous value is
          represented by a list with one element.
      time_range (TimeRange): confirmed range of possible values or None if
          the exact value or its interpretations are known.
    """

    def __init__(
        self, identifier, date_time_values_list=None, time_range=None
    ):
        """Initializes a report record.

        Args:
          identifier (str): stable identifier of the evidence object.
          date_time_values_list (Optional[list[DateTimeValues]]): available
              interpretations of the internal date and time value.
          time_range (Optional[TimeRange]): confirmed range of possible
              values.

        Raises:
          ValueError: if neither interpretations nor a range are provided.
        """
        if not date_time_values_list and time_range is None:
            raise ValueError(
                "Either date and time interpretations or a time range required"
            )

        self.identifier = identifier
        self.date_time_values_list = date_time_values_list or []
        self.time_range = time_range

def _NaturalPrecisionRank(date_time_values):
    """Determines the natural precision rank of a date and time value.

    Args:
      date_time_values (DateTimeValues): date and time value.

    Returns:
      int: rank in the precision hierarchy, where a lower value means a
          coarser precision.
    """
    precision = date_time_values.precision
    ranking = definitions.PRECISION_RANKINGS.get(precision)
    if ranking is None:
        # Unknown precisions are treated as the finest available so they are
        # not removed during deduplication.
        return max(definitions.PRECISION_RANKINGS.values()) + 1
    return ranking


def DeduplicateDateTimeValues(date_time_values_list):
    """Deduplicates date and time values that represent the same internal time.

    Date and time values are considered duplicates when their normalized
    timestamps are equal. When duplicates have different natural precisions,
    only the coarsest representation is retained because it discloses the
    least information while remaining an accurate representation of the same
    internal time.

    Args:
      date_time_values_list (list[DateTimeValues]): date and time values,
          which may contain multiple representations of the same time.

    Returns:
      list[DateTimeValues]: deduplicated date and time values, preserving the
          first-seen order of each internal time.
    """
    retained_by_timestamp = {}
    retained_order = []

    for date_time_values in date_time_values_list:
        normalized_timestamp = date_time_values._GetNormalizedTimestamp()
        if normalized_timestamp is None:
            retained_order.append(date_time_values)
            continue

        existing = retained_by_timestamp.get(normalized_timestamp)
        if existing is None:
            retained_by_timestamp[normalized_timestamp] = date_time_values
            retained_order.append(date_time_values)
            continue

        if _NaturalPrecisionRank(date_time_values) < _NaturalPrecisionRank(
            existing
        ):
            index = retained_order.index(existing)
            retained_order[index] = date_time_values
            retained_by_timestamp[normalized_timestamp] = date_time_values

    return retained_order


class PublicReportEntry:
    """Entry in a public date and time report.

    The entry only contains projected calendar components and the identifiers
    of the evidence objects that share those components.

    Attributes:
      projection (TimeProjection): projected day or hour value.
      identifiers (list[str]): identifiers of the evidence objects that share
          the projection, in lexicographic order.
    """

    def __init__(self, projection, identifiers):
        """Initializes a public report entry.

        Args:
          projection (TimeProjection): projected day or hour value.
          identifiers (list[str]): identifiers of the evidence objects that
              share the projection.
        """
        self.projection = projection
        self.identifiers = identifiers

    def CopyToDict(self):
        """Copies the entry to a dictionary.

        Returns:
          dict[str, object]: dictionary that only contains the projected value
              and object identifiers.
        """
        return {
            "date_time": self.projection.CopyToDateTimeString(),
            "precision": self.projection.precision,
            "identifiers": list(self.identifiers),
        }


class PublicRangeEntry:
    """Range entry in a public date and time report.

    Attributes:
      start_projection (TimeProjection): projection of the inclusive start of
          the confirmed range.
      end_projection (TimeProjection): projection of the inclusive end of the
          confirmed range.
      identifiers (list[str]): identifiers of the evidence objects that share
          the range, in lexicographic order.
    """

    def __init__(self, start_projection, end_projection, identifiers):
        """Initializes a public range entry.

        Args:
          start_projection (TimeProjection): projection of the inclusive
              start of the confirmed range.
          end_projection (TimeProjection): projection of the inclusive end of
              the confirmed range.
          identifiers (list[str]): identifiers of the evidence objects that
              share the range.
        """
        self.start_projection = start_projection
        self.end_projection = end_projection
        self.identifiers = identifiers

    def CopyToDict(self):
        """Copies the range entry to a dictionary.

        Returns:
          dict[str, object]: dictionary that only contains the projected
              range and object identifiers.
        """
        return {
            "start_date_time": self.start_projection.CopyToDateTimeString(),
            "end_date_time": self.end_projection.CopyToDateTimeString(),
            "precision": self.start_projection.precision,
            "identifiers": list(self.identifiers),
        }


class LegalReportEntry:
    """Entry in a legal date and time report.

    The entry retains the internal date and time values at their natural
    precision in addition to the public projections.

    Attributes:
      identifier (str): stable identifier of the evidence object.
      projections (list[TimeProjection]): public projections of the record.
      date_time_strings (list[str]): original date and time values formatted
          at their natural precision.
      range_strings (tuple[str, str] | None): inclusive boundaries of a
          confirmed range at natural precision or None.
    """

    def __init__(
        self,
        identifier,
        projections,
        date_time_strings=None,
        range_strings=None,
    ):
        """Initializes a legal report entry.

        Args:
          identifier (str): stable identifier of the evidence object.
          projections (list[TimeProjection]): public projections of the
              record.
          date_time_strings (Optional[list[str]]): original date and time
              values formatted at their natural precision.
          range_strings (Optional[tuple[str, str]]): inclusive boundaries of
              a confirmed range at natural precision.
        """
        self.identifier = identifier
        self.projections = projections
        self.date_time_strings = date_time_strings or []
        self.range_strings = range_strings

    def CopyToDict(self):
        """Copies the entry to a dictionary.

        Returns:
          dict[str, object]: dictionary containing the public projections and
              the original date and time values.
        """
        report_dict = {
            "identifier": self.identifier,
            "public_date_times": [
                projection.CopyToDateTimeString()
                for projection in self.projections
            ],
        }

        if self.date_time_strings:
            report_dict["original_date_times"] = list(self.date_time_strings)

        if self.range_strings is not None:
            report_dict["original_range"] = list(self.range_strings)

        return report_dict


class TimeReportGenerator:
    """Generates audience specific date and time reports.

    Attributes:
      time_projector (TimeProjector): projector using the approved time zone.
    """

    def __init__(self, time_projector):
        """Initializes a time report generator.

        Args:
          time_projector (TimeProjector): projector using the approved time
              zone.

        Raises:
          ValueError: if the projector is not a time projector.
        """
        if not isinstance(time_projector, time_projections.TimeProjector):
            raise ValueError("Not an instance of TimeProjector")

        self.time_projector = time_projector

    def _ProjectRecord(self, report_record, precision):
        """Projects the date and time values of a report record.

        Args:
          report_record (ReportRecord): evidence record.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          tuple[list[TimeProjection], tuple[TimeProjection, TimeProjection] |
              None]: distinct projections and an optional projected range.
        """
        if report_record.time_range is not None:
            projected_range = self.time_projector.ProjectRange(
                report_record.time_range, precision
            )
            return [], projected_range

        projections = self.time_projector.ProjectInterpretations(
            report_record.date_time_values_list, precision
        )
        return projections, None

    def GeneratePublicReport(self, report_records, precision):
        """Generates a report that is safe to publish.

        Records are grouped by their projected values. Groups are ordered by
        their calendar components only and identifiers within a group are
        ordered lexicographically, so the internal time cannot be recovered
        from the report structure or ordering.

        Args:
          report_records (list[ReportRecord]): evidence records.
          precision (str): target precision, which is PRECISION_1_DAY or
              PRECISION_1_HOUR.

        Returns:
          dict[str, object]: public report containing "entries" with exact
              projections and "range_entries" with confirmed ranges.
        """
        if precision not in (
            definitions.PRECISION_1_DAY,
            definitions.PRECISION_1_HOUR,
        ):
            raise ValueError(f"Unsupported projection precision: {precision!s}.")

        grouped_identifiers = {}
        range_groups = {}

        for report_record in report_records:
            projections, projected_range = self._ProjectRecord(
                report_record, precision
            )

            if projected_range is not None:
                range_groups.setdefault(projected_range, set()).add(
                    report_record.identifier
                )
                continue

            for projection in projections:
                grouped_identifiers.setdefault(projection, set()).add(
                    report_record.identifier
                )

        entries = [
            PublicReportEntry(projection, sorted(identifiers))
            for projection, identifiers in sorted(
                grouped_identifiers.items(),
                key=lambda item: item[0].CopyToSortKey(),
            )
        ]

        range_entries = [
            PublicRangeEntry(
                projected_range[0], projected_range[1], sorted(identifiers)
            )
            for projected_range, identifiers in sorted(
                range_groups.items(),
                key=lambda item: (
                    item[0][0].CopyToSortKey(),
                    item[0][1].CopyToSortKey(),
                ),
            )
        ]

        return {
            "precision": precision,
            "time_zone_offset": self.time_projector.time_zone_offset,
            "entries": [entry.CopyToDict() for entry in entries],
            "range_entries": [entry.CopyToDict() for entry in range_entries],
        }

    def GenerateLegalReport(self, report_records, precision):
        """Generates a report that retains the original date and time values.

        Each record keeps its public projections for cross-reference with the
        public report, while the original date and time values remain
        available at their natural precision.

        Args:
          report_records (list[ReportRecord]): evidence records.
          precision (str): target precision of the public projections, which
              is PRECISION_1_DAY or PRECISION_1_HOUR.

        Returns:
          dict[str, object]: legal report containing one entry per evidence
              record, in the order in which the records were provided.
        """
        if precision not in (
            definitions.PRECISION_1_DAY,
            definitions.PRECISION_1_HOUR,
        ):
            raise ValueError(f"Unsupported projection precision: {precision!s}.")

        entries = []
        for report_record in report_records:
            projections, projected_range = self._ProjectRecord(
                report_record, precision
            )

            date_time_strings = [
                date_time_values.CopyToDateTimeString()
                for date_time_values in report_record.date_time_values_list
            ]

            range_strings = None
            if projected_range is not None:
                start_values = report_record.time_range.start_date_time_values
                end_values = report_record.time_range.end_date_time_values
                start_string = start_values.CopyToDateTimeString()
                end_string = end_values.CopyToDateTimeString()
                range_strings = (start_string, end_string)

            legal_projections = projections
            if projected_range is not None:
                legal_projections = list(projected_range)

            entries.append(
                LegalReportEntry(
                    report_record.identifier,
                    legal_projections,
                    date_time_strings=date_time_strings,
                    range_strings=range_strings,
                )
            )

        return {
            "precision": precision,
            "time_zone_offset": self.time_projector.time_zone_offset,
            "entries": [entry.CopyToDict() for entry in entries],
        }

"""Offline forensic export for DNS messages.

This module provides the data model behind
:py:meth:`dns.message.Message.to_forensics`, an offline forensic export
for DNS messages.

When a message is parsed, dnspython aggregates the resource records it
contains into :py:class:`dns.rrset.RRset` objects, keeping a single TTL
per RRset.  The individual observations made while parsing -- each
record's own TTL, section, and order of appearance -- are normally lost,
and a serialize/parse round-trip only preserves the aggregate TTL.  The
forensic export preserves the observations: every message keeps an
append-only ledger of the observations made while it was being built,
and each observation is also associated with the RRset object it was
aggregated into, so provenance can be traced even if RRsets are later
moved between messages.

Three kinds of records can be distinguished in a report:

* raw observations (:py:attr:`ObservationSource.WIRE` and
  :py:attr:`ObservationSource.TEXT`), captured while parsing;
* object aggregations (:py:attr:`ObservationSource.AGGREGATE`), the
  RRset-level view of one or more observations;
* manual construction (:py:attr:`ObservationSource.MANUAL`), RRsets
  that were built by hand and never observed.

Normal serialization (``to_wire()`` and ``to_text()``) is not affected
by forensic recording.

OPT and TSIG records are message metadata rather than section content,
and are not recorded.
"""

import dataclasses
import threading
import weakref
from typing import TYPE_CHECKING

import dns.enum
import dns.name
import dns.rdataclass
import dns.rdatatype

if TYPE_CHECKING:
    import dns.rdata
    import dns.rrset


class ObservationSource(dns.enum.IntEnum):
    """The provenance of a forensic record."""

    WIRE = 1  #: a raw observation parsed from wire format
    TEXT = 2  #: a raw observation parsed from presentation (text) format
    MANUAL = 3  #: manually constructed; never observed
    AGGREGATE = 4  #: an object-level aggregation of one or more observations

    @classmethod
    def _maximum(cls):
        return 255


@dataclasses.dataclass(frozen=True)
class ForensicRecord:
    """A single forensic record.

    A record either describes a raw observation of one resource record
    made while parsing (sources ``WIRE`` and ``TEXT``), or an
    RRset-level view of a message's current content (sources
    ``AGGREGATE`` and ``MANUAL``).
    """

    order: int
    """The observation order: a sequence number, starting at 0, that is
    unique within a report.  Raw observations are numbered in the order
    they were captured; RRset-level records continue the sequence in
    section order."""

    section: str
    """The name of the section the record was observed in, e.g.
    ``question``, ``answer``, ``authority``, or ``additional``."""

    name: dns.name.Name
    """The owner name."""

    rdclass: dns.rdataclass.RdataClass
    """The rdata class."""

    rdtype: dns.rdatatype.RdataType
    """The rdata type."""

    covers: dns.rdatatype.RdataType
    """The covered type, or ``dns.rdatatype.NONE``."""

    ttl: int
    """The TTL.  For raw observations this is the TTL of the individual
    resource record as observed, before any aggregation or
    normalization; for RRset-level records it is the RRset's aggregate
    TTL."""

    source: ObservationSource
    """The provenance of the record."""

    observed_at: float | None
    """The time the observation was made, as a ``time.time()`` value, or
    ``None`` for RRset-level records, which are computed when the report
    is generated rather than observed."""

    rdata: "dns.rdata.Rdata | None" = None
    """The rdata of the observed resource record, or ``None`` for
    question records, deletions, and RRset-level records."""

    def to_text(self) -> str:
        """Return a human-readable rendering of the record.

        :rtype: str
        """
        parts = [
            f"#{self.order}",
            self.section,
            self.name.to_text(),
            dns.rdataclass.to_text(self.rdclass),
            dns.rdatatype.to_text(self.rdtype),
        ]
        if self.covers != dns.rdatatype.NONE:
            parts.append(f"covers={dns.rdatatype.to_text(self.covers)}")
        parts.append(f"ttl={self.ttl}")
        parts.append(f"source={ObservationSource.to_text(self.source).lower()}")
        if self.observed_at is not None:
            parts.append(f"observed_at={self.observed_at:.6f}")
        if self.rdata is not None:
            parts.append(self.rdata.to_text())
        return " ".join(parts)


@dataclasses.dataclass(frozen=True)
class ForensicReport:
    """An offline forensic report for a DNS message."""

    message_id: int
    """The DNS message id."""

    generated_at: float
    """The time the report was generated, as a ``time.time()`` value."""

    observations: tuple[ForensicRecord, ...]
    """The raw observations made while the message was being built, in
    observation order."""

    rrsets: tuple[ForensicRecord, ...]
    """RRset-level records for the RRsets currently in the message's
    sections, in section order.  Each is an ``AGGREGATE`` record if
    observations are associated with the RRset, or a ``MANUAL`` record
    if the RRset was constructed by hand."""

    @property
    def records(self) -> tuple[ForensicRecord, ...]:
        """All records: the observations followed by the RRset-level
        records."""
        return self.observations + self.rrsets

    def by_source(self, source: ObservationSource | str) -> tuple[ForensicRecord, ...]:
        """Return the records with the specified source.

        :param source: The source to select.
        :type source: :py:class:`ObservationSource` or ``str``
        :rtype: tuple of :py:class:`ForensicRecord`
        """
        source = ObservationSource.make(source)
        return tuple(record for record in self.records if record.source == source)

    def to_text(self) -> str:
        """Return a human-readable rendering of the report, one record
        per line.

        :rtype: str
        """
        return "\n".join(record.to_text() for record in self.records)


_registry_lock = threading.Lock()

# Provenance is associated with RRset objects by identity, so that it
# travels with an RRset if the RRset is moved to another message.  The
# registry is keyed by id(); each value pairs a weak reference (whose
# callback removes the entry when the RRset is garbage collected) with
# the list of observations that were aggregated into the RRset.
_registry: "dict[int, tuple[weakref.ref, list[ForensicRecord]]]" = {}


def _note_observation(rrset: "dns.rrset.RRset", record: ForensicRecord) -> None:
    """Associate forensic *record* with *rrset*.

    This is called by ``dns.message`` when an observation is aggregated
    into an RRset; it is not part of the public API.
    """
    key = id(rrset)
    with _registry_lock:
        entry = _registry.get(key)
        if entry is None or entry[0]() is not rrset:
            # The weakref callback deliberately does not acquire the
            # lock, as it may run in a thread that already holds it;
            # dict.pop() is atomic.
            entry = (
                weakref.ref(rrset, lambda _: _registry.pop(key, None)),
                [],
            )
            _registry[key] = entry
        entry[1].append(record)


def provenance(rrset: "dns.rrset.RRset") -> tuple[ForensicRecord, ...]:
    """Return the forensic observations associated with *rrset*.

    The observations are returned in the order they were made.  They may
    have been made while parsing a different message than the one the
    RRset currently belongs to, e.g. if the RRset was moved between
    messages after parsing.

    :param rrset: The RRset whose provenance is wanted.
    :type rrset: :py:class:`dns.rrset.RRset`
    :rtype: tuple of :py:class:`ForensicRecord`
    """
    with _registry_lock:
        entry = _registry.get(id(rrset))
        if entry is None or entry[0]() is not rrset:
            return ()
        return tuple(entry[1])

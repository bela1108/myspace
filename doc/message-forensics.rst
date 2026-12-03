.. _message-forensics:

Message Forensics
-----------------

.. module:: dns.forensics

When a message is parsed, dnspython aggregates its resource records into
RRsets with a single TTL, so a serialize/parse round-trip only preserves
the aggregate TTL.  For offline forensic analysis of archived DNS
traffic, :py:meth:`dns.message.Message.to_forensics` exports a report
that preserves what was actually observed: each record's TTL, section,
source, and order of observation, along with the observation time.

The report distinguishes raw observations made while parsing
(``ObservationSource.WIRE`` and ``ObservationSource.TEXT``) from the
RRset-level aggregation of those observations
(``ObservationSource.AGGREGATE``) and from RRsets constructed by hand
(``ObservationSource.MANUAL``).  Observations are associated with RRset
objects by identity, so if RRsets are exchanged between messages -- for
example two archived responses that contain records for the same name --
the provenance of each record can still be traced with
:py:func:`dns.forensics.provenance`.

Forensic recording does not affect normal serialization; ``to_wire()``
and ``to_text()`` behave as they always have.

Example:

.. code-block:: python

    import dns.forensics
    import dns.message

    message = dns.message.from_wire(archived_response)
    report = message.to_forensics()
    for observation in report.observations:
        print(observation.to_text())
    for record in report.by_source(dns.forensics.ObservationSource.AGGREGATE):
        print(record.to_text())

.. autoclass:: dns.forensics.ObservationSource
   :members:

.. autoclass:: dns.forensics.ForensicRecord
   :members:

.. autoclass:: dns.forensics.ForensicReport
   :members:

.. autofunction:: dns.forensics.provenance


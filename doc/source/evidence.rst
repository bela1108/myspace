==============================
Capture-point evidence reports
==============================

The ``pcapfile.evidence`` module summarizes one capture point or a package of
mixed capture points (Ethernet, raw 802.11, and radiotap 802.11).  It is meant
for the first pass of a forensic review: show which records contain enough
decoded detail for a higher-layer judgment, and keep every other record
visible with an explicit status.

Every record has exactly one status.  This makes the accounting checkable::

    total records
      == sum(records in each capture point)
      == sum(status counts)
      == sum(position-run counts)

Status values
-------------

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Status
     - Meaning
   * - ``higher_layer``
     - At least one IPv4 packet was decoded.  With ``layers=3`` TCP/UDP
       headers are decoded too.
   * - ``link_only``
     - The link frame was decoded, but there is no supported network payload
       (beacon, RTS/CTS, EAPOL, non-SNAP LLC).
   * - ``encrypted``
     - A protected Wi-Fi data frame; payload needs keys.
   * - ``unsupported_link``
     - No decoder exists for the capture's link type.
   * - ``decode_failed``
     - A decoder exists, but it rejected the frame.
   * - ``truncated``
     - The record or a required header is incomplete.
   * - ``not_decoded``
     - Decoding was skipped, or the indicated higher-layer protocol has no
       decoder here (for example ARP or IPv6).

``link_only`` and ``encrypted`` are decoded at the link layer but do not
support a network/transport judgment.  ``unsupported_link``,
``decode_failed``, ``truncated``, and ``not_decoded`` form the explicit
*unparsed* group.  None of them is dropped from the totals.

Python API
----------

Pass a path, a file object, a list, a ``{label: source}`` mapping, or a list of
``(label, source)`` pairs::

    from pcapfile import evidence

    report = evidence.summarize_package([
        ('eth-span', 'evidence/eth-span.pcap'),
        ('wifi-sensor-1', 'evidence/wifi-sensor-1.pcap'),
    ], layers=3)

    print(evidence.format_summary(report))
    print(evidence.format_reconciliation(report))
    print(evidence.format_records(report))

Each record carries ``ordinal`` (1-based), ``record_offset`` (the 16-byte
per-record header), ``data_offset``, ``data_end``, ``capture_len``, status,
decoded level, reason, and addresses.  All offsets are absolute byte offsets
from the start of that capture file; the 24-byte global header is included.

The ``layers`` argument has the usual pypcapfile meaning: ``1`` decodes the
link layer, ``2`` adds IPv4, and ``3`` adds TCP/UDP.  ``layers=0`` still reads
and accounts for every record; those records receive ``not_decoded``.

Command line
------------

.. code:: bash

    pcapfile_evidence --label eth-span evidence/eth-span.pcap \
        --label wifi-sensor-1 evidence/wifi-sensor-1.pcap

    pcapfile_evidence --manifest evidence/package.json
    pcapfile_evidence --manifest evidence/package.json --json > summary.json
    pcapfile_evidence evidence/eth-span.pcap --records

The default output has a status table, an ``Evidence by source`` breakdown
(for example ``IPv4/TCP=28`` for an Ethernet point and ``link_only/802.11
Beacon=1`` for a Wi-Fi point), and the link-point reconciliation table.  The
last table has one row per contiguous status run, with the packet ordinals and
the record/data byte offsets needed to find the same bytes in the capture.

A manifest is a JSON array, or an object with a ``capture_points`` array::

    {
      "capture_points": [
        {"label": "eth-span", "path": "eth-span.pcap"},
        {"label": "wifi-sensor-1", "path": "wifi-sensor-1.pcap"}
      ]
    }

Relative paths are resolved against the manifest's directory.

See :doc:`evidence_reconciliation` for a hand-calculated example of the
status and offset tables.

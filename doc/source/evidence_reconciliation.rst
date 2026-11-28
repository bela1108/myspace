===================================
Worked link-point reconciliation
===================================

This page is a hand-calculated check of the status and position tables emitted
by :mod:`pcapfile.evidence`.  It uses two capture points:

* ``eth-span``: the bundled ``pcapfile/test/test_data/http_conversation.pcap``
  (LINKTYPE_ETHERNET, 28 records).
* ``wifi-sensor``: a LINKTYPE_IEEE802_11_RADIOTAP capture assembled from the
  fitted Wi-Fi frames in ``pcapfile.test.protocols_linklayer_wifi``.  The five
  frames are Probe Request, RTS, CTS, Beacon, and the A-MSDU QoS Data frame.

Both files use the classic pcap layout: a 24-byte global header, then one
16-byte record header plus ``capture_len`` packet bytes per record.  Therefore
the size check for a capture is::

    file size = 24 + 16 * record count + sum(capture_len)

Ethernet point
--------------

The Ethernet point has 28 records and the capture lengths sum to 4020 bytes::

    24 + 16 * 28 + 4020 = 24 + 448 + 4020 = 4492 bytes

That matches the file size exactly.  Its single status run is::

    source    status        records  ordinals  record offsets  data offsets
    eth-span  higher_layer       28  1-28      24..4394        40..4491

The count is ``28 - 1 + 1 = 28``.  The first record header starts at byte 24
and its packet data at byte 40.  The last record header starts at byte 4394;
its 82 captured bytes occupy 4410 through 4491, so the file ends at 4492.

Wi-Fi point: per-record positions
---------------------------------

The Wi-Fi frames and their positions are:

.. list-table::
   :header-rows: 1
   :widths: 6 24 10 12 12 12 16 24

   * - Ordinal
     - Frame
     - Length
     - Record at
     - Data at
     - Data end
     - Status
     - Reason
   * - 1
     - Probe Request
     - 236
     - 24
     - 40
     - 276
     - ``link_only``
     - management frame
   * - 2
     - RTS
     - 42
     - 276
     - 292
     - 334
     - ``link_only``
     - control frame
   * - 3
     - CTS
     - 36
     - 334
     - 350
     - 386
     - ``link_only``
     - control frame
   * - 4
     - Beacon
     - 483
     - 386
     - 402
     - 885
     - ``link_only``
     - management frame
   * - 5
     - QoS Data / A-MSDU
     - 600
     - 885
     - 901
     - 1501
     - ``higher_layer``
     - 7 IPv4/TCP MSDUs

The arithmetic is::

    sum(capture_len) = 236 + 42 + 36 + 483 + 600 = 1397
    file size        = 24 + 16 * 5 + 1397 = 24 + 80 + 1397 = 1501

The four non-data frames are decoded at the link layer but carry no network
payload, so they are ``link_only``.  The fifth record is one captured Wi-Fi
record, but it contains seven IPv4/TCP MSDUs.  The report therefore counts it
as **one** ``higher_layer`` record and separately records
``higher_layer_units = 7``.

Wi-Fi point: status runs
------------------------

.. code:: text

    source       status        records  ordinals  record offsets  data offsets
    wifi-sensor  link_only           4  1-4       24..386         40..884
    wifi-sensor  higher_layer        1  5         @885            901..1500

The first run is ``4 - 1 + 1 = 4`` records.  It starts at the first record
header (24) and ends at the fourth record's captured data (884 inclusive;
the exclusive end is 885).  The second run is one record: header at 885 and
captured data through 1500.  Its exclusive end is the file size, 1501.

Mixed package totals
--------------------

.. code:: text

    source       higher_layer  link_only  total
    eth-span               28          0     28
    wifi-sensor             1          4      5
    TOTAL                  29          4     33

The independent sums agree::

    status counts: 29 + 4 = 33
    point records: 28 + 5 = 33
    position runs: 28 + 4 + 1 = 33

Explicit unparsed accounting
----------------------------

Two small synthetic points show that undecodable material remains in the
total.  A two-record capture with ``link_type=999`` has no decoder::

.. code:: text

    source      status            records  ordinals  record offsets  data offsets
    raw-export  unsupported_link        2  1-2       24..43          40..61

Its file size is ``24 + 2 * 16 + 3 + 3 = 62``.  Both records are counted as
``unsupported_link`` and contribute two to ``unparsed_count``.

Appending eight bytes of an incomplete record header to the one-frame Wi-Fi
capture gives::

.. code:: text

    source       status        records  ordinals  record offsets  data offsets
    wifi-cut     link_only           1  1         @24            40..275
    wifi-cut     truncated           1  2         @276           276..283

The first record occupies bytes 24 through 275 (header plus 236 data bytes).
The trailing eight bytes occupy 276 through 283 and are reported as
``truncated``; the file still reconciles to ``1 + 1 = 2`` records.

Invariants checked by the implementation
----------------------------------------

``CapturePointEvidence.validate`` and ``EvidenceReport.validate`` reject a
report unless all of these hold:

* every record has one status from the documented set;
* each point's record count equals its status-count sum;
* each point's status counts equal the sums of its position runs;
* record offsets are ordered and do not overlap;
* no record extends beyond the capture file size;
* the report total equals the point-record sum, the status-count sum, and the
  position-run sum.

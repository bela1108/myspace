#!/usr/bin/env python3
"""Read-only forensic analysis of the synthetic captures.

Parses every file in forensic_timescale/captures/ with the repository's
own pcapfile library (files are opened read-only and never modified),
classifies every record pair as either GUARANTEED ORDER or EQUIVALENT
INTERVAL under the declared quantization policy, and demonstrates that:

  * the byte-order transform (little <-> big endian) is lossless;
  * the resolution transform (ns -> us, floor) is lossy and does not
    round-trip;
  * seq_a and seq_b collapse to byte-identical microsecond exports, so
    under identical displayed times their provable orders differ.

Run from the repository root:

    python3 forensic_timescale/analyze_captures.py

Writes forensic_timescale/analysis.json next to this script.
"""

import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
CAPTURES = os.path.join(HERE, "captures")

sys.path.insert(0, REPO_ROOT)  # use the in-repo pcapfile package
from pcapfile import savefile  # noqa: E402

NS_PER_S = 1_000_000_000
NS_PER_US = 1_000


# --- read-only loading ------------------------------------------------------

def load(path):
    """Parse one capture read-only; return (header_info, records).

    Each record is (index, ts_sec, ts_frac, ts_ns, display, payload_tag).
    ts_ns normalizes the fractional field to nanoseconds using the file's
    own resolution flag, so cross-resolution comparison stays honest.
    """
    with open(path, "rb") as fh:
        cap = savefile.load_savefile(fh)
    hdr = cap.header
    quantum = 1 if hdr.ns_resolution else NS_PER_US
    records = []
    for i, pkt in enumerate(cap.packets):
        ts_ns = pkt.timestamp * NS_PER_S + pkt.timestamp_us * quantum
        records.append({
            "index": i,
            "ts_sec": pkt.timestamp,
            "ts_frac": pkt.timestamp_us,
            "ts_ns": ts_ns,
            "display": format_display(pkt.timestamp, pkt.timestamp_us,
                                      hdr.ns_resolution),
            "payload": pkt.packet[-5:].decode("ascii", "replace"),
        })
    info = {
        "byteorder": hdr.byteorder.decode(),
        "resolution": "ns" if hdr.ns_resolution else "us",
        "snaplen": hdr.snaplen,
        "version": "{}.{}".format(hdr.major, hdr.minor),
    }
    return info, records


def format_display(sec, frac, ns_resolution):
    base = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))
    width = 9 if ns_resolution else 6
    return "{}.{:0{}d}Z".format(base, frac, width)


# --- order classification ---------------------------------------------------

def classify(t1_ns, t2_ns, quantum_ns):
    """Classify the provable relation of two true timestamps after
    quantization by floor(t / quantum_ns).

    floor is monotone, so distinct quantized buckets prove the order;
    equal buckets only prove both events lie in one half-open interval.
    """
    k1, k2 = t1_ns // quantum_ns, t2_ns // quantum_ns
    if k1 < k2:
        return {"relation": "guaranteed", "order": "first < second",
                "buckets": [k1, k2]}
    if k1 > k2:
        return {"relation": "guaranteed", "order": "first > second",
                "buckets": [k1, k2]}
    lo = k1 * quantum_ns
    return {"relation": "equivalent_interval",
            "interval_ns": [lo, lo + quantum_ns],
            "detail": "same bucket; order not provable at this scale"}


def pair_table(records, quantum_ns):
    out = []
    for a, b in zip(records, records[1:]):
        cls = classify(a["ts_ns"], b["ts_ns"], quantum_ns)
        cls["pair"] = "{}({}) vs {}({})".format(
            a["payload"], a["display"], b["payload"], b["display"])
        out.append(cls)
    return out


# --- report sections --------------------------------------------------------

def show_file(name):
    path = os.path.join(CAPTURES, name)
    with open(path, "rb") as fh:
        blob = fh.read()
    info, records = load(path)
    print("== {}  [{}-endian, {} resolution, v{}]".format(
        name, info["byteorder"], info["resolution"], info["version"]))
    print("   sha256:{}  ({} bytes)".format(
        hashlib.sha256(blob).hexdigest(), len(blob)))
    for r in records:
        print("   [{}] sec={} frac={:<9} ns={:<13} display={}  payload={}"
              .format(r["index"], r["ts_sec"], r["ts_frac"], r["ts_ns"],
                      r["display"], r["payload"]))
    print()
    return blob, info, records


def main():
    analysis = {"policy": {
        "quantization": "floor toward zero; timestamps are non-negative",
        "endianness": "magic number selects byte order; transform is exact",
        "guarantee": ("floor is monotone: distinct quantized buckets prove"
                      " order, equal buckets yield only an equivalent interval")},
        "files": {}}

    blobs, infos, recs = {}, {}, {}
    for name in sorted(os.listdir(CAPTURES)):
        if name.endswith(".pcap"):
            blobs[name], infos[name], recs[name] = show_file(name)
            analysis["files"][name] = {
                "sha256": hashlib.sha256(blobs[name]).hexdigest(),
                "header": infos[name],
                "records": [{k: r[k] for k in
                             ("index", "ts_sec", "ts_frac", "ts_ns",
                              "display", "payload")} for r in recs[name]]}

    # 1) byte-order transform is lossless
    le = [r["ts_ns"] for r in recs["seq_a_us_le.pcap"]]
    be = [r["ts_ns"] for r in recs["seq_a_us_be.pcap"]]
    endian_lossless = le == be
    print("== byte-order check: seq_a us little vs big")
    print("   parsed timestamps equal: {}  (bytes differ: {})".format(
        endian_lossless, blobs["seq_a_us_le.pcap"] != blobs["seq_a_us_be.pcap"]))
    print()
    analysis["byte_order"] = {"timestamps_equal": endian_lossless,
                              "bytes_differ": blobs["seq_a_us_le.pcap"] != blobs["seq_a_us_be.pcap"]}

    # 2) resolution transform is lossy (no round-trip)
    ns_true = [r["ts_ns"] for r in recs["seq_a_ns_le.pcap"]]
    us_back = [r["ts_ns"] for r in recs["seq_a_us_le.pcap"]]
    roundtrip = ns_true == us_back
    print("== resolution check: seq_a ns -> us -> ns")
    print("   true ns:      {}".format(ns_true))
    print("   after us:     {}".format(us_back))
    print("   round-trips:  {}  (lossy transform)".format(roundtrip))
    print()
    analysis["resolution"] = {"round_trips": roundtrip,
                              "true_ns": ns_true, "after_us_ns": us_back}

    # 3) the minimal pair: same display, different provable order
    same_bytes = blobs["seq_a_us_le.pcap"] == blobs["seq_b_us_le.pcap"]
    print("== minimal pair: seq_a vs seq_b")
    print("   microsecond exports byte-identical: {}".format(same_bytes))
    for tag in ("seq_a", "seq_b"):
        ns = [r["ts_ns"] for r in recs["{}_ns_le.pcap".format(tag)]]
        order = "P1 before P2" if ns[0] < ns[1] else "P2 before P1"
        print("   {} true ns order: {} ({} vs {})".format(tag, order, ns[0], ns[1]))
    print("   => identical displayed times, opposite provable orders")
    print()
    analysis["minimal_pair"] = {
        "us_exports_byte_identical": same_bytes,
        "seq_a_true_order_ns": [r["ts_ns"] for r in recs["seq_a_ns_le.pcap"]],
        "seq_b_true_ns": [r["ts_ns"] for r in recs["seq_b_ns_le.pcap"]]}

    # 4) guarantee classification per file at its own quantum
    print("== pair classification (per file, at its own resolution)")
    analysis["pairs"] = {}
    for name in sorted(recs):
        quantum = 1 if infos[name]["resolution"] == "ns" else NS_PER_US
        pairs = pair_table(recs[name], quantum)
        analysis["pairs"][name] = pairs
        print("   {} (quantum {} ns):".format(name, quantum))
        for p in pairs:
            if p["relation"] == "guaranteed":
                print("     GUARANTEED  {} -> {}".format(p["pair"], p["order"]))
            else:
                print("     EQUIVALENT {} -> interval {} ns".format(
                    p["pair"], p["interval_ns"]))
        print()

    out = os.path.join(HERE, "analysis.json")
    with open(out, "w") as fh:
        json.dump(analysis, fh, indent=2, sort_keys=True)
    print("wrote {}".format(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())

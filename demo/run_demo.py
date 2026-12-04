#!/usr/bin/env python3
"""Run the three-pair controlled correlation demo and print the report."""

import json
import os

from demo.correlate import (
    CONFIRM_LINK,
    CONFIRM_UPPER,
    UNCONFIRMED,
    run,
)


HERE = os.path.dirname(__file__)
ETH_PATH = os.path.join(HERE, "captures", "physical_eth.pcap")
SLL_PATH = os.path.join(HERE, "captures", "virtual_ap_sll.pcap")

VERDICT_TEXT = {
    CONFIRM_UPPER: "UPPER-LAYER CONFIRMED (strong)",
    CONFIRM_LINK: "LINK-LAYER ONLY (weak)",
    UNCONFIRMED: "NOT CONFIRMED (kept separate)",
}


def main():
    results = run(ETH_PATH, SLL_PATH)
    print("Controlled two-source correlation (pypcapfile record/protocol layers)")
    print("Guard: file names, frame ordering and close timestamps are never "
          "treated as evidence.\n")
    for result in results:
        print("Pair %d: %s" % (result["pair"],
                               VERDICT_TEXT[result["verdict"]]))
        print("  strength :", result["strength"])
        print("  evidence :", result["matched_visible_fields"] or "none")
        if result["blocking_reasons"]:
            print("  blockers :")
            for reason in result["blocking_reasons"]:
                print("    -", reason)
        for provenance in result["provenance"]:
            print("  source   : %s frame %d link=%s caplen=%d len=%d ts=%s"
                  % (provenance["source"],
                     provenance["frame_index"],
                     provenance["link_type"],
                     provenance["capture_len"],
                     provenance["packet_len"],
                     provenance["timestamp"]))
            print("             link_view=%s" %
                  json.dumps(provenance["link_view"], sort_keys=True))
            print("             upper_view=%s" %
                  json.dumps(provenance["upper_view"], sort_keys=True))
            print("             decoder :", provenance["upper_decoder"])
            if provenance["protocol_decode_error"]:
                print("             decode  :",
                      provenance["protocol_decode_error"])
        print()


if __name__ == "__main__":
    main()

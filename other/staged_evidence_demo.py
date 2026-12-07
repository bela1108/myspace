#!/usr/bin/env python3
"""Demonstrate staged trusted ingestion for batch evidence XML."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from defusedxml.trusted import StagedTrustedIngest


class LossyStream(object):
    """Serve a valid routing header, then fail before the body arrives."""

    def __init__(self, header, identity="evidence-42"):
        self._header = header
        self._offset = 0
        self.identity = identity

    def read(self, size=-1):
        if self._offset >= len(self._header):
            raise IOError("body lost after header")
        if size is None or size < 0:
            size = len(self._header) - self._offset
        data = self._header[self._offset : self._offset + size]
        self._offset += len(data)
        return data


def main():
    header = b'<batch handler="forensic"><header id="H1"/>'
    partial = StagedTrustedIngest(LossyStream(header))
    label = partial.read_header()
    receipt = partial.commit()
    print("header route:", label.route)
    print("partial state:", receipt.state.value)
    print("partial records:", receipt.records)
    print("partial consumed range:", receipt.consumed_range)

    complete = (
        b'<batch handler="forensic"><header id="H1"/>'
        b'<evidence id="E1"/><evidence id="E2"/></batch>'
    )
    receipt = StagedTrustedIngest(complete).commit()
    print("complete state:", receipt.state.value)
    print("complete records:", [record.id for record in receipt.records])
    print("complete consumed range:", receipt.total_consumed_range)


if __name__ == "__main__":
    main()

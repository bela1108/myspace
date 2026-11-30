#!/usr/bin/env python
"""Compatibility alias for :mod:`evtx_scripts.evtx_merge_evidence`."""

from Evtx.evidence import main

if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python
# vim: set et ai ts=4 sts=4 sw=4:
"""Command-line wrapper for :mod:`jks.migration`."""

from __future__ import print_function

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from jks.migration import main


if __name__ == "__main__":
    sys.exit(main())

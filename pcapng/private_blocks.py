"""Alias module for :mod:`pcapng.private`.

The private-block registry / source-index implementation lives in
:mod:`pcapng.private`; this module is provided as a descriptive import
path (``from pcapng.private_blocks import ...``).
"""

from pcapng.private import *  # noqa: F401,F403
from pcapng.private import __all__ as __all__  # noqa: F401

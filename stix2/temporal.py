"""Backward/forward-compatible name for :mod:`stix2.forensics`.

The temporal relationship view lives in :mod:`stix2.forensics`; this module
re-exports it for applications which describe the feature as temporal rather
than forensic version resolution.
"""

from stix2.forensics import *  # noqa: F401,F403
from stix2.forensics import __all__  # noqa: F401

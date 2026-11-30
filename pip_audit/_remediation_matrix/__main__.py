"""
The ``python -m pip_audit._remediation_matrix`` entrypoint.
"""

from __future__ import annotations

import sys

from pip_audit._remediation_matrix.cli import main

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

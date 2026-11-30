"""Allow ``python -m bandit.gate`` to run the gate CLI."""

import sys

from bandit.gate.cli import main


if __name__ == "__main__":
    sys.exit(main())

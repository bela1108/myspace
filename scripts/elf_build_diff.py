#!/usr/bin/env python3
"""Compare symbol ranges between two ELF builds."""

import sys

sys.path.insert(0, '.')

from elftools.elf.builddiff import main  # noqa: E402


if __name__ == '__main__':
    sys.exit(main())

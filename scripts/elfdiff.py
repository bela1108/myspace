#!/usr/bin/env python3
"""Short alias for elf_build_diff.py."""

import sys

sys.path.insert(0, '.')

from elftools.elf.builddiff import main  # noqa: E402


if __name__ == '__main__':
    sys.exit(main())

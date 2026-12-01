"""Compatibility import for :mod:`minidump.thread_correlation`."""

from minidump.thread_correlation import *  # noqa: F401,F403
from minidump.thread_correlation import __all__


if __name__ == "__main__":
	from minidump.thread_correlation import main

	raise SystemExit(main())

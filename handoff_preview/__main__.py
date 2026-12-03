"""Module entry point so the preview runs via python3 -m handoff_preview."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

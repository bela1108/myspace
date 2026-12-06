"""Allow python -m pip_audit._suite to invoke the suite-matrix CLI."""

from pip_audit._suite_cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

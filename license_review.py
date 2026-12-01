#!/usr/bin/env python3
"""Repository-root convenience entry point for the CFB license review interface.

The implementation lives in the olefile.license_review module; this thin shim
lets the offline review be invoked from the repository root as:

    python license_review.py --bundle review_demo/review_bundle.json --format text

and imported as a top-level license_review module when the repository root is
on sys.path.
"""

from olefile.license_review import (  # noqa: F401
    BUNDLE_SCHEMA_VERSION,
    SCHEMA_VERSION,
    BundleError,
    GrantAnchorError,
    LicenseReviewError,
    ReviewReport,
    SourceVerdict,
    build_arg_parser,
    main,
    render_text,
    review,
    review_bundle,
    review_bundle_file,
    review_scenario,
)

__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "SCHEMA_VERSION",
    "BundleError",
    "GrantAnchorError",
    "LicenseReviewError",
    "ReviewReport",
    "SourceVerdict",
    "build_arg_parser",
    "main",
    "render_text",
    "review",
    "review_bundle",
    "review_bundle_file",
    "review_scenario",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

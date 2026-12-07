# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compatibility import for local release review."""

from tuf.repository.review import (  # noqa: F401
    DownloadSetEntry,
    LocalReleaseReview,
    ReviewError,
    ReviewReport,
    TrustedDownloadSet,
    main,
    review_local_release,
)

#: Short alias used by some integrations.
ReleaseReview = LocalReleaseReview

from __future__ import annotations

from dissect.database.exception import Error


class InvalidDatabase(Error):
    pass


class InvalidPageNumber(Error):
    pass


class InvalidPageType(Error):
    pass


class InvalidSQL(Error):
    pass


class NoCellData(Error):
    pass


class NoWriteAheadLog(Error):
    pass


class SnapshotConsistencyError(Error):
    """Base class for optional snapshot consistency verification failures."""


class CrossGenerationSnapshotError(SnapshotConsistencyError):
    """A traversal mixed pages from different collection generations.

    A database image assembled from partition copies taken at different times can
    contain pages from before and after a commit. Traversing such an image may
    stitch records that never existed together, so no confirmed verdict can be
    issued for the result.
    """

    def __init__(self, message: str, report: object | None = None):
        super().__init__(message)
        self.report = report


class SnapshotManifestError(SnapshotConsistencyError):
    """Raised when a collection manifest is invalid or cannot be parsed."""

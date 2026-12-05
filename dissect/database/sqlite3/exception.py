from __future__ import annotations

from typing import Any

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


class JoinError(Error):
    """Base class for joins that cannot be proven complete."""

    def __init__(self, message: str, diagnostics: list[Any] | None = None, **context: Any):
        super().__init__(message)
        self.diagnostics = list(diagnostics or [])
        self.mismatches = self.diagnostics
        self.context = context
        for key, value in context.items():
            setattr(self, key, value)

    @property
    def complete(self) -> bool:
        return False


class SourceMismatchError(JoinError):
    """Raised when rows or tables from different database generations are joined."""


class IncompleteRelationError(JoinError):
    """Raised when a join cannot produce a complete, proven relationship."""


SnapshotMismatchError = SourceMismatchError
JoinMismatchError = SourceMismatchError
MismatchError = SourceMismatchError
JoinSourceMismatchError = SourceMismatchError
IncompleteRelation = IncompleteRelationError
JoinProvenanceError = SourceMismatchError

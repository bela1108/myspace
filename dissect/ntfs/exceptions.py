from __future__ import annotations


class Error(Exception):
    pass


class BudgetExceeded(Error):
    """Raised when a query exhausts its shared read budget.

    The exception can carry the partial result that was proven before the budget ran out. This makes it possible to
    use a low-level API that raises (for example :meth:`dissect.ntfs.index.Index.search`) without losing the records
    that were already resolved.
    """

    def __init__(
        self,
        message: str = "Query budget exceeded",
        *,
        budget: object | None = None,
        result: object | None = None,
        operation: str | None = None,
    ):
        super().__init__(message)
        self.budget = budget
        self.result = result
        self.operation = operation

    @property
    def partial(self) -> object | None:
        """Return the partial result, if one was attached."""
        return self.result


# Common spellings used by callers. These are aliases, not separate exception types, so ``except BudgetExceeded``
# catches all of them.
BudgetExhausted = BudgetExceeded
BudgetError = BudgetExceeded
InsufficientBudgetError = BudgetExceeded
QueryBudgetExceeded = BudgetExceeded


class BrokenIndexError(Error):
    pass


class BrokenMftError(Error):
    pass


class FilenameNotAvailableError(Error):
    pass


class FileNotFoundError(Error, FileNotFoundError):
    pass


class MftNotAvailableError(Error):
    pass


class IsADirectoryError(Error, IsADirectoryError):
    pass


class NotADirectoryError(Error, NotADirectoryError):
    pass


class NotAReparsePointError(Error):
    pass


class VolumeNotAvailableError(Error):
    pass

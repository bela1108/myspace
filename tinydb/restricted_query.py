"""
Compatibility module for the restricted query entry point.

The implementation lives in tinydb.restricted; this module re-exports its
public API and is itself callable as a shorthand for
tinydb.restricted.restricted_query.  It supports both importing names
(from tinydb.restricted_query import AccessLog) and calling the module
directly as restricted_query(table, predicate, ...).
"""

import sys
from types import ModuleType
from typing import Any

from .restricted import *  # noqa: F401,F403
from .restricted import (  # noqa: F401
    AccessEvent,
    AccessLog,
    DocumentEvaluation,
    RestrictedAccessError,
    RestrictedDocument,
    RestrictedList,
    RestrictedQuery,
    RestrictedQueryResult,
    restricted_query,
    restricted_search,
)


class _CallableModule(ModuleType):
    """Module object that forwards calls to restricted_query."""

    def __call__(self, *args: Any, **kwargs: Any) -> RestrictedQueryResult:
        return restricted_query(*args, **kwargs)


sys.modules[__name__].__class__ = _CallableModule

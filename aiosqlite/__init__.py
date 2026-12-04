# Copyright Amethyst Reese
# Licensed under the MIT license

"""asyncio bridge to the standard sqlite3 module"""

from sqlite3 import (  # pylint: disable=redefined-builtin
    DatabaseError,
    Error,
    IntegrityError,
    NotSupportedError,
    OperationalError,
    paramstyle,
    ProgrammingError,
    register_adapter,
    register_converter,
    Row,
    sqlite_version,
    sqlite_version_info,
    Warning,
)

__author__ = "Amethyst Reese"
from .__version__ import __version__
from .core import connect, Connection, Cursor
from .readset import (
    AuthorizerEvent,
    READ_SET_COMPLETE,
    READ_SET_UNKNOWN,
    ReadSetReceipt,
    ReadSource,
    UNKNOWN_ANALYSIS_FAILED,
    UNKNOWN_AUTHORIZER_UNAVAILABLE,
    UNKNOWN_PREPARE_FAILED,
    UNKNOWN_STATEMENT_CACHE,
    ViewContext,
    WorkerThreadEvidence,
)

__all__ = [
    "__version__",
    "paramstyle",
    "register_adapter",
    "register_converter",
    "sqlite_version",
    "sqlite_version_info",
    "connect",
    "Connection",
    "Cursor",
    "ReadSetReceipt",
    "ReadSource",
    "ViewContext",
    "AuthorizerEvent",
    "WorkerThreadEvidence",
    "READ_SET_COMPLETE",
    "READ_SET_UNKNOWN",
    "UNKNOWN_PREPARE_FAILED",
    "UNKNOWN_STATEMENT_CACHE",
    "UNKNOWN_AUTHORIZER_UNAVAILABLE",
    "UNKNOWN_ANALYSIS_FAILED",
    "Row",
    "Warning",
    "Error",
    "DatabaseError",
    "IntegrityError",
    "ProgrammingError",
    "OperationalError",
    "NotSupportedError",
]

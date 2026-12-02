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
from .authorizer import (
    AuthorizerCallback,
    AuthorizerConflict,
    AuthorizerConflictError,
    AuthorizerIdentity,
    AuthorizerScope,
    AuthorizerScopeConflictError,
    ScopedAuthorizer,
    authorizer_identity,
    authorizer_scope,
    authorize,
    current_authorizer,
    get_current_authorizer,
    scoped_authorizer,
)
from .core import connect, Connection, Cursor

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
    "AuthorizerCallback",
    "authorize",
    "authorizer_scope",
    "scoped_authorizer",
    "AuthorizerScope",
    "AuthorizerIdentity",
    "AuthorizerConflict",
    "AuthorizerConflictError",
    "AuthorizerScopeConflictError",
    "ScopedAuthorizer",
    "get_current_authorizer",
    "current_authorizer",
    "authorizer_identity",
    "Row",
    "Warning",
    "Error",
    "DatabaseError",
    "IntegrityError",
    "ProgrammingError",
    "OperationalError",
    "NotSupportedError",
]

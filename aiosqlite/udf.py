# Copyright Amethyst Reese
# Licensed under the MIT license

"""Convenient entry point for the controlled SQLite UDF layer.

The implementation lives in :mod:`aiosqlite.controlled`; this module
re-exports its public API so controlled-function support can be imported
as ``from aiosqlite.udf import ControlledFunctionService`` as well.
"""

from .controlled import *  # noqa: F401,F403
from .controlled import (
    ControlledConnection,
    ControlledFunctionError,
    ControlledFunctionInvocationError,
    ControlledFunctionService,
    ControlledScope,
    ControlledUDFError,
    ExecutionCredential,
    FunctionAuthorizationDenied,
    FunctionRegistration,
    GuardedCursor,
    RegistrationBindingError,
    RegistrationRevokedError,
    WorkEntry,
    WorkRecord,
    WorkRecordConsistencyError,
)

__all__ = [
    "ControlledConnection",
    "ControlledFunctionError",
    "ControlledFunctionInvocationError",
    "ControlledFunctionService",
    "ControlledScope",
    "ControlledUDFError",
    "ExecutionCredential",
    "FunctionAuthorizationDenied",
    "FunctionRegistration",
    "GuardedCursor",
    "RegistrationBindingError",
    "RegistrationRevokedError",
    "WorkEntry",
    "WorkRecord",
    "WorkRecordConsistencyError",
]

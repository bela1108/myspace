
API Reference
=============

.. module:: aiosqlite

Connection
----------

.. autofunction:: connect

.. autoclass:: Connection
    :special-members: __aenter__, __aexit__, __await__

Cursors
-------

.. autoclass:: aiosqlite.cursor.Cursor
    :special-members: __aiter__, __anext__, __aenter__, __aexit__


Controlled UDFs
---------------

Opt-in coordination for business-registered SQLite user-defined functions
that process sensitive data.  :class:`~aiosqlite.ControlledFunctionService`
assigns a stable :class:`~aiosqlite.FunctionRegistration` identity to each
UDF on a connection, mints scope-bound :class:`~aiosqlite.ExecutionCredential`
tokens for guarded cursor execution, records every event in a shared
:class:`~aiosqlite.WorkRecord`, and supports explicit
:meth:`~aiosqlite.ControlledFunctionService.withdraw` boundaries and
connection reopen re-registration.

.. automodule:: aiosqlite.controlled
    :members:
    :member-order: bysource


Errors
------

.. autoexception:: Warning
    :members:

.. autoexception:: Error
    :members:

.. autoexception:: DatabaseError
    :members:

.. autoexception:: IntegrityError
    :members:

.. autoexception:: ProgrammingError
    :members:

.. autoexception:: OperationalError
    :members:

.. autoexception:: NotSupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter

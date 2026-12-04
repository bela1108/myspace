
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

Call :meth:`~aiosqlite.Cursor.take_ownership` to opt a cursor into explicit
fetch ownership. Owned cursors reject queued and future fetches with
:class:`sqlite3.ProgrammingError` after :meth:`~aiosqlite.Cursor.cancel`, while
:meth:`~aiosqlite.Cursor.close` reports the distinct ``Cursor closed`` error.
Rows already returned to the caller remain valid after cancellation.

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

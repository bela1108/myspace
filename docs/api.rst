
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

Check scopes
------------

Optional ownership boundaries for tasks that share one connection's worker
thread, such as investigation services that may be cancelled while a
cursor still has unconsumed rows.  A scope tracks the cursors created
inside it and finalizes them -- closing the cursors and rolling back any
unfinished transaction -- as a single worker-thread barrier when the scope
exits, including when the owning task is cancelled.  Later tasks sharing
the connection therefore start from a clean transaction state and cannot
inherit the cancelled task's transaction or snapshot.  Existing direct
``await db.execute(...)`` usage is unchanged; cursors created inside an
active scope are adopted automatically.

.. autofunction:: check_scope

.. autoclass:: Scope
    :special-members: __aenter__, __aexit__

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

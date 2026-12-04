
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

Read-set receipts
-----------------

Pass ``read_set=True`` to ``Connection.execute`` or ``Cursor.execute`` to
attach a :class:`ReadSetReceipt` to the returned cursor.  The receipt covers
only authorizer observations made while preparing that execution, so other
SQL running on the same connection is excluded.  Actual physical sources are
listed in ``sources``; view names are kept separately in ``views`` and on each
source's ``upstream_views`` context.

The option records reads; it does not itself enforce read-only SQL.

.. code-block:: python

    async with db.execute("SELECT id, alpha FROM alpha_view", read_set=True) as cursor:
        receipt = cursor.read_set_receipt
        async for row in cursor:
            ...

If preparation fails, the exception gains a ``read_set_receipt`` attribute
with ``status == "unknown"``.  A successful execution that receives no
authorizer callback (for example, a cached statement that is not
reauthorized) is also marked unknown rather than reported as an empty read
set.  A complete read of non-table expressions, such as ``SELECT 1``, is a
known receipt with no sources.

.. autoclass:: ReadSetReceipt
    :members:

.. autoclass:: ReadSource
    :members:

.. autoclass:: ViewContext
    :members:

.. autoclass:: AuthorizerEvent
    :members:

.. autoclass:: WorkerThreadEvidence
    :members:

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

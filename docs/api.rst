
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

Scoped Authorizers
------------------

.. autofunction:: aiosqlite.authorize

.. autofunction:: aiosqlite.scoped_authorizer

.. autoclass:: aiosqlite.AuthorizerScope
    :members:
    :special-members: __aenter__, __aexit__

.. autoclass:: aiosqlite.AuthorizerIdentity
    :members:

.. autofunction:: aiosqlite.get_current_authorizer

.. autoexception:: aiosqlite.AuthorizerConflictError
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

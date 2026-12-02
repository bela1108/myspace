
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

Column disclosure
-----------------

.. autoclass:: aiosqlite.ColumnPolicy
    :members:

.. autoclass:: aiosqlite.ColumnContract
    :members:

.. autoclass:: aiosqlite.ExportColumn
    :members:

.. autofunction:: aiosqlite.build_column_contract

.. autoexception:: aiosqlite.ColumnDisclosureError
    :members:

.. autoexception:: aiosqlite.AmbiguousColumnError
    :members:

.. autoexception:: aiosqlite.UnresolvedColumnsError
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

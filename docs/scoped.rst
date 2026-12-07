.. module:: itsdangerous.scoped

Scoped Receipts
==============

A scoped receipt binds an action to a business ID, a material version, and
the SHA-256 digest of that material. Replacing the material does not change
an existing receipt; it remains valid only when decoded with its original
material.

.. autoclass:: ScopedReceiptSerializer
    :members:

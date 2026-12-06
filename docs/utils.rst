=========
Utilities
=========

Various utility functions shipped with Werkzeug.

.. module:: werkzeug.utils


General Helpers
===============

.. autoclass:: cached_property
   :members:

.. autoclass:: environ_property

.. autoclass:: header_property

.. autofunction:: redirect

.. autofunction:: append_slash_redirect

.. autofunction:: send_file

.. autofunction:: send_from_directory

.. autofunction:: import_string

.. autofunction:: find_modules

.. autofunction:: secure_filename


URL Helpers
===========

Please refer to :doc:`urls`.


User Agent API
==============

.. module:: werkzeug.user_agent

.. autoclass:: UserAgent
    :members:
    :member-order: bysource


Security Helpers
================

.. module:: werkzeug.security

.. autofunction:: generate_password_hash

.. autofunction:: check_password_hash

.. autofunction:: safe_join


Logging
=======

Werkzeug uses standard Python :mod:`logging`. The logger is named
``"werkzeug"``.

.. code-block:: python

    import logging
    logger = logging.getLogger("werkzeug")

If the logger level is not set, it will be set to :data:`~logging.INFO`
on first use. If there is no handler for that level, a
:class:`~logging.StreamHandler` is added.


Approved Downloads
==================

.. module:: werkzeug.downloads

A download page can keep customer-facing names separate from the names used
to store files. A :class:`DownloadRecord` pairs an approved public name with
a physical path. A :class:`DownloadRegistry` resolves only approved records
and builds responses with :func:`werkzeug.utils.send_file`.

The stored path is never written to a response header. If the approved name
has no extension, the stored file's extension is appended to the name used
in ``Content-Disposition``. ``Content-Type`` is guessed from that name first,
then from the stored file name. The ``ETag`` includes the approved display
name and MIME type, so the same file offered under different names is cached
separately.

``GET`` and ``HEAD`` responses include the same representation headers;
``HEAD`` has no body. Errors such as missing or unapproved records produce
``404`` responses without ``Content-Disposition``, ``ETag``, or other
download metadata. The registry does not set ``X-Sendfile``.

An approved record without a public name can still be sent by passing the
record itself. It is served without a ``Content-Disposition`` filename, so
the stored name is not disclosed. Sending such a record as an attachment
requires a public name and raises :class:`ValueError` otherwise.

.. autoclass:: DownloadRecord

.. autoclass:: DownloadRegistry
   :members:

.. autofunction:: send_download

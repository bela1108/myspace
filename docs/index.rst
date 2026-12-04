.. include:: ../README.rst

API documentation
=================

.. automodule:: signxml
   :members:
   :imported-members:
   :undoc-members:
   :exclude-members: XMLSignatureProcessor

Compliance review views and sealed packages
===========================================

The ``signxml.compliance`` module adds the compliance release workflow on top
of SignXML verification results: a redacted read-only signature review view
with a stable signature index, a hash-pinned machine-verifiable sealed package
with delivery completeness and reference attribution, and offline integrity
re-checks that distinguish a missing signature tag from a missing ordinary
decorative tag.

.. automodule:: signxml.compliance
   :members:
   :undoc-members:

XAdES API documentation
=======================

.. automodule:: signxml.xades
   :members:
   :imported-members:
   :undoc-members:

Change log
==========

.. toctree::
   :maxdepth: 5

   changelog

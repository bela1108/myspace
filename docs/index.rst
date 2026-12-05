.. include:: ../README.rst

API documentation
=================

.. automodule:: signxml
   :members:
   :imported-members:
   :undoc-members:
   :exclude-members: XMLSignatureProcessor

XAdES API documentation
=======================

.. automodule:: signxml.xades
   :members:
   :imported-members:
   :undoc-members:

Certificate purpose rules (optional)
====================================

The signxml.purpose module is an opt-in upper-layer rule layer that checks
ExtendedKeyUsage purpose separation after ordinary SignXML verification. It is additive
and never changes the XMLVerifier verification path.

.. automodule:: signxml.purpose
   :members:
   :undoc-members:

Change log
==========

.. toctree::
   :maxdepth: 5

   changelog

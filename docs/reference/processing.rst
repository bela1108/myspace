Processing Pipeline
===================

The processing pipeline module provides the infrastructure for transforming Sigma rules
before conversion.

.. seealso::

   :doc:`../guides/sigma_policy` documents the effective
   ``SigmaPolicy`` object, its security-sensitive settings, and how pipeline loaders
   sanitize untrusted dictionary and YAML input.

ProcessingPipeline
------------------

.. autoclass:: sigma.processing.pipeline.ProcessingPipeline
   :members:
   :undoc-members:
   :show-inheritance:

ProcessingItem
--------------

.. autoclass:: sigma.processing.pipeline.ProcessingItem
   :members:
   :undoc-members:
   :show-inheritance:

ProcessingItemBase
------------------

.. autoclass:: sigma.processing.pipeline.ProcessingItemBase
   :members:
   :undoc-members:
   :show-inheritance:

QueryPostprocessingItem
-----------------------

.. autoclass:: sigma.processing.pipeline.QueryPostprocessingItem
   :members:
   :undoc-members:
   :show-inheritance:

ProcessingPipelineResolver
--------------------------

.. autoclass:: sigma.processing.resolver.ProcessingPipelineResolver
   :members:
   :undoc-members:
   :show-inheritance:

Offline Change Rehearsal
------------------------

The rehearsal layer merges ordered configuration layers, tracks the effective source of
same-named items, lookup-table keys and condition names, and dry-runs the resulting
pipeline against a rule copy. It records the lookup tables and condition name mappings
actually referenced, invalid configuration and unified field/value/backend change
categories, and renders a short report with the entry point of the approving change.

.. automodule:: sigma.processing.rehearsal
   :members:
   :undoc-members:
   :show-inheritance:

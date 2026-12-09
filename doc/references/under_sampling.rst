.. _under_sampling_ref:

Under-sampling methods
======================

.. automodule:: imblearn.under_sampling
    :no-members:
    :no-inherited-members:

Prototype generation
--------------------

.. automodule:: imblearn.under_sampling._prototype_generation
   :no-members:
   :no-inherited-members:

.. currentmodule:: imblearn.under_sampling

.. autosummary::
   :toctree: generated/
   :template: class.rst

   ClusterCentroids

Prototype selection
-------------------

.. automodule:: imblearn.under_sampling._prototype_selection
   :no-members:
   :no-inherited-members:

.. currentmodule:: imblearn.under_sampling

.. autosummary::
   :toctree: generated/
   :template: class.rst

   CondensedNearestNeighbour
   EditedNearestNeighbours
   RepeatedEditedNearestNeighbours
   AllKNN
   InstanceHardnessThreshold
   NearMiss
   NeighbourhoodCleaningRule
   OneSidedSelection
   RandomUnderSampler
   TomekLinks
   ShardedTomekLinks

The :class:`ShardedTomekLinks` helper accepts shards with original identifiers,
computes the global reciprocal-neighbor decision in bounded distance blocks,
and returns retained rows sorted by those identifiers.  The lower-level
:func:`~imblearn.under_sampling.sharded_tomek_links` function and
:class:`~imblearn.under_sampling.Shard` are also available.

Differentiation
---------------

Numerical derivatives (``diff``, ``diffs``)
...........................................

.. autofunction:: mpmath.diff
.. autofunction:: mpmath.diffs

Composition of derivatives (``diffs_prod``, ``diffs_exp``)
..........................................................

.. autofunction:: mpmath.diffs_prod
.. autofunction:: mpmath.diffs_exp

Fractional derivatives / differintegration (``differint``)
............................................................

.. autofunction:: mpmath.differint

Correlated refinement certificates
----------------------------------

The following helper compares two risk-score estimates at common measurement
points. Paired mode preserves shared-observation covariance; independent
mode uses separate moments and Welch uncertainty. The certificate combines
at most six grid levels and forward/reverse record-order envelopes.

.. autofunction:: mpmath.certify_refinement_difference

.. autoclass:: mpmath.RefinementCertificate
   :members:

.. autoclass:: mpmath.RefinementDecision
   :members:

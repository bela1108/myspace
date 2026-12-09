.. _autocorr-user:

Autocorrelation Analysis
========================

A good heuristic for assessing convergence of samplings is the integrated
autocorrelation time. ``emcee`` includes tools for computing this and the
autocorrelation function itself. More details can be found in
:ref:`autocorr`.

Diagnosing stalled walkers
--------------------------

A walker with no variance has no finite autocorrelation function. Passing
such a chain directly to :func:`integrated_time` would therefore contaminate
the estimate for every other walker. Use
:func:`emcee.autocorr.diagnose_integrated_time` when a run may contain a
stalled or slowly mixing walker::

    diagnostics = emcee.autocorr.diagnose_integrated_time(chain)

The result identifies each walker/parameter pair as ``healthy``,
``unmixed``, ``stalled``, or ``invalid``. The aggregate ``tau`` and
``effective_sample_size`` values use only healthy walkers, while
``low_confidence`` remains true if any walker is stalled, invalid, or does
not meet the requested autocorrelation-time tolerance. By default, only the
most recent 300 samples are consumed.

For long runs, feed each contiguous batch to
:class:`emcee.autocorr.AutocorrMonitor`. The monitor keeps a bounded ring
buffer, so successive calls to :meth:`update` continue the same chains
rather than treating a batch boundary as a new chain. Call :meth:`reset`
only when the chains themselves are restarted.


.. autofunction:: emcee.autocorr.integrated_time
.. autofunction:: emcee.autocorr.diagnose_integrated_time
.. autoclass:: emcee.autocorr.AutocorrMonitor
   :members: update, diagnose, reset
.. autoclass:: emcee.autocorr.AutocorrDiagnostics
   :members:
.. autoclass:: emcee.autocorr.ChainDiagnostics
   :members:
.. autofunction:: emcee.autocorr.function_1d

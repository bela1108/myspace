Release Verification
====================

Endpoint-by-endpoint release verification (publish check) for conversion backends
with site-specific field mappings, verified-field records, pipeline scope and
external evidence.

Release Verifier
----------------

.. autoclass:: sigma.release.ReleaseVerifier
   :members:
   :undoc-members:
   :show-inheritance:

Reports and Records
-------------------

.. autoclass:: sigma.release.ReleaseVerificationReport
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.EndpointVerificationReport
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.EndpointTarget
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.FieldCheck
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.CoverageReport
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.PipelineScope
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.PipelineItemScope
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.RuleConversionRecord
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.ExternalEvidence
   :members:
   :undoc-members:
   :show-inheritance:

.. autoclass:: sigma.release.ReleaseApproval
   :members:
   :undoc-members:
   :show-inheritance:

Enums and helpers
----------------

.. autoclass:: sigma.release.EndpointStatus
   :members:
   :undoc-members:

.. autoclass:: sigma.release.PackageStatus
   :members:
   :undoc-members:

.. autoclass:: sigma.release.FieldStatus
   :members:
   :undoc-members:

.. autoclass:: sigma.release.EvidenceKind
   :members:
   :undoc-members:

.. autofunction:: sigma.release.verify_release

.. autofunction:: sigma.release.check_backend_endpoint

Exceptions
----------

.. autoexception:: sigma.exceptions.SigmaReleaseCheckError
   :members:

.. autoexception:: sigma.exceptions.SigmaReleaseApprovalError
   :members:

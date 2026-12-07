.. _secure_convert:

Approval-gated confidential conversion
--------------------------------------

The :mod:``huey.contrib.secure_convert`` module implements conversions of
confidential files that may only run while they carry a valid
administrator *attestation*: the normalized authorization digest of the
conversion parameters plus an approval generation. Both travel as
ordinary task kwargs, so they are preserved by Huey's task serialization
and by the retry schedule (a retry re-enqueues the same serialized
message).

An automatic retry may reuse the attestation only when **all** of the
following hold:

* the recomputed digest of the task's parameters equals the approved
  digest (parameters were not changed after approval),
* the approval generation in the message is still the registry's current
  generation for that digest (no re-approval or revocation since),
* the token referenced by the message is still known to the registry.

A manual re-dispatch never reuses an identity: every
:py:meth:``ApprovalRegistry.approve`` call mints a fresh token with a new
generation. Approving one failed job therefore never authorizes a
different conversion whose parameters have changed.

Failures stored in the result store explain their source via
``failure_source`` (``'approval'`` or ``'conversion'``), surfaced by
:py:func:``explain_failure``.

Example:

.. code-block:: python

    from huey.contrib.secure_convert import ApprovalRegistry
    from huey.contrib.secure_convert import conversion_parameters
    from huey.contrib.secure_convert import conversion_task
    from huey.contrib.secure_convert import dispatch_conversion
    from huey.contrib.secure_convert import authorization_digest
    from huey.contrib.secure_convert import explain_failure
    from huey.contrib.secure_convert import FlakyConverter
    from huey.contrib.secure_convert import SecureConversionHuey

    huey = SecureConversionHuey()
    registry = ApprovalRegistry()
    convert = conversion_task(huey, registry, FlakyConverter(), retries=1)

    # Administrator approves exactly these parameters:
    options = {'format': 'pdf'}
    digest = authorization_digest(conversion_parameters('doc-a', options))
    token = registry.approve(digest, issued_by='admin')

    # Dispatch carries the attestation; a transient failure is retried
    # and the retry reuses the still-valid attestation automatically.
    result = dispatch_conversion(convert, token, 'doc-a', options)

    # A different file approved with the same token will not run; it is
    # recorded as pending approval and the result store explains why:
    other = dispatch_conversion(convert, token, 'doc-b', options)
    # ... after the consumer executes it:
    # explain_failure(huey, other.id)['source'] == 'approval'


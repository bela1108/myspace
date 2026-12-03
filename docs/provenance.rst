Tenant-scoped notification provenance
=====================================

Bleach cleans and linkifies HTML.  Some applications use the same
:class:`bleach.sanitizer.Cleaner` and template fragments for several
backends, while giving each backend its own link callback group.  The
:mod:`bleach.provenance` module adds the missing release boundary for this
case.

The design has four parts:

* A ``NotificationPipeline`` snapshots the cleaner configuration, callback
  groups, and template fragments it was created with.
* A ``NotificationBackend`` composes and approves notifications for one
  tenant, callback group, and template.
* An optional ``ReleaseCredential`` records and authenticates which cleaner,
  callback group, template fragment, and content digest produced an approval.
* A ``NotificationConsumer`` validates the approval's tenant and release scope
  before sending, including while sending asynchronously.


Shared configuration with separate callback groups
--------------------------------------------------

.. code-block:: python

    from bleach import NotificationPipeline, TemplateFragment
    from bleach.callbacks import nofollow, target_blank
    from bleach.sanitizer import Cleaner

    pipeline = NotificationPipeline(
        Cleaner(),
        cleaner_id="shared-cleaner-v1",
        callback_groups={
            "tenant-a": [nofollow],
            "tenant-b": [target_blank],
        },
        templates={
            "plain": TemplateFragment("plain", "<p>{{content}}</p>"),
        },
    )

    tenant_a = pipeline.backend(
        "tenant-a", callback_group="tenant-a", template="plain"
    )
    tenant_b = pipeline.backend(
        "tenant-b", callback_group="tenant-b", template="plain"
    )

Both backends use the same cleaner and template, but links composed by
``tenant_a`` get ``rel="nofollow"`` and links composed by ``tenant_b`` get
``target="_blank"``.  Callback lists are copied when the pipeline is created,
so later mutation of a caller-owned list cannot change a shared backend's
behavior.


Approval and provenance
-----------------------

.. code-block:: python

    notification = tenant_a.notify("See http://example.com")
    approval = tenant_a.approve(notification)

    credential = approval.credential
    print(credential.cleaner_id)
    print(credential.callback_group)
    print(credential.callback_names)
    print(credential.template_name)
    print(credential.content_digest)

The credential's HMAC covers every provenance field.  Consumers require a
credential by default; for trusted in-process callers, explicitly set
``require_credential=False``.  ``approve(..., issue_credential=False)`` then
omits the credential, while tenant and scope checks still apply to the
approval object.

The cleaner configuration is checked again at publish time.  If the shared
cleaner's tags, attributes, protocols, filters, or CSS sanitizer change after
approval, the consumer raises ``ConfigurationChanged`` instead of sending
content whose provenance no longer describes the active configuration.


Identical content, different tenants
------------------------------------

Content equality is not authorization.  Two tenants can legitimately compose
byte-for-byte identical notifications.  Their approval IDs, tenant IDs, and
backend scopes remain different.

.. code-block:: python

    import asyncio

    from bleach import CredentialError, TenantMismatch

    notification_a = tenant_a.notify("Weekly report is ready.")
    notification_b = tenant_b.notify("Weekly report is ready.")
    assert notification_a.content == notification_b.content

    approval_a = tenant_a.approve(notification_a)
    approval_b = tenant_b.approve(notification_b, issue_credential=False)
    consumer_b = tenant_b.consumer(require_credential=True)

    # The direct approval belongs to tenant-a, not tenant-b.
    try:
        asyncio.run(consumer_b.publish(approval_a))
    except TenantMismatch:
        pass

    # Reusing tenant-a's credential with tenant-b's identical content is also
    # rejected.  Content hashes match, but the credential's tenant binding does
    # not.
    try:
        asyncio.run(
            consumer_b.publish(
                approval_b,
                credential=approval_a.credential,
            )
        )
    except CredentialError:
        pass

``publish`` accepts an optional sync or async ``transport`` callable.  The
transport receives the frozen payload only after tenant, scope, signature, and
configuration checks have passed, so a queued send cannot be redirected to a
different tenant or use a configuration that changed after approval.

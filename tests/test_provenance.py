import asyncio
from dataclasses import replace

import pytest

from bleach import (
    ApprovedNotification,
    ConfigurationChanged,
    CredentialError,
    NotificationPipeline,
    TemplateFragment,
    TenantMismatch,
)
from bleach.callbacks import nofollow, target_blank
from bleach.sanitizer import Cleaner


def make_pipeline(cleaner=None, *, signing_key=b"test-release-key"):
    return NotificationPipeline(
        cleaner or Cleaner(),
        cleaner_id="shared-cleaner-v1",
        callback_groups={
            "tenant-a": [nofollow],
            "tenant-b": [target_blank],
        },
        templates={"plain": TemplateFragment("plain", "<p>{{content}}</p>")},
        signing_key=signing_key,
    )


def make_backends(pipeline):
    return (
        pipeline.backend("tenant-a", callback_group="tenant-a", template="plain"),
        pipeline.backend("tenant-b", callback_group="tenant-b", template="plain"),
    )


def test_backends_share_cleaner_but_use_their_own_callbacks():
    pipeline = make_pipeline()
    backend_a, backend_b = make_backends(pipeline)

    notification_a = backend_a.notify("See http://example.com")
    notification_b = backend_b.notify("See http://example.com")

    assert notification_a.cleaner_id == notification_b.cleaner_id
    assert notification_a.template_name == notification_b.template_name
    assert notification_a.callback_group == "tenant-a"
    assert notification_b.callback_group == "tenant-b"
    assert 'rel="nofollow"' in notification_a.content
    assert "target=" not in notification_a.content
    assert 'target="_blank"' in notification_b.content
    assert "nofollow" not in notification_b.content


def test_credential_records_cleaner_callbacks_template_and_content():
    pipeline = make_pipeline()
    backend_a, _ = make_backends(pipeline)
    notification = backend_a.notify("See http://example.com")
    approval = backend_a.approve(notification)
    credential = approval.credential

    assert credential.cleaner_id == "shared-cleaner-v1"
    assert credential.cleaner_digest == notification.cleaner_digest
    assert credential.callback_group == "tenant-a"
    assert credential.callbacks_digest == notification.callbacks_digest
    assert credential.callback_names == ("bleach.callbacks.nofollow",)
    assert credential.template_name == "plain"
    assert credential.template_digest == notification.template_digest
    assert credential.content_digest == notification.content_digest
    assert credential.provenance["signature"] == credential.signature

    payload = asyncio.run(backend_a.consumer(require_credential=True).publish(approval))
    assert payload["content"] == notification.content
    assert payload["provenance"]["credential"]["cleaner_id"] == "shared-cleaner-v1"


def test_identical_content_cannot_cross_tenant_boundary():
    pipeline = make_pipeline()
    backend_a, backend_b = make_backends(pipeline)

    notification_a = backend_a.notify("Weekly report is ready.")
    notification_b = backend_b.notify("Weekly report is ready.")
    assert notification_a.content == notification_b.content
    assert notification_a.content_digest == notification_b.content_digest

    approval_a = backend_a.approve(notification_a)
    approval_b = backend_b.approve(
        notification_b,
        issue_credential=False,
        approval_id=approval_a.approval_id,
    )
    consumer_b = backend_b.consumer(require_credential=True)

    with pytest.raises(TenantMismatch, match="cannot publish"):
        asyncio.run(consumer_b.publish(approval_a))

    with pytest.raises(CredentialError, match="tenant_id"):
        asyncio.run(consumer_b.publish(approval_b, credential=approval_a.credential))


def test_rewriting_credential_for_same_content_is_rejected():
    pipeline = make_pipeline()
    backend_a, backend_b = make_backends(pipeline)

    notification_a = backend_a.notify("Weekly report is ready.")
    notification_b = backend_b.notify("Weekly report is ready.")
    approval_a = backend_a.approve(notification_a)

    forged_credential = replace(
        approval_a.credential,
        tenant_id=notification_b.tenant_id,
        backend_id=notification_b.backend_id,
        callback_group=notification_b.callback_group,
        callbacks_digest=notification_b.callbacks_digest,
        callback_names=notification_b.callback_names,
        template_name=notification_b.template_name,
        template_digest=notification_b.template_digest,
        content_digest=notification_b.content_digest,
        config_digest=notification_b.config_digest,
    )
    forged_approval = ApprovedNotification(
        notification=notification_b,
        approval_id=approval_a.approval_id,
        credential=forged_credential,
    )

    with pytest.raises(CredentialError, match="signature"):
        asyncio.run(
            backend_b.consumer(require_credential=True).publish(forged_approval)
        )


def test_cleaner_mutation_invalidates_an_pending_approval():
    cleaner = Cleaner()
    pipeline = make_pipeline(cleaner)
    backend_a, _ = make_backends(pipeline)

    notification = backend_a.notify("Weekly report is ready.")
    approval = backend_a.approve(notification)

    cleaner.tags = frozenset({"p"})

    with pytest.raises(ConfigurationChanged, match="cleaner configuration changed"):
        asyncio.run(backend_a.consumer().publish(approval))


def test_callback_list_is_snapshotted_when_pipeline_is_created():
    callbacks = [nofollow]
    pipeline = NotificationPipeline(
        Cleaner(),
        cleaner_id="shared-cleaner-v1",
        callback_groups={"tenant-a": callbacks, "tenant-b": [target_blank]},
        templates={"plain": TemplateFragment("plain", "<p>{{content}}</p>")},
        signing_key=b"test-release-key",
    )
    backend_a, _ = make_backends(pipeline)

    callbacks.append(target_blank)
    notification = backend_a.notify("See http://example.com")

    assert 'rel="nofollow"' in notification.content
    assert "target=" not in notification.content


def test_credential_is_optional_for_trusted_in_process_consumers():
    pipeline = make_pipeline()
    backend_a, backend_b = make_backends(pipeline)
    notification = backend_a.notify("Weekly report is ready.")
    approval = backend_a.approve(notification, issue_credential=False)

    payload = asyncio.run(
        backend_a.consumer(require_credential=False).publish(approval)
    )
    assert payload["provenance"]["approval_id"] == approval.approval_id
    assert "credential" not in payload["provenance"]

    with pytest.raises(CredentialError, match="requires a release credential"):
        asyncio.run(backend_a.consumer(require_credential=True).publish(approval))

    with pytest.raises(TenantMismatch):
        asyncio.run(backend_b.consumer(require_credential=False).publish(approval))


def test_credential_can_cross_pipeline_boundary_when_issuer_and_key_match():
    def build_pipeline():
        return NotificationPipeline(
            Cleaner(),
            cleaner_id="shared-cleaner-v1",
            callback_groups={
                "tenant-a": [nofollow],
                "tenant-b": [target_blank],
            },
            templates={"plain": TemplateFragment("plain", "<p>{{content}}</p>")},
            signing_key=b"shared-production-key",
            issuer="production-release",
        )

    producer_pipeline = build_pipeline()
    consumer_pipeline = build_pipeline()
    producer = producer_pipeline.backend(
        "tenant-a", callback_group="tenant-a", template="plain"
    )
    consumer = consumer_pipeline.backend(
        "tenant-a", callback_group="tenant-a", template="plain"
    ).consumer()

    notification = producer.notify("Weekly report is ready.")
    approval = producer.approve(notification, approval_id="fixed-approval")

    payload = asyncio.run(consumer.publish(approval))
    assert payload["content"] == notification.content
    assert payload["provenance"]["credential"]["issuer"] == "production-release"


def test_async_transport_runs_only_after_authorization():
    pipeline = make_pipeline()
    backend_a, backend_b = make_backends(pipeline)
    sent = []

    async def transport(payload):
        sent.append(payload)

    notification = backend_a.notify("Weekly report is ready.")
    approval = backend_a.approve(notification)
    payload = asyncio.run(backend_a.consumer().publish(approval, transport=transport))

    assert sent == [payload]

    with pytest.raises(TenantMismatch):
        asyncio.run(backend_b.consumer().publish(approval, transport=transport))
    assert sent == [payload]

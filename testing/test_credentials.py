"""Tests for instance-scoped load credentials and field projection."""

from __future__ import annotations

import json

import pytest

from pluggy import CredentialLoadFailure
from pluggy import CredentialRegistry
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import LoadCredential
from pluggy import PlatformApproval
from pluggy import PluginManager


spec = HookspecMarker("credential_test")
impl = HookimplMarker("credential_test")


class ApprovalHooks:
    @spec
    def approve(self, document, recipient):
        raise NotImplementedError

    @spec
    def notify(self, recipients):
        raise NotImplementedError

    @spec
    def ping(self, value):
        raise NotImplementedError


class RecordingApprover:
    def __init__(self, label="recorder"):
        self.label = label
        self.recipients = []
        self.recipient_lists = []
        self.pings = []

    @impl
    def approve(self, document, recipient):
        self.recipients.append(recipient)
        return {"instance": self.label, "document": document}

    @impl
    def notify(self, recipients):
        self.recipient_lists.append(recipients)
        return {"notified": self.label}

    @impl
    def ping(self, value):
        self.pings.append(value)
        return value + 1


class OtherApprover:
    @impl
    def approve(self, document, recipient):
        return "other"


class FailedCandidate:
    def __init__(self):
        self.recipients = []

    @impl
    def approve(self, document, recipient):
        self.recipients.append(recipient)
        return "failed"

    def load_credential(self):
        raise RuntimeError("startup failed before credential was ready")


class RecoveredCandidate:
    def __init__(self):
        self.recipients = []

    @impl
    def approve(self, document, recipient):
        self.recipients.append(recipient)
        return "recovered"

    def load_credential(self):
        return LoadCredential(
            instance_id="recovered-1",
            business_name="approval",
            spec_version="1.0",
            platform_approved=True,
            approved_fields=frozenset({"recipient"}),
            signed_master=True,
        )


class ApprovedWrapper:
    def __init__(self):
        self.entered = []

    @impl(wrapper=True)
    def approve(self, document, recipient):
        self.entered.append(recipient)
        yield


class DeniedWrapper:
    def __init__(self):
        self.entered = []

    @impl(wrapper=True)
    def approve(self, document, recipient):
        self.entered.append(recipient)
        yield


def principal_credential(**overrides):
    values = {
        "instance_id": "principal-1",
        "business_name": "approval",
        "spec_version": "1.0",
        "platform_approved": True,
        "approved_fields": frozenset({"recipient"}),
        "signed_master": True,
        "signed_by": "signing-principal",
        "signature_id": "signed-master-1",
    }
    values.update(overrides)
    return LoadCredential(**values)


def duplicate_credential(**overrides):
    values = {
        "instance_id": "duplicate-1",
        "business_name": "approval",
        "spec_version": "1.0",
        "platform_approved": False,
        "approved_fields": frozenset(),
        "signed_master": False,
    }
    values.update(overrides)
    return LoadCredential(**values)


@pytest.fixture
def registry():
    return CredentialRegistry(required_spec_versions={"approve": "1.0"})


@pytest.fixture
def manager(registry):
    manager = PluginManager("credential_test", credential_registry=registry)
    manager.add_hookspecs(ApprovalHooks)
    return manager


def test_credential_separates_identity_version_and_platform_scope():
    approval = PlatformApproval(
        approved=True,
        fields={"recipient"},
        approval_id="platform-approval-1",
        issuer="platform",
    )
    credential = LoadCredential.from_platform_approval(
        "instance-1",
        "approval",
        "1.2",
        approval,
        signed_master=True,
        signed_by="principal",
    )

    assert credential.instance_id == "instance-1"
    assert credential.business_name == "approval"
    assert credential.spec_version == "1.2"
    assert credential.platform_approval.approved is True
    assert credential.platform_approval.allows_field("recipient")
    assert not credential.platform_approval.allows_field("document")
    assert credential.allows_field("recipient")
    assert credential.as_dict()["platform_approval"]["fields"] == ["recipient"]

    registry = CredentialRegistry()
    bound = registry.bind(
        "mapped-plugin",
        {
            "instance_id": "mapping-1",
            "business_name": "approval",
            "spec_version": "1.0",
            "platform_approval": {
                "approved": True,
                "approved_fields": ["recipient"],
            },
            "signed_master": True,
        },
    )
    assert bound.approved_fields == frozenset({"recipient"})
    assert registry.credential_for_plugin("mapped-plugin") is bound

    with pytest.raises(ValueError, match="instance_id"):
        LoadCredential("", "approval", "1.0")


def test_two_same_business_instances_only_signed_principal_gets_recipient(
    manager, registry
):
    principal = RecordingApprover("principal")
    duplicate = RecordingApprover("duplicate")

    manager.register(
        principal,
        name="approval-primary",
        credential=principal_credential(),
    )
    manager.register(
        duplicate,
        name="approval-copy",
        credential=duplicate_credential(),
    )

    results = manager.hook.approve(
        document="signed-main-contract",
        recipient="owner@example.com",
    )

    assert {"instance": "principal", "document": "signed-main-contract"} in results
    assert {"instance": "duplicate", "document": "signed-main-contract"} in results
    assert principal.recipients == ["owner@example.com"]
    assert duplicate.recipients == [None]
    assert "owner@example.com" not in repr(duplicate.recipients)

    assert manager.hook.ping(value=41) == [42, 42]
    assert principal.pings == [41]
    assert duplicate.pings == [41]

    decisions = {
        decision.plugin_name: decision
        for decision in registry.decisions
        if decision.hook_name == "approve"
    }
    assert decisions["approval-primary"].allowed is True
    assert decisions["approval-primary"].rule == "credential-approved-field"
    assert decisions["approval-primary"].granted_fields == frozenset({"recipient"})
    assert decisions["approval-copy"].allowed is False
    assert decisions["approval-copy"].rule == "platform-approval-missing"
    assert decisions["approval-copy"].denied_fields == frozenset({"recipient"})

    json.dumps(registry.audit_log.as_dicts())


def test_cached_caller_and_existing_subset_stay_consistent_after_disable(
    manager, registry
):
    other = OtherApprover()
    principal = RecordingApprover("principal")
    duplicate = RecordingApprover("duplicate")
    manager.register(other, name="other")
    manager.register(
        principal, name="approval-primary", credential=principal_credential()
    )
    manager.register(duplicate, name="approval-copy", credential=duplicate_credential())

    subset = manager.subset_hook_caller("approve", remove_plugins=[other])
    cached_caller = manager.hook.approve
    assert type(subset).__name__ == "_SubsetHookCaller"

    cached_caller(document="d1", recipient="alice@example.com")
    subset(document="d1", recipient="alice@example.com")
    assert principal.recipients == [
        "alice@example.com",
        "alice@example.com",
    ]
    assert duplicate.recipients == [None, None]

    disabled = manager.disable_credential(
        plugin=duplicate,
        reason="two instances claim one approved business name",
    )
    assert disabled.state == "disabled"

    cached_caller(document="d2", recipient="bob@example.com")
    subset(document="d2", recipient="bob@example.com")
    assert principal.recipients[-2:] == ["bob@example.com", "bob@example.com"]
    assert duplicate.recipients[-2:] == [None, None]

    disabled_decision = [
        decision
        for decision in registry.decisions
        if decision.plugin_name == "approval-copy"
        and decision.rule == "credential-disabled"
    ][-1]
    assert disabled_decision.allowed is False

    manager.unregister(duplicate)
    cached_caller(document="d3", recipient="carol@example.com")
    subset(document="d3", recipient="carol@example.com")

    assert principal.recipients[-2:] == [
        "carol@example.com",
        "carol@example.com",
    ]
    assert len(duplicate.recipients) == 4
    assert all(value is None for value in duplicate.recipients)


def test_disable_plugin_instance_removes_duplicate_from_cached_subset(manager):
    other = OtherApprover()
    duplicate = RecordingApprover("duplicate")
    manager.register(other, name="other")
    manager.register(
        duplicate,
        name="approval-copy",
        credential=duplicate_credential(),
    )
    subset = manager.subset_hook_caller("approve", remove_plugins=[other])

    subset(document="d1", recipient="copy@example.com")
    assert duplicate.recipients == [None]

    manager.disable_plugin_instance(
        duplicate,
        reason="violating duplicate business registration",
    )
    assert manager.get_plugin("approval-copy") is None

    subset(document="d2", recipient="copy-after-disable@example.com")
    assert duplicate.recipients == [None]


def test_failed_startup_candidate_never_receives_recipient(manager, registry):
    failed = FailedCandidate()
    recovered = RecoveredCandidate()
    manager.register(failed, name="failed-candidate")
    manager.register(recovered, name="recovered-candidate")

    failure = manager.load_credential("failed-candidate", on_error="record")
    assert isinstance(failure, CredentialLoadFailure)
    assert failure.error_type == "RuntimeError"
    assert "startup failed" in failure.message

    loaded = manager.load_credential(recovered)
    assert isinstance(loaded, LoadCredential)

    manager.hook.approve(document="d", recipient="secret-recipient@example.com")

    assert failed.recipients == [None]
    assert recovered.recipients == ["secret-recipient@example.com"]

    failed_decision = next(
        decision
        for decision in registry.decisions
        if decision.plugin_name == "failed-candidate"
    )
    assert failed_decision.rule == "credential-load-failed"
    assert failed_decision.denied_fields == frozenset({"recipient"})

    audit_json = json.dumps(registry.audit_log.as_dicts())
    assert "secret-recipient@example.com" not in audit_json


def test_spec_version_mismatch_withholds_recipient():
    registry = CredentialRegistry(required_spec_versions={"approve": "2.0"})
    manager = PluginManager("credential_test", credential_registry=registry)
    manager.add_hookspecs(ApprovalHooks)
    plugin = RecordingApprover()
    manager.register(
        plugin,
        name="versioned",
        credential=principal_credential(spec_version="1.0"),
    )

    manager.hook.approve(document="d", recipient="version@example.com")

    assert plugin.recipients == [None]
    assert registry.decisions[-1].rule == "spec-version-mismatch"


@pytest.mark.parametrize(
    ("credential", "rule"),
    [
        (
            principal_credential(
                instance_id="unsigned-1",
                platform_approved=True,
                approved_fields=frozenset({"recipient"}),
                signed_master=False,
            ),
            "signed-master-required",
        ),
        (
            principal_credential(
                instance_id="unscoped-1",
                platform_approved=True,
                approved_fields=frozenset({"document"}),
                signed_master=True,
            ),
            "platform-field-not-approved",
        ),
    ],
    ids=["missing-signature", "missing-field-scope"],
)
def test_approval_and_signature_scope_are_separate(credential, rule):
    registry = CredentialRegistry()
    manager = PluginManager("credential_test", credential_registry=registry)
    manager.add_hookspecs(ApprovalHooks)
    plugin = RecordingApprover()
    manager.register(plugin, name="scoped", credential=credential)

    manager.hook.approve(document="d", recipient="scope@example.com")

    assert plugin.recipients == [None]
    assert registry.decisions[-1].rule == rule


def test_recipient_list_field_uses_exact_platform_scope():
    registry = CredentialRegistry()
    manager = PluginManager("credential_test", credential_registry=registry)
    manager.add_hookspecs(ApprovalHooks)
    approved = RecordingApprover("approved-list")
    denied = RecordingApprover("denied-list")
    manager.register(
        approved,
        name="list-approved",
        credential=principal_credential(
            instance_id="list-approved-1",
            approved_fields=frozenset({"recipients"}),
        ),
    )
    manager.register(
        denied,
        name="list-denied",
        credential=duplicate_credential(instance_id="list-denied-1"),
    )

    manager.hook.notify(recipients=["a@example.com", "b@example.com"])

    assert approved.recipient_lists == [["a@example.com", "b@example.com"]]
    assert denied.recipient_lists == [None]


def test_wrapper_arguments_are_projected_before_wrapper_runs(manager):
    approved_wrapper = ApprovedWrapper()
    denied_wrapper = DeniedWrapper()
    manager.register(
        approved_wrapper,
        name="approved-wrapper",
        credential=principal_credential(instance_id="wrapper-approved-1"),
    )
    manager.register(
        denied_wrapper,
        name="denied-wrapper",
        credential=duplicate_credential(instance_id="wrapper-denied-1"),
    )

    manager.hook.approve(document="d", recipient="wrapper@example.com")

    assert approved_wrapper.entered == ["wrapper@example.com"]
    assert denied_wrapper.entered == [None]


def test_manager_without_credentials_preserves_original_behavior():
    manager = PluginManager("credential_test")
    manager.add_hookspecs(ApprovalHooks)
    plugin = RecordingApprover()
    manager.register(plugin, name="plain")

    assert manager.credentials.active is False
    manager.hook.approve(document="d", recipient="plain@example.com")
    assert plugin.recipients == ["plain@example.com"]


def test_duplicate_instance_identity_is_rejected():
    registry = CredentialRegistry()
    manager = PluginManager("credential_test", credential_registry=registry)
    manager.add_hookspecs(ApprovalHooks)
    first = RecordingApprover("first")
    second = RecordingApprover("second")
    credential = principal_credential()

    manager.register(first, name="identity-one", credential=credential)
    with pytest.raises(ValueError, match="unique"):
        manager.register(second, name="identity-two", credential=credential)

    assert manager.get_plugin("identity-two") is None


def test_credential_registry_can_disable_all_instances_for_business():
    registry = CredentialRegistry()
    first = principal_credential(instance_id="biz-1")
    second = duplicate_credential(instance_id="biz-2")
    registry.bind("plugin-one", first)
    registry.bind("plugin-two", second)

    disabled = registry.disable(business_name="approval", reason="audit hold")

    assert {credential.instance_id for credential in disabled} == {
        "biz-1",
        "biz-2",
    }
    assert all(credential.state == "disabled" for credential in disabled)

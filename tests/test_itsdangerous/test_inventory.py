import pytest
from itsdangerous.inventory import DeploymentConfig
from itsdangerous.inventory import inspect_offline
from itsdangerous.inventory import LocalSample
from itsdangerous.inventory import OfflineInventory
from itsdangerous.inventory import signature_matches
from itsdangerous.inventory import verify_sample
from itsdangerous.serializer import Serializer

SHARED_SECRET_KEY = "local-retirement-fixture-shared-key"
SHARED_SALT = "device-retirement"
CURRENT_SECRET_KEY = "local-current-fixture-key"


@pytest.fixture()
def deployments():
    """Three local deployments; A and B share signing material."""
    legacy_a = Serializer(
        SHARED_SECRET_KEY,
        salt=SHARED_SALT,
        issuer_instance="legacy-signer-a",
        custodian_role="device-custodian",
    )
    legacy_b = Serializer(
        SHARED_SECRET_KEY,
        salt=SHARED_SALT,
        issuer_instance="legacy-signer-a",
        custodian_role="device-custodian",
    )
    current_c = Serializer(
        CURRENT_SECRET_KEY,
        salt=SHARED_SALT,
        issuer_instance="current-signer-c",
        custodian_role="device-custodian",
    )

    return (
        DeploymentConfig("deployment-a", legacy_a, allow_retired_devices=True),
        DeploymentConfig("deployment-b", legacy_b, allow_retired_devices=False),
        DeploymentConfig("deployment-c", current_c, allow_retired_devices=False),
    )


@pytest.fixture()
def retired_sample(deployments):
    return LocalSample.from_serializer(
        deployments[0].serializer,
        {"device_id": "device-17", "kind": "legacy"},
        retired=True,
        device_id="device-17",
    )


def test_serializer_tags_inventory_metadata(deployments):
    serializer = deployments[0].serializer
    assert serializer.issuer_instance == "legacy-signer-a"
    assert serializer.custodian_role == "device-custodian"
    assert serializer.make_signer().issuer_instance == "legacy-signer-a"
    assert serializer.make_signer().custodian_role == "device-custodian"


def test_normal_serializer_is_unchanged(deployments):
    serializer = deployments[0].serializer
    value = {"device_id": "device-17"}
    assert serializer.loads(serializer.dumps(value)) == value


def test_report_separates_signature_and_policy(deployments, retired_sample):
    report = inspect_offline(retired_sample, deployments)

    assert report.signature_matches == ("deployment-a", "deployment-b")
    assert report.policy_accepted == ("deployment-a",)
    assert report.accepted_by == ("deployment-a",)

    findings = {item["deployment"]: item for item in report.to_dict()["findings"]}
    assert findings["deployment-a"]["signature_matches"] is True
    assert findings["deployment-a"]["policy_accepted"] is True
    assert findings["deployment-b"]["signature_matches"] is True
    assert findings["deployment-b"]["policy_accepted"] is False
    assert findings["deployment-c"]["signature_matches"] is False
    assert findings["deployment-c"]["policy_accepted"] is False


def test_verify_sample_returns_both_facts(deployments, retired_sample):
    deployment_b = deployments[1]
    finding = verify_sample(retired_sample, deployment_b)
    assert finding.signature_matches is True
    assert finding.policy_accepted is False
    assert finding.accepted is False


def test_signature_match_does_not_decode_payload(deployments, retired_sample):
    serializer = deployments[0].serializer
    signed = serializer.dumps({"device_id": "device-17"})
    payload, signature = signed.rsplit(".", 1)
    bad_payload = payload[:-1] + "{"
    sample = LocalSample(
        signed_value=f"{bad_payload}.{signature}",
        issuer_instance="legacy-signer-a",
        custodian_role="device-custodian",
        retired=True,
    )

    assert signature_matches(serializer, sample.signed_value) is False

    # A signature that matches the actual malformed payload is still a match,
    # even though the payload can no longer be deserialized.
    resign_serializer = deployments[1].serializer
    malformed = resign_serializer.make_signer().sign(bad_payload.encode())
    assert signature_matches(resign_serializer, malformed) is True


def test_local_sample_requires_inventory_tags():
    serializer = Serializer(SHARED_SECRET_KEY, salt=SHARED_SALT)

    with pytest.raises(ValueError, match="issuer_instance"):
        LocalSample.from_serializer(serializer, {"device_id": "device-17"})


def test_offline_inventory_class(deployments, retired_sample):
    inventory = OfflineInventory(deployments)
    report = inventory.inspect(retired_sample)
    assert report.to_dict()["findings"][1]["signature_matches"] is True
    assert inventory.report(retired_sample)["policy_accepted"] == ["deployment-a"]

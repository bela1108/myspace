import hashlib
import json
from types import SimpleNamespace

import pytest

from pycose.device_claims import (
    MAINTENANCE,
    OBSERVATION,
    DeviceClaimPolicy,
    DeviceClaimService,
    MaintenanceAuthorizationError,
    MaintenanceAction,
    SignerPolicy,
    normalize_role,
    verify_device_message,
)
from pycose.keys import EC2Key
from pycose.messages.signmessage import SignMessage
from pycose.messages.signer import CoseSignature

DEVICE_ID = "DEV-2026-018"
OBS_KID = b"observation-key"
MAINT_KID = b"maintenance-key"
ROGUE_KID = b"rogue-key"
OBS_AAD = b"observation-external-aad"
MAINT_AAD = b"maintenance-external-aad"


@pytest.fixture(scope="module")
def keys():
    obs_private = EC2Key.generate_key(crv="P_256", optional_params={"ALG": "ES256"})
    obs_private.kid = OBS_KID
    maint_private = EC2Key.generate_key(crv="P_256", optional_params={"ALG": "ES256"})
    maint_private.kid = MAINT_KID

    def public_key(private, kid):
        return EC2Key(
            crv=private.crv,
            x=private.x,
            y=private.y,
            optional_params={"ALG": "ES256", "KID": kid},
        )

    return SimpleNamespace(
        obs_private=obs_private,
        maint_private=maint_private,
        obs_public=public_key(obs_private, OBS_KID),
        maint_public=public_key(maint_private, MAINT_KID),
    )


def make_policy(keys, *, obs_roles=frozenset({OBSERVATION}), maint_roles=frozenset({MAINTENANCE})):
    return DeviceClaimPolicy([
        SignerPolicy(
            keys.obs_public,
            allowed_purposes=obs_roles,
            principal_id="observation-team",
            label="observation-publisher",
        ),
        SignerPolicy(
            keys.maint_public,
            allowed_purposes=maint_roles,
            principal_id="maintenance-publisher",
            label="maintenance-publisher",
        ),
    ])


def make_signer(
    private_key,
    kid,
    role,
    *,
    device_id=DEVICE_ID,
    aad=b"",
    route_hint=None,
    signer_id=None,
    include_protected_role=True,
    include_device_header=True,
):
    protected = {"ALG": "ES256"}
    if include_protected_role:
        protected["claim-purpose"] = role
    if include_device_header:
        protected["device-id"] = device_id
    if signer_id is not None:
        protected["signer-id"] = signer_id

    unprotected = {"KID": kid}
    if route_hint is not None:
        unprotected["route-hint"] = route_hint

    return CoseSignature(
        phdr=protected,
        uhdr=unprotected,
        external_aad=aad,
        key=private_key,
    )


def build_claim_message(signers, payload=None, *, outer_uhdr=None):
    if payload is None:
        payload = json.dumps({"device_id": DEVICE_ID, "readings": [1, 2, 3]}).encode("utf-8")
    message = SignMessage(
        phdr={"CONTENT_TYPE": "application/vnd.device-claims+json"},
        uhdr=outer_uhdr or {},
        payload=payload,
        signers=signers,
    )
    return message.encode(tag=True)


def test_normalize_role_accepts_canonical_aliases_and_chinese():
    assert normalize_role("Maintenance") == MAINTENANCE
    assert normalize_role("repair-package") == MAINTENANCE
    assert normalize_role("维修发布") == MAINTENANCE
    assert normalize_role("observation") == OBSERVATION
    assert normalize_role("观测包") == OBSERVATION
    assert normalize_role("unknown-role") is None
    assert normalize_role(None) is None


def test_mixed_cose_sign_matrix_identifies_each_signer_responsibility(keys):
    observation_signer = make_signer(
        keys.obs_private,
        OBS_KID,
        OBSERVATION,
        aad=OBS_AAD,
        route_hint=OBSERVATION,
        signer_id="observation-robot-1",
    )
    maintenance_signer = make_signer(
        keys.maint_private,
        MAINT_KID,
        MAINTENANCE,
        aad=MAINT_AAD,
        route_hint=MAINTENANCE,
        signer_id="maintenance-engineer-1",
    )
    payload = json.dumps(
        {"device_id": DEVICE_ID, "declarations": ["temperature", "firmware-update"]}
    ).encode("utf-8")
    encoded = build_claim_message(
        [observation_signer, maintenance_signer],
        payload,
        outer_uhdr={"route-hint": "device-bundle"},
    )

    report = verify_device_message(
        encoded,
        make_policy(keys),
        aad_by_signer={0: OBS_AAD, 1: MAINT_AAD},
    )

    assert len(report.message_sha256) == 64
    assert report.common_device_id == DEVICE_ID
    assert report.device_conflicts == []
    assert report.payload_sha256 == hashlib.sha256(payload).hexdigest()

    observation, maintenance = report.signers
    assert observation.index == 0
    assert observation.kid == OBS_KID.hex()
    assert observation.signature_valid is True
    assert observation.policy_matched is True
    assert observation.policy_allowed is True
    assert observation.authorized is True
    assert observation.assigned_role == OBSERVATION
    assert observation.route == OBSERVATION
    assert observation.responsibility == "observation-responsible-signer"
    assert observation.purpose_protected is True
    assert observation.purpose_source == "signer-protected-header:claim_purpose"
    assert observation.device_source == "signer-protected-header:device_id"
    assert observation.route_hint == OBSERVATION
    assert observation.hint_route == OBSERVATION
    assert observation.principal_id == "observation-team"
    assert observation.signer_id == "observation-robot-1"
    assert observation.external_aad_sha256 == hashlib.sha256(OBS_AAD).hexdigest()

    assert maintenance.index == 1
    assert maintenance.kid == MAINT_KID.hex()
    assert maintenance.signature_valid is True
    assert maintenance.authorized is True
    assert maintenance.assigned_role == MAINTENANCE
    assert maintenance.route == MAINTENANCE
    assert maintenance.responsibility == "maintenance-responsible-signer"
    assert maintenance.principal_id == "maintenance-publisher"
    assert maintenance.signer_id == "maintenance-engineer-1"

    assert [item.signer_ref for item in report.observation_signers] == [observation.signer_ref]
    assert [item.signer_ref for item in report.maintenance_signers] == [maintenance.signer_ref]

    matrix = report.responsibility_matrix()
    assert {row["signer_ref"]: row["assigned_role"] for row in matrix}[observation.signer_ref] == OBSERVATION
    assert {row["signer_ref"]: row["assigned_role"] for row in matrix}[maintenance.signer_ref] == MAINTENANCE

    serialized = report.to_dict()
    json.dumps(serialized, ensure_ascii=False)
    assert serialized["counts"] == {
        "signers": 2,
        "authorized": 2,
        "maintenance": 1,
        "observation": 1,
        "quarantined": 0,
    }

def test_observation_package_routes_only_to_observation_directory(keys, tmp_path):
    service = DeviceClaimService(
        make_policy(keys),
        directory=tmp_path,
        clock=lambda: "2026-12-07T00:00:00+08:00",
    )
    package = build_claim_message([
        make_signer(
            keys.obs_private,
            OBS_KID,
            OBSERVATION,
            aad=OBS_AAD,
            route_hint=OBSERVATION,
        )
    ])

    report = service.ingest(package, aad_by_signer={0: OBS_AAD})

    assert report.observation_authorized is True
    assert report.maintenance_authorized is False
    records = service.observation_records(DEVICE_ID)
    assert len(records) == 1
    record = records[0]
    assert record.destination == OBSERVATION
    assert record.role == OBSERVATION
    assert record.principal_id == "observation-team"
    assert record.signer_ref.endswith(f"/kid:{OBS_KID.hex()}")

    record_path = tmp_path / OBSERVATION / f"{record.record_id}.json"
    assert record_path.is_file()
    saved = json.loads(record_path.read_text(encoding="utf-8"))
    assert saved["kid"] == OBS_KID.hex()
    assert saved["device_id"] == DEVICE_ID

    assert service.has_maintenance_authorization(DEVICE_ID) is False
    with pytest.raises(MaintenanceAuthorizationError, match="observation claims"):
        service.publish_maintenance_action(DEVICE_ID, "replace-controller")
    assert service.maintenance_actions(DEVICE_ID) == []


def test_independent_maintenance_claim_unlocks_action_and_preserves_observation(keys, tmp_path):
    service = DeviceClaimService(
        make_policy(keys),
        directory=tmp_path,
        clock=lambda: "2026-12-07T00:00:00+08:00",
    )
    observation_package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, OBSERVATION, aad=OBS_AAD, route_hint=OBSERVATION)
    ])
    observation_report = service.ingest(observation_package, aad_by_signer={0: OBS_AAD})
    assert observation_report.observation_authorized is True
    observation_record = service.observation_records(DEVICE_ID)[0]

    maintenance_payload = json.dumps(
        {"device_id": DEVICE_ID, "maintenance": "firmware-update", "ticket": "MT-018"}
    ).encode("utf-8")
    maintenance_package = build_claim_message(
        [
            make_signer(
                keys.maint_private,
                MAINT_KID,
                MAINTENANCE,
                aad=MAINT_AAD,
                route_hint=MAINTENANCE,
                signer_id="maintenance-engineer-1",
            )
        ],
        payload=maintenance_payload,
    )
    maintenance_report = service.ingest(maintenance_package, aad_by_signer={0: MAINT_AAD})

    assert maintenance_report.maintenance_authorized is True
    assert maintenance_report.observation_authorized is False

    observation_records = service.observation_records(DEVICE_ID)
    maintenance_records = service.maintenance_claims(DEVICE_ID)
    assert len(observation_records) == 1
    assert observation_records[0].record_id == observation_record.record_id
    assert observation_records[0].payload["device_id"] == DEVICE_ID
    assert len(maintenance_records) == 1
    maintenance_record = maintenance_records[0]
    assert maintenance_record.payload["ticket"] == "MT-018"

    action = service.publish_maintenance_action(
        DEVICE_ID,
        "publish-firmware-3.2",
        action_id="action-018",
        issued_at="2026-12-07T00:05:00+08:00",
        details={"ticket": "MT-018", "firmware": "3.2.0"},
    )

    assert isinstance(action, MaintenanceAction)
    assert action.action_id == "action-018"
    assert action.device_id == DEVICE_ID
    assert action.action == "publish-firmware-3.2"
    assert action.authorized_by == [maintenance_record.signer_ref]
    assert action.claim_record_ids == [maintenance_record.record_id]
    assert action.details["firmware"] == "3.2.0"

    action_log = tmp_path / "maintenance-actions.jsonl"
    action_lines = [json.loads(line) for line in action_log.read_text(encoding="utf-8").splitlines()]
    assert action_lines[0]["action_id"] == "action-018"
    assert (tmp_path / OBSERVATION / f"{observation_record.record_id}.json").is_file()

    snapshot = service.snapshot()
    assert snapshot["observation_devices"][DEVICE_ID] == 1
    assert snapshot["maintenance_devices"][DEVICE_ID] == 1
    assert snapshot["actions"][DEVICE_ID][0]["action_id"] == "action-018"


def test_maintenance_publisher_key_only_accepts_maintenance_package(keys, tmp_path):
    service = DeviceClaimService(make_policy(keys), directory=tmp_path)
    misuse_package = build_claim_message([
        make_signer(
            keys.maint_private,
            MAINT_KID,
            OBSERVATION,
            aad=OBS_AAD,
            route_hint=OBSERVATION,
        )
    ])
    report = service.ingest(misuse_package, aad_by_signer={0: OBS_AAD})
    signer = report.signers[0]

    assert signer.signature_valid is True
    assert signer.policy_matched is True
    assert signer.policy_allowed is False
    assert signer.authorized is False
    assert signer.route == "quarantine"
    assert signer.responsibility == f"policy-rejected:{OBSERVATION}"
    assert "SIGNATURE_VERIFIED" in signer.reason_codes
    assert "POLICY_PURPOSE_DENIED" in signer.reason_codes
    assert service.observation_records(DEVICE_ID) == []
    assert len(service.directory.quarantine) == 1
    assert list((tmp_path / "quarantine").glob("*.json"))

    valid_maintenance = build_claim_message([
        make_signer(keys.maint_private, MAINT_KID, MAINTENANCE, aad=MAINT_AAD)
    ])
    service.ingest(valid_maintenance, aad_by_signer={0: MAINT_AAD})
    assert service.has_maintenance_authorization(DEVICE_ID) is True
    action = service.publish_maintenance_action(DEVICE_ID, "repair")
    assert action.authorized_by


def test_observation_key_cannot_publish_maintenance_action(keys):
    service = DeviceClaimService(make_policy(keys))
    package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, MAINTENANCE, aad=MAINT_AAD)
    ])
    report = service.ingest(package, aad_by_signer={0: MAINT_AAD})
    signer = report.signers[0]

    assert signer.signature_valid is True
    assert signer.authorized is False
    assert "POLICY_PURPOSE_DENIED" in signer.reason_codes
    assert service.maintenance_claims(DEVICE_ID) == []
    with pytest.raises(MaintenanceAuthorizationError):
        service.publish_maintenance_action(DEVICE_ID, "repair")


def test_wrong_or_missing_external_aad_fails_verification(keys):
    package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, OBSERVATION, aad=OBS_AAD)
    ])

    wrong_aad = verify_device_message(
        package, make_policy(keys), aad_by_signer={0: b"different-external-aad"}
    ).signers[0]
    assert wrong_aad.signature_valid is False
    assert wrong_aad.authorized is False
    assert wrong_aad.route == "quarantine"
    assert "SIGNATURE_INVALID" in wrong_aad.reason_codes

    missing_aad = verify_device_message(package, make_policy(keys)).signers[0]
    assert missing_aad.signature_valid is False
    assert missing_aad.authorized is False

    service = DeviceClaimService(make_policy(keys))
    report = service.ingest(package, aad_by_signer={0: b"wrong"})
    assert report.signers[0].signature_valid is False
    assert service.observation_records(DEVICE_ID) == []
    assert len(service.directory.quarantine) == 1


def test_unprotected_route_hint_does_not_override_protected_purpose(keys):
    package = build_claim_message([
        make_signer(
            keys.obs_private,
            OBS_KID,
            OBSERVATION,
            aad=OBS_AAD,
            route_hint=MAINTENANCE,
        )
    ])
    report = verify_device_message(
        package, make_policy(keys), aad_by_signer={0: OBS_AAD}
    )
    signer = report.signers[0]

    assert signer.route_hint == MAINTENANCE
    assert signer.hint_route == MAINTENANCE
    assert signer.purpose_value == OBSERVATION
    assert signer.assigned_role == OBSERVATION
    assert signer.authorized is True
    assert signer.route == OBSERVATION
    assert "ROUTE_HINT_MISMATCH" in signer.reason_codes

    service = DeviceClaimService(make_policy(keys))
    service.ingest(package, aad_by_signer={0: OBS_AAD})
    assert len(service.observation_records(DEVICE_ID)) == 1
    assert service.maintenance_claims(DEVICE_ID) == []

def test_signed_payload_device_id_is_used_when_header_omits_it(keys):
    payload = json.dumps({"device_id": DEVICE_ID, "temperature": 21.5}).encode("utf-8")
    package = build_claim_message(
        [make_signer(keys.obs_private, OBS_KID, OBSERVATION, aad=OBS_AAD, include_device_header=False)],
        payload=payload,
    )
    report = verify_device_message(package, make_policy(keys), aad_by_signer={0: OBS_AAD})
    signer = report.signers[0]

    assert signer.device_id == DEVICE_ID
    assert signer.device_source == "signed-payload"
    assert signer.authorized is True
    assert report.common_device_id == DEVICE_ID


def test_different_device_numbers_are_not_collapsed_into_one_gate(keys):
    observation_device = "DEV-A"
    maintenance_device = "DEV-B"
    package = build_claim_message([
        make_signer(
            keys.obs_private, OBS_KID, OBSERVATION,
            device_id=observation_device, aad=OBS_AAD,
        ),
        make_signer(
            keys.maint_private, MAINT_KID, MAINTENANCE,
            device_id=maintenance_device, aad=MAINT_AAD,
        ),
    ])
    service = DeviceClaimService(make_policy(keys))
    report = service.ingest(package, aad_by_signer={0: OBS_AAD, 1: MAINT_AAD})

    assert report.common_device_id is None
    assert report.device_conflicts == ["DEV-A", "DEV-B"]
    assert len(service.observation_records("DEV-A")) == 1
    assert len(service.maintenance_claims("DEV-B")) == 1
    assert service.has_maintenance_authorization("DEV-A") is False
    assert service.has_maintenance_authorization("DEV-B") is True

    with pytest.raises(MaintenanceAuthorizationError):
        service.publish_maintenance_action("DEV-A", "repair")
    action = service.publish_maintenance_action("DEV-B", "repair")
    assert action.device_id == "DEV-B"


def test_policy_device_scope_denies_signer_for_other_device(keys):
    policy = DeviceClaimPolicy([
        SignerPolicy(
            keys.obs_public,
            allowed_purposes=frozenset({OBSERVATION}),
            device_ids=frozenset({DEVICE_ID}),
        )
    ])
    package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, OBSERVATION, device_id="OTHER-DEVICE", aad=OBS_AAD)
    ])
    report = verify_device_message(package, policy, aad_by_signer={0: OBS_AAD})
    signer = report.signers[0]

    assert signer.signature_valid is True
    assert signer.authorized is False
    assert "POLICY_DEVICE_SCOPE_DENIED" in signer.reason_codes
    assert signer.route == "quarantine"


def test_unknown_kid_is_rejected_without_routing(keys):
    rogue_private = EC2Key.generate_key(crv="P_256", optional_params={"ALG": "ES256"})
    rogue_private.kid = ROGUE_KID
    rogue_aad = b"rogue-aad"
    package = build_claim_message([
        make_signer(rogue_private, ROGUE_KID, OBSERVATION, aad=rogue_aad)
    ])
    service = DeviceClaimService(make_policy(keys))
    report = service.ingest(package, aad_by_signer={0: rogue_aad})
    signer = report.signers[0]

    assert signer.policy_matched is False
    assert signer.authorized is False
    assert signer.route == "quarantine"
    assert "POLICY_KID_UNKNOWN" in signer.reason_codes
    assert service.observation_records(DEVICE_ID) == []
    assert len(service.directory.quarantine) == 1


def test_repeated_ingest_is_deduplicated_by_deterministic_record_id(keys, tmp_path):
    service = DeviceClaimService(make_policy(keys), directory=tmp_path)
    package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, OBSERVATION, aad=OBS_AAD)
    ])
    first = service.ingest(package, aad_by_signer={0: OBS_AAD})
    second = service.ingest(package, aad_by_signer={0: OBS_AAD})

    assert len(service.reports) == 2
    assert first.signers[0].kid == second.signers[0].kid
    records = service.observation_records(DEVICE_ID)
    assert len(records) == 1
    assert list((tmp_path / OBSERVATION).glob("*.json")) == [
        tmp_path / OBSERVATION / f"{records[0].record_id}.json"
    ]


def test_report_is_json_serializable_for_audit_export(keys):
    package = build_claim_message([
        make_signer(keys.obs_private, OBS_KID, OBSERVATION, aad=OBS_AAD, route_hint=OBSERVATION)
    ])
    report = verify_device_message(package, make_policy(keys), aad_by_signer={0: OBS_AAD})
    exported = json.dumps(report.to_dict(), ensure_ascii=False, sort_keys=True)
    decoded = json.loads(exported)
    assert decoded["schema"] == "pycose-device-claims/1"
    assert decoded["responsibility_matrix"][0]["assigned_role"] == OBSERVATION

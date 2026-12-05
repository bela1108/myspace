import json

import pytest

from pycose.algorithms import Es256
from pycose.headers import Algorithm, KID
from pycose.keys import EC2Key
from pycose.keys.curves import P256
from pycose.keys.keyops import SignOp, VerifyOp
from pycose.messages import Sign1Message, SignMessage
from pycose.messages.signer import CoseSignature
from pycose.triage import IntakeRepository as TriageRepositoryAlias
from pycose.intake import (
    AAD_SOURCE_CALLER,
    AAD_SOURCE_EXPLICIT_EMPTY,
    AAD_VERSION_CURRENT,
    AAD_VERSION_LEGACY,
    LANE_FORMAL,
    LANE_LEGACY_READONLY,
    LANE_REJECTED,
    REASON_ALGORITHM_BINDING_MISMATCH,
    REASON_KEY_NOT_FOUND,
    REASON_KEY_USAGE_NOT_DECLARED,
    REASON_KEY_USAGE_NOT_PERMITTED,
    REASON_LEGACY_ROUTED_READONLY,
    REASON_MALFORMED,
    REASON_SIGNATURE_INVALID,
    SOURCE_LEGACY,
    SOURCE_STANDARD,
    STRATEGY_GUIDE,
    AadProvenance,
    IntakeKeyDirectory,
    IntakePolicy,
    IntakeRepository,
    KeyDirectoryEntry,
    PublishContractError,
    StandardPublisher,
    historical_verify,
    profile_key_usage,
    triage_record,
)


def make_ec2_key(*, ops=(SignOp, VerifyOp), alg=Es256, kid=b"kid-std"):
    key = EC2Key.generate_key(crv=P256)
    if ops is not None:
        key.key_ops = list(ops)
    if alg is not None:
        key.alg = alg
    if kid is not None:
        key.kid = kid
    return key


def sign_sign1(key, payload=b"archive payload", *, aad=b"", kid=None, alg=Es256, phdr=None):
    uhdr = {KID: kid} if kid is not None else {}
    protected = {Algorithm: alg}
    if phdr:
        protected.update(phdr)
    message = Sign1Message(
        phdr=protected,
        uhdr=uhdr,
        payload=payload,
        external_aad=aad,
        key=key,
    )
    return message.encode()


def current_aad(aad):
    return AadProvenance.for_aad(aad, version=AAD_VERSION_CURRENT, source=AAD_SOURCE_CALLER)


@pytest.fixture
def std_key():
    return make_ec2_key()


@pytest.fixture
def bare_key():
    return make_ec2_key(ops=None, alg=None, kid=None)


def test_profile_records_usage_and_algorithm_binding(std_key, bare_key):
    profile = profile_key_usage(std_key, required_op=VerifyOp, header_alg=Es256)
    assert profile.required_op == "VERIFY"
    assert "SIGN" in profile.declared_ops and "VERIFY" in profile.declared_ops
    assert profile.usage_declared is True and profile.usage_satisfied is True
    assert profile.header_alg == "ES256" and profile.key_alg == "ES256"
    assert profile.alg_match is True and profile.binding_errors == []
    assert profile.fingerprint and profile.fingerprint.startswith("fp-")
    assert profile.fingerprint == profile_key_usage(std_key, header_alg=Es256).fingerprint

    bare = profile_key_usage(bare_key, required_op=VerifyOp, header_alg=Es256)
    assert bare.usage_declared is False and bare.usage_satisfied is False
    assert REASON_KEY_USAGE_NOT_DECLARED in bare.binding_errors
    assert bare.key_alg is None and bare.alg_match is None


def test_standard_envelope_enters_formal_catalog(std_key):
    aad = b"current-binding-context"
    raw = sign_sign1(std_key, b"standard record", aad=aad, kid=b"kid-std")
    repo = IntakeRepository()
    decision = repo.ingest(raw, key=std_key, external_aad=aad, aad_provenance=current_aad(aad))

    assert decision.lane == LANE_FORMAL
    assert decision.accepted is True and decision.formal_eligible is True
    assert decision.source_class == SOURCE_STANDARD
    assert decision.byte_integrity is True and decision.verifiable is True
    assert decision.message_type == "Sign1Message" and decision.cbor_tag == 18
    assert decision.reasons == ["ok"]
    assert decision.aad.version == AAD_VERSION_CURRENT
    assert decision.aad.source == AAD_SOURCE_CALLER and decision.aad.length == len(aad)
    assert decision.aad.digest == __import__("hashlib").sha256(aad).hexdigest()
    assert decision.key_usage.usage_satisfied is True
    assert decision.key_usage.required_op == "VERIFY"

    assert repo.counts() == {LANE_FORMAL: 1, LANE_LEGACY_READONLY: 0, LANE_REJECTED: 0, "total": 1}
    assert len(repo.formal_catalog) == 1 and repo.legacy_archive == [] and repo.rejected == []
    assert repo.get(decision.record_id) is decision
    assert repo.read_envelope(decision.record_id) == raw
    payload = json.loads(repo.to_json())
    assert payload["policy"] == "strict-catalog" and payload["counts"]["formal_catalog"] == 1
    assert json.loads(decision.to_json())["lane"] == LANE_FORMAL


def test_explicit_empty_aad_with_current_provenance_is_standard(std_key):
    raw = sign_sign1(std_key, b"no external data")
    provenance = AadProvenance.for_aad(b"", version=AAD_VERSION_CURRENT, source=AAD_SOURCE_EXPLICIT_EMPTY)
    decision = IntakeRepository().ingest(raw, key=std_key, aad_provenance=provenance)
    assert decision.lane == LANE_FORMAL and decision.accepted is True
    assert decision.aad.length == 0 and decision.aad.source == AAD_SOURCE_EXPLICIT_EMPTY


def test_legacy_context_free_record_verifies_but_stays_readonly(bare_key):
    raw = sign_sign1(bare_key, b"old archive bytes", kid=b"legacy-kid")
    repo = IntakeRepository()
    decision = repo.ingest(raw, key=bare_key)

    assert decision.lane == LANE_LEGACY_READONLY
    assert decision.accepted is False and decision.formal_eligible is False
    assert decision.source_class == SOURCE_LEGACY
    assert decision.byte_integrity is True
    assert REASON_KEY_USAGE_NOT_DECLARED in decision.reasons
    assert "aad_provenance_legacy" in decision.reasons
    assert REASON_LEGACY_ROUTED_READONLY in decision.reasons
    assert decision.aad.version == AAD_VERSION_LEGACY
    assert decision.aad.source == "legacy-default-empty"
    assert decision.key_usage.usage_declared is False

    assert repo.counts()[LANE_FORMAL] == 0
    assert len(repo.legacy_archive) == 1
    entry = repo.legacy_archive[0]
    assert entry["lane"] == LANE_LEGACY_READONLY and entry["byte_integrity"] is True
    assert repo.read_envelope(decision.record_id) == raw


def test_historical_verify_is_stateless_and_distinguishes_sources(bare_key, std_key):
    legacy_raw = sign_sign1(bare_key, b"ancient record", kid=b"old")
    legacy = historical_verify(legacy_raw, key=bare_key)
    assert legacy.lane == LANE_LEGACY_READONLY
    assert legacy.source_class == SOURCE_LEGACY and legacy.byte_integrity is True

    aad = b"modern-aad"
    standard_raw = sign_sign1(std_key, b"modern record", aad=aad, kid=b"kid-std")
    standard = historical_verify(
        standard_raw, key=std_key, external_aad=aad, aad_provenance=current_aad(aad)
    )
    assert standard.lane == LANE_LEGACY_READONLY  # read-only mode never writes the formal lane
    assert standard.source_class == SOURCE_STANDARD
    assert standard.formal_eligible is True and standard.byte_integrity is True


def test_tampered_legacy_bytes_lose_integrity(bare_key):
    raw = bytearray(sign_sign1(bare_key, b"legacy payload", kid=b"legacy-kid"))
    raw[-1] ^= 0xFF  # flip a byte inside the trailing signature bstr
    decision = IntakeRepository().ingest(bytes(raw), key=bare_key)
    assert decision.lane == LANE_REJECTED
    assert decision.byte_integrity is False
    assert REASON_SIGNATURE_INVALID in decision.reasons


def test_wrong_aad_fails_verification(std_key):
    raw = sign_sign1(std_key, b"aad protected", aad=b"real-aad", kid=b"kid-std")
    repo = IntakeRepository()
    bad = repo.ingest(raw, key=std_key, external_aad=b"wrong-aad", aad_provenance=current_aad(b"wrong-aad"))
    assert bad.lane == LANE_REJECTED and bad.byte_integrity is False
    assert REASON_SIGNATURE_INVALID in bad.reasons

    good = repo.ingest(raw, key=std_key, external_aad=b"real-aad", aad_provenance=current_aad(b"real-aad"))
    assert good.lane == LANE_FORMAL and good.accepted is True


def test_sign_only_key_used_for_verify_is_binding_failure():
    sign_only = make_ec2_key(ops=[SignOp], alg=Es256, kid=b"sign-only")
    raw = sign_sign1(sign_only, b"misused key", kid=b"sign-only")
    decision = IntakeRepository().ingest(raw, key=sign_only)
    assert decision.lane == LANE_REJECTED
    assert REASON_KEY_USAGE_NOT_PERMITTED in decision.reasons
    assert decision.key_usage.usage_satisfied is False


def test_algorithm_binding_mismatch_is_rejected(std_key):
    raw = sign_sign1(std_key, b"alg binding", kid=b"kid-std")
    mismatched = make_ec2_key(ops=(SignOp, VerifyOp), alg=__import__("pycose.algorithms", fromlist=["Es384"]).Es384)
    decision = IntakeRepository().ingest(raw, key=mismatched)
    assert decision.lane == LANE_REJECTED
    assert REASON_ALGORITHM_BINDING_MISMATCH in decision.reasons


def test_malformed_and_missing_key_are_rejected(std_key):
    repo = IntakeRepository()
    bad = repo.ingest(b"this is not a cose message", key=std_key)
    assert bad.lane == LANE_REJECTED and REASON_MALFORMED in bad.reasons
    assert bad.byte_integrity is None

    raw = sign_sign1(std_key, b"no key supplied", kid=b"kid-std")
    no_key = triage_record(raw)
    assert no_key.lane == LANE_REJECTED and REASON_KEY_NOT_FOUND in no_key.reasons
    assert len(repo.rejected) == 1


def test_key_directory_resolves_kid():
    key = make_ec2_key(kid=b"dir-kid")
    raw = sign_sign1(key, b"directory record", kid=b"dir-kid")
    directory = IntakeKeyDirectory([KeyDirectoryEntry(kid=b"dir-kid", key=key, label="gw-1")])
    provenance = AadProvenance.for_aad(
        b"", version=AAD_VERSION_CURRENT, source=AAD_SOURCE_EXPLICIT_EMPTY
    )
    decision = IntakeRepository(directory=directory).ingest(raw, aad_provenance=provenance)
    assert decision.lane == LANE_FORMAL and decision.accepted is True
    assert decision.signer_reports[0]["kid_hex"] == key.kid.hex()


def test_policy_presets():
    strict = IntakePolicy.strict_catalog()
    assert strict.name == "strict-catalog" and strict.require_explicit_key_ops is True
    historical = IntakePolicy.historical_readonly()
    assert historical.name == "historical-readonly" and historical.require_current_aad is False
    assert historical.require_explicit_key_ops is False
    assert IntakePolicy.auto().name == "auto-triage"


def test_publisher_round_trip_into_formal_catalog(std_key):
    published = StandardPublisher(std_key).publish(
        b"live publication", algorithm=Es256, external_aad=b"live-aad"
    )
    assert published.record_id.startswith("PUB-")
    assert published.envelope[0] == 0xD2  # CBOR tag 18 head
    assert published.aad.version == AAD_VERSION_CURRENT
    assert published.aad.source == AAD_SOURCE_CALLER
    assert published.aad.length == len(b"live-aad")
    assert "SIGN" in published.key_usage.declared_ops
    serialized = published.to_dict()
    assert serialized["envelope_hex"] == published.envelope.hex()
    assert serialized["aad"]["digest"]

    repo = IntakeRepository()
    decision = repo.ingest(
        published.envelope,
        key=std_key,
        external_aad=b"live-aad",
        aad_provenance=published.aad,
    )
    assert decision.lane == LANE_FORMAL and decision.accepted is True


def test_publisher_rejects_keys_and_missing_contract():
    bare = make_ec2_key(ops=None, alg=None, kid=None)
    with pytest.raises(PublishContractError) as exc_info:
        StandardPublisher(bare)
    assert exc_info.value.code == "publish_key_usage_not_declared"

    verify_only = make_ec2_key(ops=[VerifyOp], alg=Es256)
    with pytest.raises(PublishContractError) as exc_info:
        StandardPublisher(verify_only)
    assert exc_info.value.code == "publish_sign_usage_not_permitted"

    with pytest.raises(PublishContractError) as exc_info:
        StandardPublisher(object())
    assert exc_info.value.code == "publish_key_invalid"

    signing_no_alg = make_ec2_key(ops=[SignOp, VerifyOp], alg=None)
    publisher = StandardPublisher(signing_no_alg)
    with pytest.raises(PublishContractError) as exc_info:
        publisher.publish(b"x")
    assert exc_info.value.code == "publish_algorithm_required"

    with pytest.raises(PublishContractError) as exc_info:
        publisher.publish("not-bytes", algorithm=Es256)
    assert exc_info.value.code == "payload_bytes_required"

    with pytest.raises(PublishContractError) as exc_info:
        StandardPublisher(make_ec2_key()).publish(
            b"x", algorithm=__import__("pycose.algorithms", fromlist=["Es384"]).Es384
        )
    assert exc_info.value.code == REASON_ALGORITHM_BINDING_MISMATCH


def test_published_empty_aad_envelope_is_standard(std_key):
    published = StandardPublisher(std_key).publish(b"no external data")
    decision = IntakeRepository().ingest(published.envelope, key=std_key, aad_provenance=published.aad)
    assert decision.lane == LANE_FORMAL and decision.accepted is True
    assert published.aad.length == 0 and published.aad.version == AAD_VERSION_CURRENT


def test_triage_alias_module_matches_intake():
    import pycose.triage as triage_module

    assert triage_module.triage is triage_record
    assert TriageRepositoryAlias is IntakeRepository
    assert triage_module.historical_verify is historical_verify


def test_strategy_guide_documents_three_lanes():
    lanes = {row["lane"] for row in STRATEGY_GUIDE}
    assert lanes == {LANE_FORMAL, LANE_LEGACY_READONLY, LANE_REJECTED}
    for row in STRATEGY_GUIDE:
        assert row["when"] and row["action"] and row["result"]


def test_original_sign1_construction_and_verification_still_work(bare_key):
    message = Sign1Message(phdr={Algorithm: Es256}, payload=b"compat flow", key=bare_key)
    raw = message.encode()
    decoded = Sign1Message.decode(raw)
    decoded.key = bare_key
    assert decoded.verify_signature() is True


def test_multi_signer_sign_envelope_routed_formal_with_directory():
    key_one = make_ec2_key(kid=b"k1")
    key_two = make_ec2_key(kid=b"k2")
    signer_one = CoseSignature(phdr={Algorithm: Es256, KID: b"k1"}, key=key_one)
    signer_two = CoseSignature(phdr={Algorithm: Es256, KID: b"k2"}, key=key_two)
    message = SignMessage(
        phdr={}, uhdr={}, payload=b"two-signer payload", signers=[signer_one, signer_two]
    )
    raw = message.encode()

    directory = IntakeKeyDirectory()
    directory.register(b"k1", key_one)
    directory.register(b"k2", key_two)
    provenance = AadProvenance.for_aad(
        b"", version=AAD_VERSION_CURRENT, source=AAD_SOURCE_EXPLICIT_EMPTY
    )
    decision = IntakeRepository(directory=directory).ingest(raw, aad_provenance=provenance)

    assert decision.message_type == "SignMessage" and decision.cbor_tag == 98
    assert len(decision.signer_reports) == 2
    assert all(report["verified"] for report in decision.signer_reports)
    assert decision.lane == LANE_FORMAL and decision.accepted is True


def test_triage_record_auto_policy_routes_both_lanes(std_key, bare_key):
    aad = b"auto-context"
    standard_raw = sign_sign1(std_key, b"auto standard", aad=aad, kid=b"kid-std")
    standard = triage_record(
        standard_raw, key=std_key, external_aad=aad, aad_provenance=current_aad(aad)
    )
    assert standard.lane == LANE_FORMAL and standard.accepted is True

    legacy_raw = sign_sign1(bare_key, b"auto legacy", kid=b"old")
    legacy = triage_record(legacy_raw, key=bare_key)
    assert legacy.lane == LANE_LEGACY_READONLY
    assert legacy.source_class == SOURCE_LEGACY and legacy.byte_integrity is True


def test_legacy_default_aad_provenance():
    provenance = AadProvenance.legacy_default()
    import hashlib

    assert provenance.version == AAD_VERSION_LEGACY
    assert provenance.source == "legacy-default-empty"
    assert provenance.length == 0
    assert provenance.digest == hashlib.sha256(b"").hexdigest()

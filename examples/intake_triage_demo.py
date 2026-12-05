"""Demonstrate the pycose intake triage strategy end to end.

Run from a checkout:

    .venv/bin/python examples/intake_triage_demo.py
    .venv/bin/python examples/intake_triage_demo.py --json

The script generates local P-256 keys and synthetic COSE_Sign1 envelopes,
then routes them through IntakeRepository: a standard bound envelope enters
the formal catalog, a context-free legacy record is verified but kept in the
read-only legacy archive, a tampered record is rejected, and a fresh envelope
from StandardPublisher is admitted by the strict repository.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pycose.algorithms import Es256  # noqa: E402
from pycose.headers import Algorithm, KID  # noqa: E402
from pycose.intake import (  # noqa: E402
    AAD_SOURCE_CALLER,
    AAD_VERSION_CURRENT,
    LANE_FORMAL,
    LANE_LEGACY_READONLY,
    LANE_REJECTED,
    STRATEGY_GUIDE,
    AadProvenance,
    IntakeRepository,
    PublishContractError,
    StandardPublisher,
    historical_verify,
)
from pycose.keys import EC2Key  # noqa: E402
from pycose.keys.curves import P256  # noqa: E402
from pycose.keys.keyops import SignOp, VerifyOp  # noqa: E402
from pycose.messages import Sign1Message  # noqa: E402


def make_bound_key(kid: bytes = b"demo-kid") -> EC2Key:
    key = EC2Key.generate_key(crv=P256)
    key.key_ops = [SignOp, VerifyOp]
    key.alg = Es256
    key.kid = kid
    return key


def make_legacy_key() -> EC2Key:
    # Old COSE keys commonly omitted key_ops/alg binding.
    return EC2Key.generate_key(crv=P256)


def sign_envelope(key, payload: bytes, *, aad: bytes = b"", kid=None) -> bytes:
    uhdr = {KID: kid} if kid is not None else {}
    message = Sign1Message(
        phdr={Algorithm: Es256},
        uhdr=uhdr,
        payload=payload,
        external_aad=aad,
        key=key,
    )
    return message.encode()


def run_demo() -> IntakeRepository:
    standard_key = make_bound_key()
    legacy_key = make_legacy_key()
    repo = IntakeRepository()

    print("== Strategy lanes ==")
    for guide in STRATEGY_GUIDE:
        print(f"- {guide['lane']} ({guide['source']}): {guide['result']}")

    print("")
    print("== 1. Standard new envelope with versioned AAD + key usage ==")
    aad = b"demo/trusted-context/v2"
    standard_raw = sign_envelope(
        standard_key, b"standard catalog record", aad=aad, kid=b"demo-kid"
    )
    standard_aad = AadProvenance.for_aad(
        aad, version=AAD_VERSION_CURRENT, source=AAD_SOURCE_CALLER
    )
    decision_standard = repo.ingest(
        standard_raw, key=standard_key, external_aad=aad, aad_provenance=standard_aad
    )
    print(decision_standard.summary())
    print("   aad:", decision_standard.aad.to_dict())
    print("   key usage:", decision_standard.key_usage.to_dict())
    assert decision_standard.lane == LANE_FORMAL and decision_standard.accepted

    print("")
    print("== 2. Context-free legacy record: byte integrity proven, read-only ==")
    legacy_raw = sign_envelope(legacy_key, b"legacy archive bytes", kid=b"old-kid")
    decision_legacy = repo.ingest(legacy_raw, key=legacy_key)
    print(decision_legacy.summary())
    print("   reasons:", decision_legacy.reasons)
    assert decision_legacy.lane == LANE_LEGACY_READONLY
    assert decision_legacy.byte_integrity is True and decision_legacy.accepted is False

    historical = historical_verify(legacy_raw, key=legacy_key)
    print("   historical_verify source:", historical.source_class, historical.lane)
    assert historical.source_class == "legacy-context-free"

    print("")
    print("== 3. Tampered legacy bytes are rejected ==")
    tampered = bytearray(legacy_raw)
    tampered[-1] ^= 0xFF
    decision_tampered = repo.ingest(bytes(tampered), key=legacy_key)
    print(decision_tampered.summary())
    assert decision_tampered.lane == LANE_REJECTED and decision_tampered.byte_integrity is False

    print("")
    print("== 4. Strict publisher issues a standard envelope that is admitted ==")
    publisher = StandardPublisher(standard_key)
    published = publisher.publish(
        b"real-time publication", algorithm=Es256, external_aad=b"publish-ctx"
    )
    decision_published = repo.ingest(
        published.envelope,
        key=standard_key,
        external_aad=b"publish-ctx",
        aad_provenance=published.aad,
    )
    print(decision_published.summary())
    assert decision_published.lane == LANE_FORMAL and decision_published.accepted

    print("")
    print("== 5. Publishing never falls back to the legacy contract ==")
    try:
        StandardPublisher(legacy_key)
    except PublishContractError as exc:
        print(f"   refused legacy/undisciplined key: {exc.code}")
        assert exc.code == "publish_key_usage_not_declared"
    else:
        raise AssertionError("publisher accepted a key without explicit SIGN usage")

    print("")
    print("== Ledger counts ==")
    print(json.dumps(repo.counts(), indent=2, sort_keys=True))
    assert repo.counts()[LANE_FORMAL] == 2
    assert repo.counts()[LANE_LEGACY_READONLY] == 1
    assert repo.counts()[LANE_REJECTED] == 1
    print("DEMO_OK")
    return repo


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="pycose intake triage demo")
    parser.add_argument("--json", action="store_true", help="print the repository ledger as JSON")
    args = parser.parse_args(argv)
    repo = run_demo()
    if args.json:
        print("")
        print("== JSON ledger ==")
        print(repo.to_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

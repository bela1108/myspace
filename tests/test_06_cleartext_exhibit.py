"""Regression tests for cleartext signed exhibits with unsigned annotations."""
from __future__ import annotations

import warnings
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pgpy import PGPKey, PGPMessage
from pgpy.types import Armorable

ROOT = Path(__file__).resolve().parents[1]
SEC_KEY = ROOT / "tests/testdata/keys/targette.sec.rsa.asc"
PUB_KEY = ROOT / "tests/testdata/keys/targette.pub.rsa.asc"

CREATED = datetime(2026, 11, 28, 1, 0, 0, tzinfo=timezone.utc)
BODY = (
    "From: Compliance Office <compliance@example.test>\n"
    "To: Review Desk <review@example.test>\n"
    "Subject: Exhibit E-2026-11-28-01\n"
    "\n"
    "Finding 1: Payment batch PB-4471 lists two independent approvers.\n"
    "\n"
    "Finding 2: Both approvals were recorded before the cutoff.\n"
)
BEFORE = "复核台附注（正文前，未获签）：\n此段不属于签署正文。\n\n"
AFTER = "\n复核台附注（正文后，未获签）：\n此段也不属于签署正文。\n"


def _composite_exhibit() -> tuple[str, str]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        sec_key, _ = PGPKey.from_file(str(SEC_KEY))
        message = PGPMessage.new(BODY, cleartext=True)
        message |= sec_key.sign(message, created=CREATED)
        return BEFORE + str(message) + AFTER, BODY


@pytest.mark.parametrize("as_bytes", [False, True])
def test_armor_is_found_inside_unicode_annotations(as_bytes):
    exhibit, body = _composite_exhibit()
    payload = exhibit.encode("utf-8") if as_bytes else exhibit

    unarmored = Armorable.ascii_unarmor(payload)
    assert unarmored["magic"] == "SIGNATURE"
    assert unarmored["cleartext"] == body


@pytest.mark.parametrize("as_bytes", [False, True])
def test_composite_exhibit_verifies_and_excludes_annotations(as_bytes):
    exhibit, body = _composite_exhibit()
    payload = exhibit.encode("utf-8") if as_bytes else exhibit

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        pub_key, _ = PGPKey.from_file(str(PUB_KEY))
        message = PGPMessage.from_blob(payload)
        verification = pub_key.verify(message)

    assert message.message == body
    assert verification
    assert BEFORE.strip() not in message.message
    assert AFTER.strip() not in message.message


def test_unicode_cleartext_round_trips():
    body = "From: 合规办公室 <compliance@example.test>\n\n结论：审批在截止前完成。\n"
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        sec_key, _ = PGPKey.from_file(str(SEC_KEY))
        pub_key, _ = PGPKey.from_file(str(PUB_KEY))
        message = PGPMessage.new(body, cleartext=True)
        message |= sec_key.sign(message, created=CREATED)
        roundtrip = PGPMessage.from_blob(str(message))
        assert pub_key.verify(roundtrip)

    assert roundtrip.message == body


def test_signed_range_is_ordered_between_annotations():
    exhibit, body = _composite_exhibit()
    begin = exhibit.index("-----BEGIN PGP SIGNED MESSAGE-----\n")
    end = exhibit.index("-----END PGP SIGNATURE-----\n") + len("-----END PGP SIGNATURE-----\n")
    signed_start = exhibit.index(body, begin, end)
    signed_end = signed_start + len(body)

    assert 0 <= begin <= signed_start < signed_end <= end <= len(exhibit)
    assert exhibit[:signed_start].endswith("\n\n")
    assert exhibit[signed_end:].startswith("\n-----BEGIN PGP SIGNATURE-----\n")
    assert exhibit[signed_start:signed_end] == body

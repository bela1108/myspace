#!/usr/bin/env python3
"""Build the review exhibit used by the cleartext-boundary report.

The exhibit is deliberately split into three regions:

* agent annotation before the signed block (unsigned);
* one PGP cleartext signed email body;
* agent annotation after the signed block (unsigned).

The signature is made with the repository's test-only RSA key.  Verification is
performed separately by ``verify_exhibit.py`` using only the exported public key.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pgpy import PGPKey, PGPMessage  # noqa: E402

HERE = Path(__file__).resolve().parent
SIGNING_KEY = ROOT / "tests/testdata/keys/targette.sec.rsa.asc"
SIGNED_AT = datetime(2026, 11, 28, 1, 0, 0, tzinfo=timezone.utc)


BODY = (
    "From: Compliance Office <compliance@example.test>\n"
    "To: Review Desk <review@example.test>\n"
    "Subject: Exhibit E-2026-11-28-01 - payment approval sequence\n"
    "Date: Fri, 28 Nov 2026 09:00:00 +0800\n"
    "Message-ID: <E-2026-11-28-01@example.test>\n"
    "\n"
    "Finding 1: Payment batch PB-4471 lists two independent approvers.\n"
    "\n"
    "Finding 2: Both approvals were recorded before the 17:00 cutoff on 2026-11-27.\n"
    "\n"
    "Finding 3: The signed approval ledger extract shows no post-cutoff changes.\n"
)


BEFORE = (
    "复核台附注（正文前，未获签）：\n"
    "本段由证物处理代理添加，仅说明导出背景，不属于 PGP 签署正文。\n"
    "\n"
    "[PRE-2 / UNSIGNED]\n"
    "导出批次：E-2026-11-28-01；复核台接收时间：2026-11-28 18:30 +08:00。\n"
    "此段位于签署正文之前，不得作为签署证词引用。\n"
    "\n"
)


AFTER = (
    "\n"
    "复核台附注（正文后，未获签）：\n"
    "本段由证物处理代理添加，仅记录后续观察，不属于 PGP 签署正文。\n"
    "\n"
    "[POST-2 / UNSIGNED]\n"
    "观察：邮箱归档中存在第二份导出件，尚待比对；该观察未获签。\n"
)


def build() -> tuple[str, str]:
    """Return ``(exhibit_text, public_key_armor)`` deterministically."""
    key, _ = PGPKey.from_file(str(SIGNING_KEY))
    message = PGPMessage.new(BODY, cleartext=True)
    message |= key.sign(message, created=SIGNED_AT)
    return BEFORE + str(message) + AFTER, str(key.pubkey)


def main() -> None:
    exhibit, public_key = build()
    if build()[0] != exhibit:  # pragma: no cover - guards accidental randomness
        raise SystemExit("exhibit build is not deterministic")

    (HERE / "exhibit.eml").write_bytes(exhibit.encode("utf-8"))
    (HERE / "exhibit.pub.asc").write_bytes(public_key.encode("ascii"))
    print(f"wrote {HERE / 'exhibit.eml'} ({len(exhibit)} characters, {len(exhibit.encode('utf-8'))} bytes)")
    print(f"wrote {HERE / 'exhibit.pub.asc'}")


if __name__ == "__main__":
    main()

"""Run a small quarterly codename and key-loss demonstration."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging

from pythonjsonlogger.codenames import (
    CodenameJsonFormatter,
    CodenameSelector,
    KeyRing,
    PrivateIdentifier,
    Quarter,
)


def event_at(year: int, month: int, day: int, hour: int = 0, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, tzinfo=timezone.utc)


def main() -> None:
    keyring = KeyRing()
    q1 = keyring.add_material(
        b"q1-secret",
        purpose="alerts",
        period=Quarter(2026, 1),
        key_id="q1",
    )
    keyring.rotate("alerts", at=Quarter(2026, 2).start, secret=b"q2-secret", key_id="q2")
    selector = CodenameSelector(keyring, purpose="alerts")

    early = selector.select("incident-actor", event_at=event_at(2026, 3, 31, 23, 59))
    fresh = selector.select("incident-actor", event_at=event_at(2026, 4, 1, 0, 1))
    print("Q1 code:", early.code)
    print("Q2 code:", fresh.code)
    print(
        "old code accepted as new:",
        selector.external_accepts(early.code, event_at=event_at(2026, 4, 1)),
    )

    formatter = CodenameJsonFormatter(selector=selector)
    record = logging.makeLogRecord(
        {
            "msg": "late alert",
            "created": event_at(2026, 4, 3, 9).timestamp(),
            "event_at": event_at(2026, 3, 31, 23, 59),
            "event_private_id": PrivateIdentifier("incident-actor"),
        }
    )
    print("late record:", json.dumps(json.loads(formatter.format(record)), sort_keys=True))

    selector.revoke_key(q1.key_id)
    lost = selector.select("incident-actor", event_at=event_at(2026, 3, 31, 23, 59))
    print("lost old key:", lost.code)
    print("attributable:", lost.attributable, "reason:", lost.reason)
    print("audit entry:", selector.lookup(lost.code))
    print("ACCEPTANCE OK")


if __name__ == "__main__":
    main()

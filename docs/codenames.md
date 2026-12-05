# Quarterly Codenames

The codename helpers turn a private event subject into a public identifier
without putting the subject into JSON logs. They are useful when an archive
team must correlate alerts for the same incident, while the public suffix must
not be reusable as a fresh identifier after a quarterly key rotation.

## Design

Selection is grouped by **purpose** and by the **event quarter**:

* a key belongs to a purpose and a half-open event-time interval;
* the event date selects the key, never the formatter's wall clock;
* rotating a key closes the old interval at the rotation instant;
* retired keys remain usable for late events inside their old interval;
* revoking or removing an old key produces a deterministic, searchable token
  marked as unattributable.

Codes carry the key generation and period, for example
2026Q1. An external channel that presents an old code for a new event is
rejected with a period mismatch; an old code cannot silently become a new
code.

The same person selected under two quarterly keys produces different public
codes. Purpose separation is part of the derivation as well, so a code minted
for one purpose is not accepted for another.

## Formatter integration

```python
import logging
from datetime import datetime, timezone

from pythonjsonlogger.codenames import (
    CodenameJsonFormatter,
    KeyRing,
    PrivateIdentifier,
    Quarter,
)

keyring = KeyRing()
keyring.add_material(b"q1-secret", purpose="alerts", period=Quarter(2026, 1))
keyring.rotate("alerts", at=Quarter(2026, 2).start, secret=b"q2-secret")

formatter = CodenameJsonFormatter(keyring=keyring, purpose="alerts")
record = logging.makeLogRecord(
    {
        "msg": "late alert",
        "created": datetime(2026, 4, 2, tzinfo=timezone.utc).timestamp(),
        "event_at": datetime(2026, 3, 31, 23, 59, tzinfo=timezone.utc),
        "event_private_id": PrivateIdentifier("incident-participant"),
    }
)
print(formatter.format(record))
```

The output contains codename, codename_status, and codename_attributable. The
event_private_id field and the private value are not serialized. Because the
event date is in the first quarter, the record keeps the first-quarter code
even though it is formatted in the second quarter.

## Late records and snapshots

Use CodenameFilter when a record may cross a QueueHandler or another
asynchronous boundary. The filter resolves the code at emit time and stores a
picklable CodenameOutcome on the record. A consumer-side formatter reuses that
snapshot. Later key rotation or configuration changes cannot re-select the
record under a newer key.

The event time is taken from the record's event_at or event_date when present,
then from created. This is what makes an asynchronous late record use its old
key.

## Key loss and the audit bridge

The internal audit bridge is bounded by entry count and an optional TTL. It
is memory-only and never appears in formatter output. Looking up an
attributable code returns the private subject to explicitly internal code.

When a key is revoked or missing, the selector:

* forgets subjects previously bridged for that purpose and quarter;
* emits a stable anon1 code derived with a domain-separated fallback secret;
* marks the result unattributable;
* still stores a searchable bridge entry with no subject.

Thus a lost old entitlement can produce a record that can be found by code,
but cannot be tied to a person.

Wrap private values in PrivateIdentifier when they may reach a JSON encoder
fallback. The standard fallback and the codename formatter both emit a safe
placeholder instead of calling str or repr on the private value.

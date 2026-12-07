from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import Mock

from dissect.etl.etl import EventRecord


def test_event_record_export() -> None:
    timestamp = datetime(2026, 12, 8, tzinfo=timezone.utc)
    provider_id = "11111111-1111-1111-1111-111111111111"
    header = Mock(provider_id=provider_id, timestamp=timestamp)
    event = Mock()
    event.event_values.return_value = {"ProcessId": 1234, "ImagePath": r"C:\Windows\System32\drivers\demo.sys"}
    record = EventRecord()
    record._header = header
    record._event = event

    assert record.export() == {
        "provider_id": provider_id,
        "timestamp": timestamp,
        "event": {"ProcessId": 1234, "ImagePath": r"C:\Windows\System32\drivers\demo.sys"},
    }

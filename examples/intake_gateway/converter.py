"""Conversion stub (test double) for the outsourcing intake converter.

In production the outsourcing entry maps ordinary vendor records into Huey
task requests.  Here :class:`ConversionStub` is the deterministic stand-in:
no network or external service is involved, every conversion is recorded, and
untrusted hints embedded in the record (``task`` / ``priority``) are preserved
on the :class:`~huey.contrib.intake.ConversionSpec` so the gateway's
identity-scoping and priority-authority checks can be exercised.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from typing import Dict
from typing import List

from huey.contrib.intake import ConversionSpec


@dataclass
class RawRecord(object):
    ref: str
    data: Dict[str, Any]
    entry: str = 'outsource-intake'


class ConversionStub(object):
    """Deterministic converter double used by the demo and tests."""

    name = 'conversion-stub'

    def __init__(self):
        self.conversions: List[RawRecord] = []

    def convert(self, raw_record: RawRecord) -> ConversionSpec:
        self.conversions.append(raw_record)
        data = dict(raw_record.data)

        # Routing hints are untrusted data.  The gateway decides whether the
        # requested name is valid for the entry channel and ignores the
        # priority claim.
        requested_name = str(data.pop('task', 'inspect_record'))
        claimed_priority = data.pop('priority', None)
        if claimed_priority is not None:
            claimed_priority = int(claimed_priority)

        return ConversionSpec(
            requested_name=requested_name,
            args=(data,),
            kwargs={},
            claimed_priority=claimed_priority,
            source_ref=raw_record.ref,
            converter=self.name)

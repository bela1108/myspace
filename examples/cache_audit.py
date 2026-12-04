#!/usr/bin/env python3
#
# Deterministic demonstration of the optional DNS cache audit receipts.
# It uses a scripted fake resolver and ManualClock; no network is used.

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver
from dns.cacheaudit import AuditedResolver, ManualClock, ReceiptJournal

POSITIVE_RESPONSE = """id 2001
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
old.example. IN A
;ANSWER
old.example. 60 IN A 192.0.2.10
old.example. 60 IN A 192.0.2.11
"""

EMPTY_RESPONSE = """id 2002
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
empty.example. IN A
;AUTHORITY
empty.example. 3600 IN SOA ns1.example. admin.example. 1 7200 3600 1209600 60
"""

REFRESHED_EMPTY_RESPONSE = """id 2003
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
empty.example. IN A
;AUTHORITY
empty.example. 3600 IN SOA ns1.example. admin.example. 2 7200 3600 1209600 45
"""


def make_answer(text, qname):
    message = dns.message.from_text(text)
    return dns.resolver.Answer(
        dns.name.from_text(qname),
        dns.rdatatype.A,
        dns.rdataclass.IN,
        message,
    )


class FakeResolver:
    def __init__(self, script, name):
        self.script = list(script)
        self.name = name
        self.calls = 0

    def resolve(
        self,
        qname,
        rdtype=dns.rdatatype.A,
        rdclass=dns.rdataclass.IN,
        *,
        raise_on_no_answer=True,
        **kwargs,
    ):
        self.calls += 1
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def positive_cache_timeline():
    clock = ManualClock(1000.0)
    journal = ReceiptJournal()
    positive = make_answer(POSITIVE_RESPONSE, "old.example.")
    upstream_failure = RuntimeError("fake upstream is unavailable")
    fake = FakeResolver(
        [positive, upstream_failure],
        name="fake-positive-upstream",
    )
    audit = AuditedResolver(
        fake,
        clock=clock,
        journal=journal,
        allow_stale_on_failure=True,
    )

    audit.resolve_with_receipt("old.example.", "A")
    clock.advance(30.0)
    audit.resolve_with_receipt("old.example.", "A")
    clock.advance(31.0)
    audit.resolve_with_receipt("old.example.", "A")

    return journal.report()


def empty_no_record_timeline():
    clock = ManualClock(2000.0)
    journal = ReceiptJournal()
    old_empty = make_answer(EMPTY_RESPONSE, "empty.example.")
    refreshed_empty = make_answer(REFRESHED_EMPTY_RESPONSE, "empty.example.")
    fake = FakeResolver(
        [old_empty, refreshed_empty],
        name="fake-empty-upstream",
    )
    audit = AuditedResolver(fake, clock=clock, journal=journal)

    audit.resolve_with_receipt(
        "empty.example.",
        "A",
        raise_on_no_answer=False,
    )
    clock.advance(30.0)
    audit.resolve_with_receipt(
        "empty.example.",
        "A",
        raise_on_no_answer=False,
    )
    clock.advance(31.0)
    audit.resolve_with_receipt(
        "empty.example.",
        "A",
        raise_on_no_answer=False,
    )

    return journal.report()


def main():
    print("Positive cache: fresh reuse, TTL aging, then stale fallback")
    print(positive_cache_timeline().to_text())
    print()
    print("Empty cache: TTL aging followed by explicit upstream no-record")
    print(empty_no_record_timeline().to_text())


if __name__ == "__main__":
    main()

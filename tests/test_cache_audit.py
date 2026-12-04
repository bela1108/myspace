import unittest

import dns.message
import dns.name
import dns.nameserver
import dns.rdataclass
import dns.rdatatype
import dns.resolver
from dns.cacheaudit import (
    AnswerKind,
    AuditCache,
    AuditedResolver,
    CacheState,
    ManualClock,
    QueryConclusion,
    ReceiptJournal,
    classify_answer,
    record_texts,
)

POSITIVE_RESPONSE = """id 1001
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
old.example. IN A
;ANSWER
old.example. 60 IN A 192.0.2.10
old.example. 60 IN A 192.0.2.11
"""

EMPTY_RESPONSE = """id 1002
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
empty.example. IN A
;AUTHORITY
empty.example. 3600 IN SOA ns1.example. admin.example. 1 7200 3600 1209600 60
"""

REFRESHED_EMPTY_RESPONSE = """id 1003
opcode QUERY
rcode NOERROR
flags QR RD RA
;QUESTION
empty.example. IN A
;AUTHORITY
empty.example. 3600 IN SOA ns1.example. admin.example. 2 7200 3600 1209600 45
"""

NXDOMAIN_RESPONSE = """id 1004
opcode QUERY
rcode NXDOMAIN
flags QR RD RA
;QUESTION
missing.example. IN A
;AUTHORITY
missing.example. 3600 IN SOA ns1.example. admin.example. 1 7200 3600 1209600 30
"""


def answer_from_text(text, qname, rdtype=dns.rdatatype.A):
    message = dns.message.from_text(text)
    return dns.resolver.Answer(
        dns.name.from_text(qname),
        rdtype,
        dns.rdataclass.IN,
        message,
    )


def cache_key(qname, rdtype=dns.rdatatype.A):
    return (dns.name.from_text(qname), rdtype, dns.rdataclass.IN)


class FakeResolver:
    """Scripted resolver double with the same resolve() shape."""

    def __init__(self, script=(), name="fake-resolver"):
        self.script = list(script)
        self.calls = []
        self.name = name

    def resolve(
        self,
        qname,
        rdtype=dns.rdatatype.A,
        rdclass=dns.rdataclass.IN,
        *,
        raise_on_no_answer=True,
        **kwargs,
    ):
        self.calls.append(
            {
                "qname": qname,
                "rdtype": rdtype,
                "rdclass": rdclass,
                "raise_on_no_answer": raise_on_no_answer,
                "kwargs": kwargs,
            }
        )
        if not self.script:
            raise AssertionError("unexpected fake resolver call")
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(qname, rdtype, rdclass, raise_on_no_answer)
        return item


class FakeNameserver(dns.nameserver.Nameserver):
    """Minimal nameserver double returning scripted DNS messages."""

    def __init__(self, responses):
        super().__init__()
        self.responses = list(responses)
        self.queries = []

    def kind(self):
        return "fake"

    def is_always_max_size(self):
        return False

    def answer_nameserver(self):
        return "fake-nameserver"

    def answer_port(self):
        return 53

    def query(
        self,
        request,
        timeout,
        source,
        source_port,
        max_size,
        **kwargs,
    ):
        self.queries.append(request)
        if not self.responses:
            raise AssertionError("unexpected fake nameserver query")
        return self.responses.pop(0)


class ManualClockTests(unittest.TestCase):
    def test_manual_clock_advances(self):
        clock = ManualClock(10.0)
        self.assertEqual(clock(), 10.0)
        self.assertEqual(clock.time(), 10.0)
        self.assertEqual(clock.advance(5.5), 15.5)
        clock.sleep(1.5)
        self.assertEqual(clock.now, 17.0)


class AuditCacheTests(unittest.TestCase):
    def test_positive_entry_lifecycle_and_receipt_snapshot(self):
        clock = ManualClock(100.0)
        cache = AuditCache(clock)
        answer = answer_from_text(POSITIVE_RESPONSE, "old.example.")
        key = cache_key("old.example.")

        stored = cache.put(key, answer)
        self.assertEqual(stored.kind, AnswerKind.POSITIVE)
        self.assertEqual(stored.ttl, 60)
        self.assertEqual(stored.recorded_at, 100.0)
        self.assertEqual(stored.expires_at, 160.0)
        self.assertEqual(
            stored.records,
            ("192.0.2.10", "192.0.2.11"),
        )

        lookup = cache.lookup(key)
        self.assertIs(lookup.state, CacheState.FRESH)
        self.assertIs(lookup.answer, answer)
        self.assertEqual(cache.hits(), 1)
        self.assertEqual(cache.misses(), 0)

        clock.advance(59)
        self.assertIs(cache.lookup(key).state, CacheState.FRESH)
        self.assertEqual(cache.snapshot(key).remaining_ttl, 1.0)

        clock.advance(1)
        expired = cache.lookup(key)
        self.assertIs(expired.state, CacheState.EXPIRED)
        self.assertIsNone(expired.answer)
        self.assertIsNotNone(expired.content)
        self.assertTrue(expired.content.expired)
        self.assertEqual(expired.content.remaining_ttl, 0.0)
        self.assertIsNone(cache.get(key))
        self.assertEqual(len(cache), 0)

    def test_miss_flush_and_purge(self):
        clock = ManualClock(0.0)
        cache = AuditCache(clock)
        key = cache_key("missing.example.")

        lookup = cache.lookup(key)
        self.assertIs(lookup.state, CacheState.MISS)
        self.assertIsNone(lookup.content)
        self.assertEqual(cache.misses(), 1)

        positive = answer_from_text(POSITIVE_RESPONSE, "old.example.")
        empty = answer_from_text(EMPTY_RESPONSE, "empty.example.")
        positive_key = cache_key("old.example.")
        empty_key = cache_key("empty.example.")
        cache.put(positive_key, positive)
        cache.put(empty_key, empty)

        clock.advance(61)
        self.assertEqual(cache.purge_expired(), 2)
        self.assertEqual(len(cache), 0)

        cache.put(positive_key, positive)
        cache.put(empty_key, empty)
        cache.flush(positive_key)
        self.assertNotIn(positive_key, cache)
        self.assertIn(empty_key, cache)
        self.assertIsNone(cache.snapshot(positive_key))

        cache.flush()
        self.assertEqual(len(cache), 0)

    def test_duck_typed_answer_uses_expiration_fallback(self):
        class DuckAnswer:
            def __init__(self, expiration):
                self.expiration = expiration

        clock = ManualClock(0.0)
        cache = AuditCache(clock)
        key = cache_key("duck.example.")
        snapshot = cache.put(key, DuckAnswer(10.0))
        self.assertEqual(snapshot.ttl, 10)
        self.assertEqual(snapshot.kind, AnswerKind.UNKNOWN)
        lookup = cache.lookup(key)
        self.assertIs(lookup.state, CacheState.FRESH)
        self.assertIsInstance(lookup.answer, DuckAnswer)

    def test_classify_and_record_helpers(self):
        self.assertIs(classify_answer(None), AnswerKind.UNKNOWN)
        self.assertEqual(record_texts(None), ())

        nx_answer = answer_from_text(NXDOMAIN_RESPONSE, "missing.example.")
        self.assertIs(classify_answer(nx_answer), AnswerKind.NXDOMAIN)

        class DuckRdata:
            def to_text(self):
                return "192.0.2.9"

        class DuckAnswer:
            rrset = [DuckRdata()]

            def __len__(self):
                return 1

        duck_answer = DuckAnswer()
        self.assertIs(classify_answer(duck_answer), AnswerKind.POSITIVE)
        self.assertEqual(record_texts(duck_answer), ("192.0.2.9",))

        class AnswerWithoutExpiration:
            pass

        cache = AuditCache(ManualClock(0.0))
        snapshot = cache.put(
            cache_key("no-expiration.example."),
            AnswerWithoutExpiration(),
        )
        self.assertEqual(snapshot.ttl, 0)
        self.assertEqual(snapshot.kind, AnswerKind.UNKNOWN)


class AuditedResolverScenarioTests(unittest.TestCase):
    def test_positive_cache_aging_explains_stale_answer_after_failure(self):
        clock = ManualClock(1000.0)
        journal = ReceiptJournal()
        cache = AuditCache(clock)
        old_answer = answer_from_text(POSITIVE_RESPONSE, "old.example.")
        key = cache_key("old.example.")
        cache.put(key, old_answer)

        fake = FakeResolver(
            [RuntimeError("nameserver unreachable")],
            name="fake-upstream",
        )
        auditor = AuditedResolver(
            fake,
            cache=cache,
            journal=journal,
            allow_stale_on_failure=True,
        )

        clock.advance(30)
        fresh = auditor.resolve_with_receipt(
            "old.example.",
            "A",
            raise_on_no_answer=False,
        )
        self.assertEqual(fresh.conclusion, QueryConclusion.CACHE_HIT)
        self.assertEqual(fresh.diagnosis, "fresh_positive_cache_reuse")
        self.assertIs(fresh.answer, old_answer)
        self.assertEqual(fresh.cache.ttl, 60)
        self.assertEqual(fresh.cache.recorded_at, 1000.0)
        self.assertEqual(fresh.cache.expires_at, 1060.0)
        self.assertAlmostEqual(fresh.cache.remaining_ttl, 30.0)
        self.assertEqual(
            fresh.cache.records,
            ("192.0.2.10", "192.0.2.11"),
        )
        self.assertEqual(fake.calls, [])

        normal_answer = auditor.resolve("old.example.", "A")
        self.assertIs(normal_answer, old_answer)
        self.assertEqual(fake.calls, [])

        clock.advance(31)
        stale = auditor.resolve_with_receipt("old.example.", "A")
        self.assertEqual(
            stale.conclusion,
            QueryConclusion.STALE_CACHE_FALLBACK,
        )
        self.assertEqual(
            stale.diagnosis,
            "cache_aging_after_upstream_failure",
        )
        self.assertIs(stale.answer, old_answer)
        self.assertIsNone(stale.exception)
        self.assertTrue(stale.cache.expired)
        self.assertEqual(stale.cache.expires_at, 1060.0)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual(fake.calls[0]["qname"], dns.name.from_text("old.example."))

        report = journal.report()
        text = report.to_text()
        self.assertIn("fresh_positive_cache_reuse=2", text)
        self.assertIn("cache_aging_after_upstream_failure=1", text)
        self.assertIn("Cache aging observations: 1", text)
        self.assertIn("stale cache reuses after failure: 1", text)
        self.assertIn("192.0.2.10", text)
        self.assertIn("ttl=60s", text)
        self.assertIn("expires_at=1060.000", text)
        self.assertIn(
            "upstream[fake-upstream]: failure RuntimeError: " "nameserver unreachable",
            text,
        )
        self.assertEqual(report.cache_aging_events, (stale,))
        self.assertEqual(report.stale_reuse_events, (stale,))
        report_data = report.to_dict()
        self.assertEqual(
            report_data["counts"]["cache_aging_after_upstream_failure"],
            1,
        )
        self.assertEqual(
            report_data["receipts"][-1]["cache"]["records"],
            ["192.0.2.10", "192.0.2.11"],
        )

    def test_expired_failure_without_stale_policy_raises_conventionally(self):
        clock = ManualClock(0.0)
        cache = AuditCache(clock)
        old_answer = answer_from_text(POSITIVE_RESPONSE, "old.example.")
        cache.put(cache_key("old.example."), old_answer)
        clock.advance(61)

        fake = FakeResolver([OSError("timeout"), OSError("timeout")])
        auditor = AuditedResolver(fake, cache=cache, clock=clock)

        receipt = auditor.resolve_with_receipt("old.example.", "A")
        self.assertEqual(receipt.conclusion, QueryConclusion.UPSTREAM_FAILURE)
        self.assertEqual(receipt.diagnosis, "upstream_failure")
        self.assertIsNone(receipt.answer)
        self.assertIsInstance(receipt.exception, OSError)
        self.assertIsNotNone(receipt.previous_cache)
        self.assertTrue(receipt.previous_cache.expired)

        with self.assertRaises(OSError):
            auditor.resolve("old.example.", "A")

    def test_empty_cache_aging_then_explicit_upstream_empty_report(self):
        clock = ManualClock(2000.0)
        journal = ReceiptJournal()
        cache = AuditCache(clock)
        old_empty = answer_from_text(EMPTY_RESPONSE, "empty.example.")
        cache.put(cache_key("empty.example."), old_empty)

        refreshed_empty = answer_from_text(
            REFRESHED_EMPTY_RESPONSE,
            "empty.example.",
        )
        fake = FakeResolver(
            [refreshed_empty],
            name="fake-empty-upstream",
        )
        auditor = AuditedResolver(
            fake,
            cache=cache,
            journal=journal,
        )

        clock.advance(30)
        cached_empty = auditor.resolve_with_receipt(
            "empty.example.",
            "A",
            raise_on_no_answer=False,
        )
        self.assertEqual(cached_empty.conclusion, QueryConclusion.CACHE_HIT)
        self.assertEqual(cached_empty.cache.kind, AnswerKind.EMPTY)
        self.assertEqual(cached_empty.cache.records, ())
        self.assertEqual(cached_empty.cache.ttl, 60)
        self.assertAlmostEqual(cached_empty.cache.remaining_ttl, 30.0)
        self.assertEqual(fake.calls, [])

        clock.advance(31)
        current_empty = auditor.resolve_with_receipt(
            "empty.example.",
            "A",
            raise_on_no_answer=False,
        )
        self.assertEqual(
            current_empty.conclusion,
            QueryConclusion.UPSTREAM_EMPTY,
        )
        self.assertEqual(
            current_empty.diagnosis,
            "upstream_explicit_empty_no_records",
        )
        self.assertIsNotNone(current_empty.previous_cache)
        self.assertTrue(current_empty.previous_cache.expired)
        self.assertEqual(current_empty.previous_cache.ttl, 60)
        self.assertEqual(current_empty.previous_cache.expires_at, 2060.0)
        self.assertEqual(current_empty.previous_cache.records, ())
        self.assertIsNotNone(current_empty.cache)
        self.assertFalse(current_empty.cache.expired)
        self.assertEqual(current_empty.cache.ttl, 45)
        self.assertEqual(current_empty.cache.recorded_at, 2061.0)
        self.assertEqual(current_empty.cache.expires_at, 2106.0)
        self.assertIsNotNone(current_empty.answer)
        self.assertEqual(len(current_empty.answer), 0)
        self.assertEqual(len(fake.calls), 1)

        report = journal.report()
        text = report.to_text()
        self.assertEqual(
            report.counts(),
            {
                "cached_empty_answer_reuse": 1,
                "upstream_explicit_empty_no_records": 1,
            },
        )
        self.assertIn("cached_empty_answer_reuse=1", text)
        self.assertIn("upstream_explicit_empty_no_records=1", text)
        self.assertIn("previous-cache: state=expired kind=empty", text)
        self.assertIn("ttl=60s", text)
        self.assertIn("expires_at=2060.000", text)
        self.assertIn(
            "conclusion=upstream_empty_no_records "
            "diagnosis=upstream_explicit_empty_no_records",
            text,
        )
        self.assertIn(
            "upstream[fake-empty-upstream]: rcode=NOERROR " "kind=empty records=<none>",
            text,
        )
        self.assertEqual(report.cache_aging_events, (current_empty,))
        self.assertEqual(report.upstream_no_record_events, (current_empty,))

    def test_explicit_nxdomain_is_distinct_from_cache_aging(self):
        nxmessage = dns.message.from_text(NXDOMAIN_RESPONSE)
        qname = dns.name.from_text("missing.example.")
        nxexception = dns.resolver.NXDOMAIN(
            qnames=[qname],
            responses={qname: nxmessage},
        )
        fake = FakeResolver([nxexception], name="fake-nx-upstream")
        auditor = AuditedResolver(fake, clock=ManualClock(10.0))

        receipt = auditor.resolve_with_receipt("missing.example.", "A")
        self.assertEqual(
            receipt.conclusion,
            QueryConclusion.UPSTREAM_NXDOMAIN,
        )
        self.assertEqual(receipt.diagnosis, "upstream_explicit_nxdomain")
        self.assertIs(receipt.exception, nxexception)
        self.assertEqual(receipt.upstream.rcode, dns.rcode.NXDOMAIN)
        self.assertIn("upstream_explicit_nxdomain", receipt.to_text())

        conventional_fake = FakeResolver([nxexception])
        conventional_auditor = AuditedResolver(conventional_fake)
        with self.assertRaises(dns.resolver.NXDOMAIN):
            conventional_auditor.resolve("missing.example.", "A")

    def test_empty_answer_keeps_standard_no_answer_convention(self):
        empty_answer = answer_from_text(EMPTY_RESPONSE, "empty.example.")
        fake = FakeResolver([empty_answer])
        auditor = AuditedResolver(fake, clock=ManualClock())

        with self.assertRaises(dns.resolver.NoAnswer):
            auditor.resolve("empty.example.", "A")
        self.assertTrue(fake.calls[0]["raise_on_no_answer"])

        non_raising_fake = FakeResolver([empty_answer])
        non_raising_auditor = AuditedResolver(
            non_raising_fake,
            clock=ManualClock(),
        )
        receipt = non_raising_auditor.resolve_with_receipt(
            "empty.example.",
            "A",
            raise_on_no_answer=False,
        )
        self.assertEqual(receipt.conclusion, QueryConclusion.UPSTREAM_EMPTY)
        self.assertIs(receipt.answer, empty_answer)
        self.assertIsNone(receipt.exception)
        self.assertEqual(len(non_raising_fake.calls), 1)

    def test_empty_journal_report(self):
        journal = ReceiptJournal()
        report = journal.report()
        self.assertEqual(len(report), 0)
        self.assertIn("No audit receipts were recorded.", report.to_text())
        journal.clear()

    def test_wraps_real_resolver_and_audit_cache_protocol(self):
        message = dns.message.from_text(POSITIVE_RESPONSE)
        nameserver = FakeNameserver([message, message])
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = [nameserver]
        clock = ManualClock(0.0)
        cache = AuditCache(clock)
        resolver.cache = cache

        answer = resolver.resolve("old.example.", "A")
        self.assertEqual([rd.address for rd in answer], ["192.0.2.10", "192.0.2.11"])
        self.assertEqual(len(nameserver.queries), 1)

        cached = resolver.resolve("old.example.", "A")
        self.assertIs(cached, answer)
        self.assertEqual(len(nameserver.queries), 1)
        self.assertEqual(cache.hits(), 1)

        clock.advance(61)
        refreshed = resolver.resolve("old.example.", "A")
        self.assertIsNot(refreshed, answer)
        self.assertEqual(len(nameserver.queries), 2)
        lookup = cache.lookup(cache_key("old.example."))
        self.assertIs(lookup.state, CacheState.FRESH)

    def test_upstream_positive_receipt_and_report(self):
        answer = answer_from_text(POSITIVE_RESPONSE, "old.example.")
        fake = FakeResolver([answer], name="positive-upstream")
        auditor = AuditedResolver(
            fake,
            clock=ManualClock(10.0),
            name="audit-positive",
        )

        receipt = auditor.resolve_with_receipt("old.example.", "A")
        self.assertEqual(receipt.conclusion, QueryConclusion.UPSTREAM_POSITIVE)
        self.assertEqual(receipt.diagnosis, "upstream_positive_answer")
        self.assertIs(receipt.answer, answer)
        self.assertIn("records=192.0.2.10", receipt.to_text())
        self.assertEqual(auditor.report().receipts, (receipt,))
        self.assertEqual(
            auditor.report().counts()["upstream_positive_answer"],
            1,
        )
        self.assertEqual(receipt.to_dict()["upstream"]["resolver"], "audit-positive")

    def test_cached_nxdomain_receipt_raises_standard_exception(self):
        nx_answer = answer_from_text(NXDOMAIN_RESPONSE, "missing.example.")
        cache = AuditCache(ManualClock(0.0))
        cache.put(cache_key("missing.example."), nx_answer)
        fake = FakeResolver()
        auditor = AuditedResolver(fake, cache=cache)

        receipt = auditor.resolve_with_receipt("missing.example.", "A")
        self.assertEqual(receipt.conclusion, QueryConclusion.CACHE_HIT)
        self.assertEqual(receipt.diagnosis, "cached_nxdomain_reuse")
        self.assertIsInstance(receipt.exception, dns.resolver.NXDOMAIN)
        self.assertEqual(fake.calls, [])

        with self.assertRaises(dns.resolver.NXDOMAIN):
            auditor.resolve("missing.example.", "A")

    def test_cached_empty_with_raise_on_no_answer(self):
        empty_answer = answer_from_text(EMPTY_RESPONSE, "empty.example.")
        cache = AuditCache(ManualClock(0.0))
        cache.put(cache_key("empty.example."), empty_answer)
        auditor = AuditedResolver(FakeResolver(), cache=cache)

        receipt = auditor.resolve_with_receipt(
            "empty.example.",
            "A",
            raise_on_no_answer=True,
        )
        self.assertEqual(receipt.conclusion, QueryConclusion.CACHE_HIT)
        self.assertEqual(receipt.diagnosis, "cached_empty_answer_reuse")
        self.assertIsInstance(receipt.exception, dns.resolver.NoAnswer)

        with self.assertRaises(dns.resolver.NoAnswer):
            auditor.resolve("empty.example.", "A")

    def test_upstream_no_answer_exception_is_recorded(self):
        message = dns.message.from_text(EMPTY_RESPONSE)
        exception = dns.resolver.NoAnswer(response=message)
        fake = FakeResolver([exception])
        auditor = AuditedResolver(fake, clock=ManualClock())

        receipt = auditor.resolve_with_receipt(
            "empty.example.",
            "A",
            raise_on_no_answer=True,
        )
        self.assertEqual(receipt.conclusion, QueryConclusion.UPSTREAM_EMPTY)
        self.assertEqual(
            receipt.diagnosis,
            "upstream_explicit_empty_no_records",
        )
        self.assertIs(receipt.exception, exception)
        self.assertIsNotNone(receipt.cache)
        self.assertEqual(receipt.cache.kind, AnswerKind.EMPTY)
        self.assertEqual(len(fake.calls), 1)

        with self.assertRaises(dns.resolver.NoAnswer):
            auditor.resolve("empty.example.", "A")
        self.assertEqual(len(fake.calls), 1)

    def test_upstream_nxdomain_answer_object_path(self):
        nx_answer = answer_from_text(NXDOMAIN_RESPONSE, "missing.example.")
        fake = FakeResolver([nx_answer])
        auditor = AuditedResolver(fake, clock=ManualClock())

        receipt = auditor.resolve_with_receipt("missing.example.", "A")
        self.assertEqual(
            receipt.conclusion,
            QueryConclusion.UPSTREAM_NXDOMAIN,
        )
        self.assertIs(receipt.answer, nx_answer)
        self.assertIsInstance(receipt.exception, dns.resolver.NXDOMAIN)


if __name__ == "__main__":
    unittest.main()

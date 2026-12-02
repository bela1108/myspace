import time

import pytest

import dns.generation
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.resolver

IN = dns.rdataclass.IN
A = dns.rdatatype.A
AAAA = dns.rdatatype.AAAA
ANY = dns.rdatatype.ANY

WWW = dns.name.from_text("www.corp.example.")
CDN = dns.name.from_text("cdn.corp.example.")
EDGE = dns.name.from_text("edge.hosting.example.")
API = dns.name.from_text("api.corp.example.")
GONE = dns.name.from_text("gone.cdn.corp.example.")
OLD = dns.name.from_text("old.corp.example.")
GHOST = dns.name.from_text("ghost.other.example.")
STATIC = dns.name.from_text("static.hosting.example.")
CORP = dns.name.from_text("corp.example.")
HOSTING = dns.name.from_text("hosting.example.")
OTHER = dns.name.from_text("other.example.")

CHAIN_KEY = (WWW, A, IN)
EDGE_KEY = (EDGE, A, IN)
API_KEY = (API, A, IN)
GONE_KEY = (GONE, ANY, IN)
OLD_KEY = (OLD, ANY, IN)
GHOST_KEY = (GHOST, ANY, IN)
NODATA_KEY = (STATIC, AAAA, IN)

# The enterprise alias chain: www.corp.example is an alias for
# cdn.corp.example, which is in turn an alias for edge.hosting.example.
CHAIN_MESSAGE = """id 1
flags QR AA RA
;QUESTION
www.corp.example. IN A
;ANSWER
www.corp.example. 300 IN CNAME cdn.corp.example.
cdn.corp.example. 300 IN CNAME edge.hosting.example.
edge.hosting.example. 300 IN A 192.0.2.1
"""

EDGE_MESSAGE = """id 2
flags QR AA RA
;QUESTION
edge.hosting.example. IN A
;ANSWER
edge.hosting.example. 300 IN A 192.0.2.1
"""

API_MESSAGE = """id 3
flags QR AA RA
;QUESTION
api.corp.example. IN A
;ANSWER
api.corp.example. 300 IN A 192.0.2.10
"""

GONE_MESSAGE = """id 4
flags QR AA RA
rcode NXDOMAIN
;QUESTION
gone.cdn.corp.example. IN A
;AUTHORITY
corp.example. 60 IN SOA ns.corp.example. hostmaster.corp.example. 1 3600 600 86400 60
"""

OLD_MESSAGE = """id 5
flags QR AA RA
rcode NXDOMAIN
;QUESTION
old.corp.example. IN A
;AUTHORITY
corp.example. 60 IN SOA ns.corp.example. hostmaster.corp.example. 1 3600 600 86400 60
"""

GHOST_MESSAGE = """id 6
flags QR AA RA
rcode NXDOMAIN
;QUESTION
ghost.other.example. IN A
;AUTHORITY
other.example. 60 IN SOA ns.other.example. hostmaster.other.example. 1 3600 600 86400 60
"""

NODATA_MESSAGE = """id 7
flags QR AA RA
;QUESTION
static.hosting.example. IN AAAA
;AUTHORITY
hosting.example. 60 IN SOA ns.hosting.example. hostmaster.hosting.example. 1 3600 600 86400 60
"""


def make_answer(text, qname, rdtype, rdclass=IN):
    message = dns.message.from_text(text)
    return dns.resolver.Answer(qname, rdtype, rdclass, message)


def make_chain_answer():
    return make_answer(CHAIN_MESSAGE, WWW, A)


def make_edge_answer():
    return make_answer(EDGE_MESSAGE, EDGE, A)


def make_api_answer():
    return make_answer(API_MESSAGE, API, A)


def make_gone_answer():
    return make_answer(GONE_MESSAGE, GONE, ANY)


def make_old_answer():
    return make_answer(OLD_MESSAGE, OLD, ANY)


def make_ghost_answer():
    return make_answer(GHOST_MESSAGE, GHOST, ANY)


def make_nodata_answer():
    return make_answer(NODATA_MESSAGE, STATIC, AAAA)


def populate(cache):
    cache.put(CHAIN_KEY, make_chain_answer())
    cache.put(EDGE_KEY, make_edge_answer())
    cache.put(API_KEY, make_api_answer())
    cache.put(GONE_KEY, make_gone_answer())
    cache.put(OLD_KEY, make_old_answer())
    cache.put(GHOST_KEY, make_ghost_answer())
    cache.put(NODATA_KEY, make_nodata_answer())
    return cache


@pytest.fixture
def cache():
    return populate(dns.generation.GenerationCache())


def test_positive_dependencies_include_chain_links():
    deps = dns.generation.answer_dependencies(make_chain_answer())
    assert deps == frozenset({WWW, CDN, EDGE})


def test_positive_dependencies_without_chain():
    deps = dns.generation.answer_dependencies(make_edge_answer())
    assert deps == frozenset({EDGE})


def test_negative_dependencies_include_soa_owner():
    deps = dns.generation.answer_dependencies(make_gone_answer())
    assert deps == frozenset({GONE, CORP})


def test_kind_classification():
    assert dns.generation.answer_kind(make_chain_answer()) is (
        dns.generation.CacheEntryKind.POSITIVE
    )
    assert dns.generation.answer_kind(make_gone_answer()) is (
        dns.generation.CacheEntryKind.NEGATIVE
    )
    # A NODATA answer is also a negative conclusion.
    assert dns.generation.answer_kind(make_nodata_answer()) is (
        dns.generation.CacheEntryKind.NEGATIVE
    )


def test_subzone_takeover_invalidates_only_affected(cache):
    # The enterprise network takes over the cdn.corp.example subzone; the
    # middle link of the alias chain moves there.
    report = cache.publish(CDN)

    # The chain answer depended on the moved link and is evicted; the
    # negative conclusion below the subzone is evicted too.
    assert [entry.key for entry in report.evicted_positive] == [CHAIN_KEY]
    assert [entry.key for entry in report.evicted_negative] == [GONE_KEY]

    # Everything else is still hittable.
    surviving = {EDGE_KEY, API_KEY, OLD_KEY, GHOST_KEY, NODATA_KEY}
    assert {entry.key for entry in report.surviving} == surviving
    for key in surviving:
        assert cache.get(key) is not None
    assert cache.get(CHAIN_KEY) is None
    assert cache.get(GONE_KEY) is None

    # The report is the test report: it lists evicted positive answers,
    # evicted negative answers, and the records that still hit.
    summary = report.summary()
    assert "evicted positive answers:" in summary
    assert "www.corp.example. IN A" in summary
    assert "evicted negative answers:" in summary
    assert "gone.cdn.corp.example. IN ANY" in summary
    assert "surviving entries:" in summary
    assert "edge.hosting.example. IN A" in summary
    assert "ghost.other.example. IN ANY" in summary


def test_alias_withdrawal_at_second_boundary(cache):
    cache.publish(CDN)
    # The old alias is withdrawn from the parent zone afterwards.
    report = cache.publish("corp.example.")

    assert [entry.key for entry in report.evicted_positive] == [API_KEY]
    assert [entry.key for entry in report.evicted_negative] == [OLD_KEY]
    assert {entry.key for entry in report.surviving} == {
        EDGE_KEY,
        GHOST_KEY,
        NODATA_KEY,
    }
    assert cache.get(API_KEY) is None
    assert cache.get(OLD_KEY) is None
    assert cache.get(EDGE_KEY) is not None
    assert cache.get(GHOST_KEY) is not None
    assert cache.get(NODATA_KEY) is not None


def test_in_flight_lookup_cannot_write_new_generation():
    cache = dns.generation.GenerationCache()
    # A lookup starts in generation 0.
    token = cache.token()
    # The subzone changes hands while the lookup is in flight.
    report = cache.publish(CDN)
    assert token.taken_at < report.boundary

    # The stale lookup completes with a conclusion about the moved chain
    # link; it must not be written into the new generation.
    cache.put(CHAIN_KEY, make_chain_answer(), token=token)
    assert cache.get(CHAIN_KEY) is None
    assert len(cache.suppressed_writes) == 1
    suppressed = cache.suppressed_writes[0]
    assert suppressed.generation == 0
    assert suppressed.key == CHAIN_KEY

    # A stale lookup whose conclusion does not depend on the changed zone
    # is still valid and is stored, stamped with its original generation.
    cache.put(EDGE_KEY, make_edge_answer(), token=token)
    assert cache.get(EDGE_KEY) is not None
    entry = cache.get_entry(EDGE_KEY)
    assert entry is not None
    assert entry.generation == 0


def test_current_writes_use_current_generation(cache):
    entry = cache.get_entry(CHAIN_KEY)
    assert entry is not None
    assert entry.generation == 0
    cache.publish(CDN)
    cache.put(CHAIN_KEY, make_chain_answer())
    entry = cache.get_entry(CHAIN_KEY)
    assert entry is not None
    assert entry.generation == 1


def test_logical_clock_boundary_proof():
    clock = dns.generation.GenerationClock()
    cache = dns.generation.GenerationCache(clock=clock)
    token = cache.token()
    cache.put(CHAIN_KEY, make_chain_answer())
    cache.put(EDGE_KEY, make_edge_answer())
    report = cache.publish(CDN)

    # The boundary is exactly the clock time of the publication.
    assert report.boundary == clock.now
    assert report.generation.published_at == report.boundary
    assert report.generation.identifier == 1

    # Everything evicted was stored before the boundary, in an older
    # generation, and depends on a changed zone.
    for entry in report.evicted:
        assert entry.stored_at < report.boundary
        assert entry.generation < report.generation.identifier
        assert entry.depends_on_any(report.generation.changed_zones)

    # Survivors may predate the boundary, but do not depend on the changed
    # zones.
    for entry in report.surviving:
        assert entry.stored_at < report.boundary
        assert not entry.depends_on_any(report.generation.changed_zones)

    # The token provably predates the boundary on the same clock, and a
    # stale write is suppressed even though it lands after the boundary.
    assert token.taken_at < report.boundary
    cache.put(CHAIN_KEY, make_chain_answer(), token=token)
    suppressed = cache.suppressed_writes[0]
    assert suppressed.stored_at > report.boundary
    assert suppressed.generation < report.generation.identifier

    # Generation boundaries are strictly increasing on the logical clock.
    report2 = cache.publish(CORP)
    assert report2.generation.identifier == 2
    assert report2.boundary > report.boundary


def test_expiration_is_still_honored():
    cache = dns.generation.GenerationCache()
    answer = make_edge_answer()
    answer.expiration = time.time() - 1
    cache.put(EDGE_KEY, answer)
    assert cache.get(EDGE_KEY) is None


def test_flush(cache):
    cache.flush(CHAIN_KEY)
    assert cache.get(CHAIN_KEY) is None
    assert cache.get(EDGE_KEY) is not None
    generation = cache.generation
    cache.flush()
    assert cache.get(EDGE_KEY) is None
    assert cache.generation is generation


def test_statistics(cache):
    cache.get(CHAIN_KEY)
    cache.get(CHAIN_KEY)
    cache.get((dns.name.from_text("nosuch.example."), A, IN))
    snapshot = cache.get_statistics_snapshot()
    assert snapshot.hits == 2
    assert snapshot.misses == 1


def test_resolution_pins_generation_token():
    resolver = dns.resolver.Resolver(configure=False)
    cache = dns.generation.GenerationCache()
    resolver.cache = cache
    resolution = dns.resolver._Resolution(
        resolver, "www.corp.example.", "A", "IN", False, True, None
    )
    assert resolution.cache_token is not None
    assert resolution.cache_token.generation == 0

    # The zone changes while the resolution is in flight; its conclusion
    # about the moved chain link is suppressed on write.
    cache.publish(CDN)
    resolution._cache_put(CHAIN_KEY, make_chain_answer())
    assert cache.get(CHAIN_KEY) is None
    assert len(cache.suppressed_writes) == 1


def test_resolution_with_plain_cache_has_no_token():
    resolver = dns.resolver.Resolver(configure=False)
    resolver.cache = dns.resolver.Cache()
    resolution = dns.resolver._Resolution(
        resolver, "edge.hosting.example.", "A", "IN", False, True, None
    )
    assert resolution.cache_token is None
    resolution._cache_put(EDGE_KEY, make_edge_answer())
    assert resolver.cache.get(EDGE_KEY) is not None


def test_reprs():
    cache = dns.generation.GenerationCache()
    cache.put(EDGE_KEY, make_edge_answer())
    report = cache.publish(CDN)
    assert "CacheGeneration(1" in repr(report.generation)
    assert "cdn.corp.example." in repr(report.generation)
    assert "CacheToken(1" in repr(cache.token())
    entry = cache.get_entry(EDGE_KEY)
    assert entry is not None
    assert "edge.hosting.example. IN A" in repr(entry)
    assert "kind=POSITIVE" in repr(entry)

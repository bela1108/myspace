# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import pytest

import dns.rdata
import dns.update
import dns.versioned
import dns.zone

ZONE_TEXT = """$TTL 300
$ORIGIN example.
@ soa ns1 hostmaster 1 3600 600 86400 300
@ ns ns1
ns1 a 10.0.0.1
www a 10.0.0.10
www a 10.0.0.11
"""


@pytest.fixture(params=[dns.zone.Zone, dns.versioned.Zone])
def zone(request):
    return dns.zone.from_text(ZONE_TEXT, origin="example.", zone_factory=request.param)


def ttl(zone, name, rdtype="a"):
    rdataset = zone.get_rdataset(name, rdtype)
    assert rdataset is not None
    return rdataset.ttl


def rdatas(zone, name, rdtype="a"):
    rdataset = zone.get_rdataset(name, rdtype)
    assert rdataset is not None
    return frozenset(rdataset)


def test_plan_does_not_change_zone(zone):
    before = zone.to_text()
    update = dns.update.UpdateMessage("example.")
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")

    plan = update.plan(zone, role="maintainer")

    assert plan.approved
    assert plan.ttl_only
    assert plan.changes[0].old_ttl == 300
    assert plan.changes[0].new_ttl == 60
    assert zone.to_text() == before


def test_two_ttl_only_syntaxes_can_be_queued(zone):
    before = zone.to_text()
    replace = dns.update.UpdateMessage("example.")
    replace.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")
    add = dns.update.UpdateMessage("example.")
    add.add("www", 60, "a", "10.0.0.10", "10.0.0.11")

    # The replace update deletes and re-adds the RRset; the add update only
    # adds the same rdata at a lower TTL.  They are different syntaxes with
    # the same net effect.
    assert len(replace.update) > len(add.update)
    queue = dns.update.UpdateQueue(zone, role="maintainer")
    replace_plan = queue.submit(replace)
    add_plan = queue.submit(add)
    assert replace_plan.ttl_only
    assert add_plan.ttl_only
    assert zone.to_text() == before

    published = queue.publish()
    assert len(published) == 2
    assert all(plan.committed for plan in published)
    assert ttl(zone, "www") == 60
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.11")
    )


def test_unapproved_content_change_rolls_back_whole_batch(zone):
    before = zone.to_text()
    update = dns.update.UpdateMessage("example.")
    # This RRset is content-changing...
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.99")
    # ...and this one is TTL-only.  The batch must still be rejected as a
    # whole for a maintainer, leaving the TTL-only change unapplied too.
    update.replace("ns1", 60, "a", "10.0.0.1")

    with pytest.raises(dns.update.UpdateNotAuthorized) as raised:
        update.apply(zone, role="maintainer")

    assert raised.value.plan.content_changed
    assert raised.value.plan.required_role == dns.update.UpdateRole.OWNER
    assert zone.to_text() == before
    assert ttl(zone, "ns1") == 300
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.11")
    )

    plan = update.apply(zone, role="owner")
    assert plan.committed
    assert plan.content_changed
    assert ttl(zone, "www") == 60
    assert ttl(zone, "ns1") == 60
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.99")
    )


def test_delete_and_readd_same_rdata_is_ttl_only(zone):
    update = dns.update.UpdateMessage("example.")
    update.delete("www", "a", "10.0.0.10")
    update.add("www", 60, "a", "10.0.0.10")

    plan = update.apply(zone, role="maintainer")

    assert plan.ttl_only
    assert ttl(zone, "www") == 60
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.11")
    )


def test_permission_follows_net_effect(zone):
    before = zone.to_text()
    update = dns.update.UpdateMessage("example.")
    # Deleting rdata which is not present changes nothing.
    update.delete("www", "a", "10.0.0.99")
    # Adding rdata which is already present at the same TTL changes nothing.
    update.add("www", 300, "a", "10.0.0.10")

    plan = update.apply(zone, role="maintainer")

    assert plan.changes == ()
    assert not plan.changed
    assert zone.to_text() == before


def test_ttl_increase_requires_owner(zone):
    update = dns.update.UpdateMessage("example.")
    update.replace("www", 600, "a", "10.0.0.10", "10.0.0.11")

    with pytest.raises(dns.update.UpdateNotAuthorized):
        update.apply(zone, role="maintainer")
    assert ttl(zone, "www") == 300

    plan = update.apply(zone, role="owner")
    assert plan.committed
    assert ttl(zone, "www") == 600


def test_prerequisites_are_checked_before_updates(zone):
    before = zone.to_text()
    update = dns.update.UpdateMessage("example.")
    update.present("www", "a", "10.0.0.10", "10.0.0.11")
    update.absent("missing", "a")
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")

    plan = update.apply(zone, role="maintainer")
    assert plan.committed
    assert ttl(zone, "www") == 60

    bad_value = dns.update.UpdateMessage("example.")
    bad_value.present("www", "a", "10.0.0.99")
    with pytest.raises(dns.update.UpdatePrerequisiteFailed):
        bad_value.apply(zone, role="owner")

    bad_absent = dns.update.UpdateMessage("example.")
    bad_absent.absent("www", "a")
    with pytest.raises(dns.update.UpdatePrerequisiteFailed):
        bad_absent.apply(zone, role="owner")

    assert ttl(zone, "www") == 60
    assert zone.to_text() != before


def test_failed_batch_can_be_replanned(zone):
    content = dns.update.UpdateMessage("example.")
    content.replace("www", 60, "a", "10.0.0.10", "10.0.0.99")
    with pytest.raises(dns.update.UpdateNotAuthorized):
        content.apply(zone, role="maintainer")

    # The rejected batch is gone, so a caller can re-plan just the TTL part.
    ttl_only = dns.update.UpdateMessage("example.")
    ttl_only.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")
    plan = ttl_only.apply(zone, role="maintainer")

    assert plan.committed
    assert plan.ttl_only
    assert ttl(zone, "www") == 60
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.11")
    )


def test_authorizer_sees_net_effect(zone):
    update = dns.update.UpdateMessage("example.")
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.99")

    def authorizer(plan):
        # The caller can approve content changes based on the actual
        # added/removed rdata rather than the syntax of the update.
        return all(
            change.added == frozenset({dns.rdata.from_text("in", "a", "10.0.0.99")})
            and change.removed
            == frozenset({dns.rdata.from_text("in", "a", "10.0.0.11")})
            for change in plan.changes
        )

    plan = update.apply(zone, role="maintainer", authorizer=authorizer)
    assert plan.committed
    assert rdatas(zone, "www") == frozenset(
        dns.rdata.from_text("in", "a", address)
        for address in ("10.0.0.10", "10.0.0.99")
    )


def test_queue_keeps_failed_batch_at_original_zone_state(zone):
    before = zone.to_text()
    allowed = [True]

    def authorizer(plan):
        return allowed[0]

    queue = dns.update.UpdateQueue(zone, role="maintainer", authorizer=authorizer)
    update = dns.update.UpdateMessage("example.")
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.99")
    queue.submit(update)
    assert zone.to_text() == before

    allowed[0] = False
    with pytest.raises(dns.update.UpdateNotAuthorized):
        queue.publish()
    assert zone.to_text() == before
    assert len(queue.pending) == 1

    # A rejected batch can be discarded and replaced by an approved plan.
    queue.clear()
    ttl_only = dns.update.UpdateMessage("example.")
    ttl_only.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")
    queue.submit(ttl_only)
    queue.publish()
    assert ttl(zone, "www") == 60


def test_delete_name_requires_owner(zone):
    update = dns.update.UpdateMessage("example.")
    update.delete("www")

    with pytest.raises(dns.update.UpdateNotAuthorized):
        update.apply(zone, role="maintainer")
    assert zone.get_node("www") is not None

    plan = update.apply(zone, role="owner")
    assert plan.committed
    assert zone.get_node("www") is None


def test_apply_to_transaction_can_be_rolled_back(zone):
    before = zone.to_text()
    update = dns.update.UpdateMessage("example.")
    update.replace("www", 60, "a", "10.0.0.10", "10.0.0.11")

    with zone.writer() as txn:
        changes = dns.update.apply_to_transaction(txn, update)
        assert len(changes) == 1
        assert changes[0].ttl_only
        txn.rollback()

    assert zone.to_text() == before

    with zone.writer() as txn:
        dns.update.apply_to_transaction(txn, update)
    assert ttl(zone, "www") == 60


def test_update_must_match_target_zone(zone):
    wrong_zone = dns.update.UpdateMessage("other.")
    wrong_zone.replace("www", 60, "a", "10.0.0.10")
    with pytest.raises(dns.update.UpdateZoneMismatch):
        wrong_zone.apply(zone, role="owner")

    wrong_class = dns.update.UpdateMessage("example.", rdclass="CH")
    wrong_class.delete("www", "a")
    with pytest.raises(dns.update.UpdateZoneMismatch):
        wrong_class.apply(zone, role="owner")

    outside = dns.update.UpdateMessage("example.")
    outside.add("www.other.", 60, "a", "10.0.0.10")
    with pytest.raises(dns.update.UpdateZoneMismatch):
        outside.apply(zone, role="owner")

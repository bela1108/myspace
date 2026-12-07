.. _change-signoff:

DNS Change Sign-off
===================

The dns.change_signoff module provides an offline workflow layer for DNS
release approvals.  It binds sign-off records to a canonical fingerprint of
a dns.update.UpdateMessage and to the exact scope items covered by each
approval.

The module uses dns.zone.Zone transactions to preview or commit the same
offline UPDATE representation.  Identity aliases from a scheduling system
must be registered explicitly in IdentityDirectory; two different display
names are not merged merely because they look similar.

The common two-responsibility policy requires a technical review and a field
approval from distinct canonical people.  When drafts are merged or a revised
UPDATE changes a covered scope item, reconcile_revision and
merge_and_reconcile report which roles can carry forward their existing
approvals and which roles must sign again.

The runnable examples/change_signoff.py script builds two local neighborhood
drafts: one with two independent approvers and one where two scheduling
aliases resolve to the same person.

.. automodule:: dns.change_signoff
   :members:
   :show-inheritance:

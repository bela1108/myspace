.. _message-update:

The dns.update.UpdateMessage Class
----------------------------------

The :py:class:`dns.update.UpdateMessage` class is used for DNS Dynamic Update
messages.  It provides section access using the DNS Dynamic Update
section names, and a variety of convenience methods for constructing
dynamic updates.

.. autoclass:: dns.update.UpdateMessage
   :members:

The following constants may be used to specify sections in the
``find_rrset()`` and ``get_rrset()`` methods:

.. autodata:: dns.update.ZONE
.. autodata:: dns.update.PREREQ
.. autodata:: dns.update.UPDATE
.. autodata:: dns.update.ADDITIONAL

Offline Checking and Authorization
----------------------------------

Dynamic updates can also be applied to a local zone through a zone
transaction, or preflighted without changing the zone.  These APIs are useful
for an offline publish pipeline: apply an :py:class:`dns.update.UpdateMessage`
to an in-memory zone, compare the zone before and after, and decide whether
the net effect is allowed before publishing it.

Authorization is based on the update's net effect rather than on its syntax.
In particular, deleting an RRset and re-adding the same rdata at a new TTL is
a TTL-only change.  A maintainer may lower TTLs, while changing rdata (adding,
removing, or replacing records) requires the owner role.  A TTL increase also
requires the owner role.  If any part of a batch is not authorized, the whole
batch is rolled back.

The following functions and classes implement this workflow:

.. autofunction:: dns.update.plan_update

.. autofunction:: dns.update.apply_update

.. autofunction:: dns.update.apply_to_transaction

.. autoclass:: dns.update.UpdateRole
   :members:

.. autoclass:: dns.update.UpdatePlan
   :members:

.. autoclass:: dns.update.RRsetChange
   :members:

.. autoclass:: dns.update.UpdateQueue
   :members:

.. autoclass:: dns.update.UpdateError

.. autoclass:: dns.update.UpdateMalformed

.. autoclass:: dns.update.UpdateNotAuthorized

.. autoclass:: dns.update.UpdatePrerequisiteFailed

.. autoclass:: dns.update.UpdateZoneMismatch

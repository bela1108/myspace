Trailer-gated delivery
======================

.. currentmodule:: h11.trailers

h11 exposes trailer fields as ``EndOfMessage.headers``.  :class:`DeliveryRelay`
adds a small delivery layer for applications that must not release a response
entity until its complete trailer section has been checked.  It consumes the
same :class:`~h11.Data` and :class:`~h11.EndOfMessage` events returned by
:meth:`h11.Connection.next_event`; it does not change h11's wire behaviour.

Two paths
---------

Public documents continue to use the application's existing stream outlet.
The relay forwards their ``Response``, ``Data``, and ``EndOfMessage`` events as
they arrive, including ordinary diagnostic trailers.

Gated documents are buffered until ``EndOfMessage``.  The response's own
``Trailer`` header is the list of fields the producer has approved for use by
that entity.  :class:`TrailerPolicy` requires the configured sign-off field to
be declared and requires every declared field to be present.  An optional
verifier can perform an independent check over the permitted fields.

Only an approved entity is deposited in an :class:`EvidenceVault`.  Missing,
incomplete, or invalid trailer sections produce a
:class:`TransportConclusion` in :class:`TransportScratch`; the rejected body
stays there for transport-level diagnosis and never enters the vault.

Example
-------

.. code-block:: python

   relay = h11.DeliveryRelay(
       policy=h11.TrailerPolicy(signoff_field="X-Trailer-Signoff"),
       is_public=lambda response: dict(response.headers).get(
           b"x-document-class") == b"public",
   )

   event = conn.next_event()
   if event is not h11.NEED_DATA and event is not h11.PAUSED:
       relay.feed(event)

Call :meth:`h11.Connection.start_next_cycle` between keep-alive exchanges as
usual.  Every new ``Response`` starts a new entity in the relay, so trailer
fields can never be carried over from the previous request/response cycle.

Decision reasons
----------------

``approved``
   The declared trailer set is complete and the sign-off was accepted.

``missing-trailers``
   ``EndOfMessage`` had no trailer fields at all.

``signoff-not-declared``
   The response did not permit the configured sign-off field in its
   ``Trailer`` header.

``missing-signoff``
   The sign-off field was declared but did not arrive.

``incomplete-trailers``
   Some other declared trailer field did not arrive.

``invalid-signoff``
   The independent verifier rejected the complete trailer set.

``interrupted``
   The entity ended without an ``EndOfMessage``.

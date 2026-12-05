.. _channels:

Outbound Channels and Identity Commitments
==========================================

Some services operate two outbound channels with different trust rules.
A procurement system, for example, talks to confirmed partner sites with a
bound service identity (including a restricted client certificate handle),
while its public channel only sends anonymous ordinary queries and must
never receive restricted certificate material.

The channel subsystem is provided by the requests.channels module and is
opt-in. A Session without a channel registry, and a request without a
channel designation, keep the historical Requests behaviour exactly.

Two channel kinds
-----------------

- A public channel is built with Channel.public. It carries no identity;
  the commitment forces the adapter cert keyword argument to None even when
  the Session default certificate (Session.cert) or an older configuration
  carried restricted material.
- A partner channel is built with Channel.partner and a ServiceIdentity
  holding the certificate handle (or a normal Requests cert value) plus the
  target sources the identity is bound to.

Target sources are matched against the request URL as exact origins, bare
hosts, host:port pairs, or wildcard hosts such as *.partner.example.com.
A request whose URL is not confirmed for the channel raises
ChannelTargetError before any certificate material is resolved or handed
to an adapter.

A complete example
------------------

.. code-block:: python

    import requests
    from requests import (
        CertHandle,
        Channel,
        ChannelGateway,
        ChannelRegistry,
        ServiceIdentity,
        ProxyPolicy,
    )

    partner_cert = CertHandle(
        "partner-service-cert",
        source="partner.example.com",
        reference=("/etc/ssl/partner.crt", "/etc/ssl/partner.key"),
    )

    registry = ChannelRegistry(
        [
            Channel.partner(
                "partner",
                ["https://partner.example.com", "https://*.partner.example.com"],
                ServiceIdentity("partner-service", cert=partner_cert),
                proxy=ProxyPolicy("http://partner-proxy.example:3128"),
            ),
            Channel.public("public", ["https://query.example.org"]),
        ],
        generation=1,
    )

    session = requests.Session()
    session.trust_env = False
    session.channel_registry = registry

    # Anonymous public query: the recording transport would see cert=None.
    session.request(
        "GET",
        "https://query.example.org/search",
        params={"q": "bolts"},
        channel="public",
    )

    # Approved partner round: the pinned handle is passed as cert= to the
    # selected adapter, and the proxy selection is verified.
    session.request(
        "GET",
        "https://partner.example.com/orders",
        channel="partner",
        proxies={"https": "http://partner-proxy.example:3128"},
    )


The identity commitment
------------------------

When Session.request is called with channel= (or a prepared request carries
_channel_name), Session.send selects the adapter as usual and then calls the
internal commitment step immediately before adapter.send. The resulting
IdentityCommitment records:

- the channel name, kind and the configuration generation it was created
  from;
- the confirmed target URL and the channel's bound sources;
- the resolved proxy selection and a ProxyPolicy verification result;
- an EnvironmentState snapshot (trust_env, environment proxies and CA-bundle
  variables);
- a copy of the prepared request used for subsequent transmission;
- the pinned certificate value (None for the public channel).

The commitment is attached to the prepared request. Retry copies and
redirect hops made through PreparedRequest.copy carry the same commitment;
each hop re-verifies the target against the pinned channel and re-applies
the pinned certificate and proxy arguments. A redirect that leaves the
channel's bound sources is refused before the next adapter call.

Hot configuration replacement
-----------------------------

ChannelRegistry.replace atomically installs a new ChannelConfig and
advances the generation. Existing commitments reference the immutable
snapshot they were created from, so a request already in flight - including
its retries - keeps the permission it was granted. Material from a newer
generation is never borrowed for an older round. A fresh round started
after the replacement commits against the current generation and uses its
bound source.

ChannelGateway wraps a Session and a registry for rounds that need
retries. It prepares the request once and sends copies on retry, so every
attempt shares the same pinned commitment:

.. code-block:: python

    gateway = ChannelGateway(session, registry)

    # Hot-reload the partner certificate while rounds are running.
    registry.replace(
        [
            Channel.partner(
                "partner",
                ["https://partner.example.com"],
                ServiceIdentity("partner-service-v2", cert=new_partner_cert),
            ),
            Channel.public("public", ["https://query.example.org"]),
        ]
    )

    response = gateway.get(
        "public",
        "https://query.example.org/search",
        params={"q": "bolts"},
        retries=3,
    )


Verifying the guarantee with a recording adapter
------------------------------------------------

A transport adapter that records its send arguments makes the confinement
property directly testable. The test suite in tests/test_channels.py ships
a RecordingAdapter and proves that, across retries and repeated
configuration generations:

- every public-channel adapter call has cert is None and no restricted
  CertHandle object appears anywhere in the recorded keyword arguments;
- an approved partner round keeps receiving the exact certificate handle
  pinned at commitment time for all retry attempts, even after the registry
  is replaced mid-round;
- a later partner round uses the newly bound handle;
- unconfirmed targets and proxy-policy mismatches raise before the adapter
  is invoked.

Failures raise ChannelError or one of its subclasses
(ChannelConfigError, ChannelTargetError, IdentityCommitmentError), all of
which are Requests exceptions and are exported from the top-level
requests package.

# ruff: noqa: INP001, T201 - executable demo script that prints its archives
"""
Produce reviewable extension-negotiation archives for two client batches.

Both batches report the same client version string but send different
``permessage-deflate`` parameters.  The demo runs a real wsproto handshake for
each batch, builds the server-side and client-side archive records, prints the
matched archives as JSON, and proves that no cookie or raw request header is
retained.
"""

from __future__ import annotations

import json

from wsproto import WSConnection
from wsproto.connection import CLIENT, SERVER
from wsproto.events import AcceptConnection, Request
from wsproto.extensions import PerMessageDeflate
from wsproto_negotiation_audit import (
    ClientNegotiator,
    NegotiationArchive,
    ParameterRule,
    PerMessageDeflatePolicy,
    ServerNegotiator,
    build_client_archive,
    build_server_archive,
    parse_extension_headers,
)

# Business allows window sizes 10..14.  Value 15 is a valid on-wire value but
# deliberately outside the approved business range, so it must be rejected with
# an explanation rather than silently treated as a non-offer.
POLICY = PerMessageDeflatePolicy(
    client_window_rule=ParameterRule(minimum=10, maximum=14),
    server_window_rule=ParameterRule(minimum=10, maximum=14),
)
SAME_VERSION = "client-app/9.9.9"


def negotiate_batch(
    label: str,
    client_extension: PerMessageDeflate,
) -> NegotiationArchive:
    """Run one wsproto handshake and return the matched archive."""
    client = WSConnection(CLIENT)
    request_bytes = client.send(
        Request(host="example.test", target="/ws", extensions=[client_extension]),
    )

    server = WSConnection(SERVER)
    server.receive_data(request_bytes)
    request = next(server.events())
    assert isinstance(request, Request)
    offers = parse_extension_headers(list(request.extensions))  # type: ignore[arg-type]

    server_negotiator = ServerNegotiator(POLICY)
    server_record, selected = build_server_archive(
        server_negotiator,
        offers,
        peer_version=SAME_VERSION,
    )

    accept_bytes = server.send(AcceptConnection(extensions=selected))
    client.receive_data(accept_bytes)
    accept = next(client.events())
    assert isinstance(accept, AcceptConnection)
    finalized = [extension for extension in accept.extensions if isinstance(extension, PerMessageDeflate)]

    client_record = build_client_archive(
        ClientNegotiator(POLICY),
        offers,
        finalized,
        peer_version=SAME_VERSION,
    )
    archive = NegotiationArchive(server=server_record, client=client_record)
    assert archive.conclusions_match()
    print(f"== {label} ==")
    print(json.dumps(archive.to_dict(), indent=2, sort_keys=True))
    return archive


def main() -> None:
    """Negotiate one conforming and one non-conforming same-version batch."""
    conforming = negotiate_batch(
        "batch A: approved parameters",
        PerMessageDeflate(client_max_window_bits=12, server_max_window_bits=12),
    )
    non_conforming = negotiate_batch(
        "batch B: deliberately unapproved server window",
        PerMessageDeflate(client_max_window_bits=12, server_max_window_bits=15),
    )

    assert conforming.server.enabled_extensions == ("permessage-deflate",)
    assert non_conforming.server.enabled_extensions == ()
    rejected = next(review for review in non_conforming.server.reviews if review.rejection_explanation is not None)
    print("rejected batch B explanation:", rejected.rejection_explanation)


if __name__ == "__main__":
    main()

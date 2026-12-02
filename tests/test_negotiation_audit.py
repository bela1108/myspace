"""Tests for the reviewable extension-negotiation archive package."""

from __future__ import annotations

import json

import pytest

from wsproto import WSConnection
from wsproto.connection import CLIENT, SERVER
from wsproto.events import AcceptConnection, Request
from wsproto.extensions import PerMessageDeflate
from wsproto_negotiation_audit import (
    ClientNegotiator,
    NegotiationArchive,
    ParameterRule,
    PerMessageDeflatePolicy,
    Reason,
    SelectionStatus,
    ServerNegotiator,
    build_client_archive,
    build_server_archive,
    parse_extension_headers,
    parse_extension_offer,
)
from wsproto_negotiation_audit.models import CapabilityReview

STRICT_POLICY = PerMessageDeflatePolicy(
    client_window_rule=ParameterRule(minimum=10, maximum=14),
    server_window_rule=ParameterRule(minimum=10, maximum=14),
)


def _client_extension(
    client_bits: int | None = None,
    server_bits: int | None = None,
) -> PerMessageDeflate:
    kwargs: dict[str, int] = {}
    if client_bits is not None:
        kwargs["client_max_window_bits"] = client_bits
    if server_bits is not None:
        kwargs["server_max_window_bits"] = server_bits
    return PerMessageDeflate(**kwargs)


def test_parse_offer_keeps_structured_parameters_only() -> None:
    offer = parse_extension_offer(
        "permessage-deflate; client_max_window_bits; server_max_window_bits=12; client_no_context_takeover",
    )
    assert offer.name == "permessage-deflate"
    assert offer.parameters == {
        "client_max_window_bits": True,
        "server_max_window_bits": 12,
        "client_no_context_takeover": True,
    }
    assert offer.parse_error is None


def test_parse_offer_flags_duplicate_and_malformed_values() -> None:
    duplicate = parse_extension_offer(
        "permessage-deflate; server_max_window_bits=12; server_max_window_bits=13",
    )
    assert duplicate.parse_error is not None
    assert "appears more than once" in duplicate.parse_error

    malformed = parse_extension_offer("permessage-deflate; server_max_window_bits=big")
    assert malformed.parameters["server_max_window_bits"] == "big"
    assert malformed.parse_error is not None


def test_parse_extension_headers_splits_multiple_offers() -> None:
    offers = parse_extension_headers([
        "permessage-deflate; server_max_window_bits=12, x-webkit-deflate-frame",
    ])
    assert [offer.name for offer in offers] == [
        "permessage-deflate",
        "x-webkit-deflate-frame",
    ]


def test_policy_approves_in_range_offer_with_defaults() -> None:
    offer = parse_extension_offer("permessage-deflate; server_max_window_bits=12")
    result = STRICT_POLICY.review(offer)
    assert result.approved
    assert result.negotiated_parameters is not None
    assert result.negotiated_parameters.server_max_window_bits == 12
    assert result.negotiated_parameters.client_max_window_bits == 15


def test_policy_rejects_out_of_range_value_with_explanation() -> None:
    offer = parse_extension_offer("permessage-deflate; server_max_window_bits=8")
    result = STRICT_POLICY.review(offer)
    assert not result.approved
    assert result.rejection is not None
    assert result.rejection.reason is Reason.REJECTED_VALUE_OUT_OF_RANGE
    assert "server_max_window_bits'=8" in result.rejection.explanation


def test_policy_rejects_unknown_parameter_with_explanation() -> None:
    offer = parse_extension_offer("permessage-deflate; weird_param=1")
    result = STRICT_POLICY.review(offer)
    assert not result.approved
    assert result.rejection is not None
    assert result.rejection.reason is Reason.REJECTED_UNKNOWN_PARAMETER
    assert "weird_param" in result.rejection.explanation


def test_legitimate_not_offered_has_no_rejection_explanation() -> None:
    negotiator = ServerNegotiator(STRICT_POLICY)
    reviews = negotiator.review_offers(offers=[])
    assert len(reviews) == 1
    review = reviews[0]
    assert review.status is SelectionStatus.NOT_ENABLED
    assert review.reason is Reason.NOT_OFFERED
    assert review.rejection_explanation is None


def test_failure_review_requires_rejection_explanation() -> None:
    with pytest.raises(ValueError, match="rejection explanation"):
        CapabilityReview(
            extension="permessage-deflate",
            status=SelectionStatus.NOT_ENABLED,
            reason=Reason.REJECTED_UNKNOWN_EXTENSION,
        )


def test_unknown_extension_is_a_selection_failure() -> None:
    negotiator = ServerNegotiator(STRICT_POLICY)
    offers = parse_extension_headers(["x-webkit-deflate-frame"])
    reviews = negotiator.review_offers(offers)
    failure = next(review for review in reviews if review.extension == "x-webkit-deflate-frame")
    assert failure.reason.is_failure
    assert failure.rejection_explanation is not None
    assert negotiator.select_extensions(offers) == []


def _run_handshake(
    client_extension: PerMessageDeflate,
    peer_version: str,
) -> tuple[AcceptConnection, list[PerMessageDeflate]]:
    client = WSConnection(CLIENT)
    request_bytes = client.send(
        Request(
            host="example.test",
            target="/ws",
            extensions=[client_extension],
        ),
    )

    server = WSConnection(SERVER)
    server.receive_data(request_bytes)
    request = next(server.events())
    assert isinstance(request, Request)

    offers = parse_extension_headers(list(request.extensions))  # type: ignore[arg-type]
    negotiator = ServerNegotiator(STRICT_POLICY)
    record, selected = build_server_archive(negotiator, offers, peer_version=peer_version)

    accept_bytes = server.send(AcceptConnection(extensions=selected))
    client.receive_data(accept_bytes)
    accept = next(client.events())
    assert isinstance(accept, AcceptConnection)
    finalized = [extension for extension in accept.extensions if isinstance(extension, PerMessageDeflate)]

    client_negotiator = ClientNegotiator(STRICT_POLICY)
    client_record = build_client_archive(
        client_negotiator,
        offers,
        finalized,
        peer_version=peer_version,
    )
    archive = NegotiationArchive(server=record, client=client_record)
    assert archive.conclusions_match()
    return accept, finalized


def test_two_client_batches_same_version_different_offers_match_on_both_sides() -> None:
    # Batch 1: fully policy-conforming parameters.
    accept, finalized = _run_handshake(
        _client_extension(client_bits=12, server_bits=12),
        peer_version="v9.9.9",
    )
    assert len(finalized) == 1
    assert finalized[0].client_max_window_bits == 12
    assert finalized[0].server_max_window_bits == 12
    assert len(accept.extensions) == 1

    # Batch 2: deliberately submits an unapproved window size.
    accept2, finalized2 = _run_handshake(
        _client_extension(client_bits=12, server_bits=15),
        peer_version="v9.9.9",
    )
    assert finalized2 == []
    # wsproto omits the extension entirely when nothing was accepted.
    assert accept2.extensions == []


def test_archive_distinguishes_failure_from_legitimate_non_enablement() -> None:
    negotiator = ServerNegotiator(STRICT_POLICY)
    offers = parse_extension_headers([
        "permessage-deflate; server_max_window_bits=8",
    ])
    record, selected = build_server_archive(negotiator, offers, peer_version="batch-2")
    assert selected == []
    review = record.reviews[0]
    assert review.status is SelectionStatus.NOT_ENABLED
    assert review.reason is Reason.REJECTED_VALUE_OUT_OF_RANGE
    assert review.rejection_explanation is not None

    empty_record, empty_selected = build_server_archive(
        negotiator,
        [],
        peer_version="batch-1",
    )
    assert empty_selected == []
    empty_review = empty_record.reviews[0]
    assert empty_review.reason is Reason.NOT_OFFERED
    assert empty_review.rejection_explanation is None


def test_archive_json_contains_no_cookie_or_raw_header_and_is_stable() -> None:
    negotiator = ServerNegotiator(STRICT_POLICY)
    offers = parse_extension_headers([
        "permessage-deflate; client_max_window_bits=12",
        "x-webkit-deflate-frame",
    ])
    server_record, selected = build_server_archive(negotiator, offers, peer_version="v9.9.9")
    client_record = build_client_archive(
        ClientNegotiator(STRICT_POLICY),
        offers,
        selected,
        peer_version="v9.9.9",
    )
    archive = NegotiationArchive(server=server_record, client=client_record)
    serialized = json.dumps(archive.to_dict(), sort_keys=True)
    lowered = serialized.lower()
    assert "cookie" not in lowered
    assert "sec-websocket" not in lowered
    assert "raw" not in lowered
    assert archive.server.negotiation_id == archive.client.negotiation_id
    assert json.loads(serialized)["conclusions_match"] is True


def test_conclusions_match_detects_divergent_non_selection_reason() -> None:
    policy = PerMessageDeflatePolicy()
    offers = parse_extension_headers(["permessage-deflate; server_max_window_bits=15"])

    server_record, selected = build_server_archive(
        ServerNegotiator(policy),
        offers,
        peer_version="v1",
    )
    # A peer that declines a policy-valid offer yields a different reason.
    declined_client = build_client_archive(
        ClientNegotiator(policy),
        offers,
        [],
        peer_version="v1",
    )
    assert selected[0].server_max_window_bits == 15
    assert declined_client.reviews[0].reason is Reason.NOT_REQUESTED_BY_PEER

    divergent = NegotiationArchive(server=server_record, client=declined_client)
    assert divergent.conclusions_match() is False

from __future__ import annotations

import pytest

from wsproto.app import (
    APP_MESSAGE_KIND_IMAGE,
    APP_MESSAGE_KIND_SUMMARY,
    CAPABILITY_FAST_IMAGE,
    CAPABILITY_SUMMARY_TABLE,
    LAYER_BATCH_OWNERSHIP,
    LAYER_CAPABILITY_GRANT,
    LAYER_RECEIPT,
    LAYER_SUBSCRIPTION,
    PROTOCOL_PROFILE_SUBPROTOCOL,
    AppMessage,
    BatchBacklog,
    CapabilityBindingError,
    CapabilityReceipt,
    DispatchTable,
    LocalCapabilityPair,
    MessageDispatcher,
    PendingBatch,
)
from wsproto.events import AcceptConnection


def test_capability_receipt_round_trips_and_binds_accepted_subprotocol() -> None:
    receipt = CapabilityReceipt(
        connection_id="old-conn",
        accepted_subprotocol=PROTOCOL_PROFILE_SUBPROTOCOL,
        requested_capabilities=(CAPABILITY_FAST_IMAGE, CAPABILITY_SUMMARY_TABLE),
        granted_capabilities=frozenset(
            {CAPABILITY_FAST_IMAGE, CAPABILITY_SUMMARY_TABLE},
        ),
    )

    headers = receipt.as_header()
    restored = CapabilityReceipt.from_headers(headers)

    assert restored == receipt
    acceptance = AcceptConnection(
        subprotocol=PROTOCOL_PROFILE_SUBPROTOCOL,
        extra_headers=headers,
    )
    restored.bind_to_acceptance(acceptance)

    with pytest.raises(CapabilityBindingError):
        restored.bind_to_acceptance(
            AcceptConnection(subprotocol=CAPABILITY_SUMMARY_TABLE),
        )


def test_old_image_batch_replay_is_blocked_on_summary_only_reconnect() -> None:
    table = DispatchTable()
    dispatcher = MessageDispatcher(table)
    image_messages: list[AppMessage] = []
    summary_messages: list[AppMessage] = []
    dispatcher.register_handler(APP_MESSAGE_KIND_IMAGE, image_messages.append)
    dispatcher.register_handler(APP_MESSAGE_KIND_SUMMARY, summary_messages.append)

    old_pair = LocalCapabilityPair.create(
        connection_id="old-conn",
        granted_capabilities=[CAPABILITY_FAST_IMAGE, CAPABILITY_SUMMARY_TABLE],
        dispatcher=dispatcher,
    )
    new_pair = LocalCapabilityPair.create(
        connection_id="new-conn",
        granted_capabilities=[CAPABILITY_SUMMARY_TABLE],
        dispatcher=dispatcher,
    )

    dispatcher.subscribe(
        "old-conn",
        [APP_MESSAGE_KIND_IMAGE, APP_MESSAGE_KIND_SUMMARY],
    )
    dispatcher.subscribe("new-conn", [APP_MESSAGE_KIND_SUMMARY])

    assert old_pair.client.receipt is not None
    assert new_pair.client.receipt is not None
    assert old_pair.client.acceptance is not None
    assert new_pair.client.acceptance is not None
    assert old_pair.client.acceptance.subprotocol == PROTOCOL_PROFILE_SUBPROTOCOL
    assert new_pair.client.acceptance.subprotocol == PROTOCOL_PROFILE_SUBPROTOCOL
    assert old_pair.request.subprotocols == [
        PROTOCOL_PROFILE_SUBPROTOCOL,
        CAPABILITY_FAST_IMAGE,
        CAPABILITY_SUMMARY_TABLE,
    ]
    assert new_pair.request.subprotocols == old_pair.request.subprotocols
    assert old_pair.client.receipt.granted_capabilities == frozenset(
        {CAPABILITY_FAST_IMAGE, CAPABILITY_SUMMARY_TABLE},
    )
    assert new_pair.client.receipt.granted_capabilities == frozenset(
        {CAPABILITY_SUMMARY_TABLE},
    )
    assert new_pair.client.receipt.requested_capabilities == (
        CAPABILITY_FAST_IMAGE,
        CAPABILITY_SUMMARY_TABLE,
    )

    image_message = AppMessage(
        message_id="img-pending-001",
        kind=APP_MESSAGE_KIND_IMAGE,
        payload={"image_id": "img-001", "source": "old-backlog"},
        batch_id="batch-pending-7",
        origin_connection_id="old-conn",
    )
    batch = PendingBatch(
        batch_id="batch-pending-7",
        owner_connection_id="old-conn",
        receipt=old_pair.client.receipt,
        messages=[image_message],
    )
    backlog = BatchBacklog()
    backlog.add(batch)

    replay_frame = new_pair.send_json_frame(image_message)
    assert replay_frame[0] == 0x81  # FIN + text frame opcode
    blocked_outcome = backlog.replay_frame(
        "batch-pending-7",
        new_pair.client,
        replay_frame,
    )

    assert not blocked_outcome.delivered
    assert blocked_outcome.first_blocking_layer == LAYER_SUBSCRIPTION
    assert blocked_outcome.blocking_layers == (
        LAYER_SUBSCRIPTION,
        LAYER_CAPABILITY_GRANT,
    )
    assert table.first_failed_layer(blocked_outcome.attempt_id) == LAYER_SUBSCRIPTION

    missed_layers = {
        decision.layer: decision
        for decision in blocked_outcome.decisions
        if not decision.allowed
    }
    assert missed_layers[LAYER_SUBSCRIPTION].channel == APP_MESSAGE_KIND_IMAGE
    assert missed_layers[LAYER_CAPABILITY_GRANT].capability == CAPABILITY_FAST_IMAGE
    ownership_decision = next(
        decision
        for decision in blocked_outcome.decisions
        if decision.layer == LAYER_BATCH_OWNERSHIP
    )
    assert ownership_decision.allowed
    assert image_messages == []
    assert batch.replays == [blocked_outcome]
    assert "subscription" in table.render_attempt(blocked_outcome)

    summary_message = AppMessage(
        message_id="sum-table-001",
        kind=APP_MESSAGE_KIND_SUMMARY,
        payload={"rows": 42},
        origin_connection_id="new-conn",
    )
    summary_outcomes = new_pair.deliver(summary_message)
    assert len(summary_outcomes) == 1
    summary_outcome = summary_outcomes[0]
    assert summary_outcome.delivered
    assert summary_outcome.first_blocking_layer is None
    assert [message.message_id for message in summary_messages] == [
        "sum-table-001",
    ]
    assert summary_messages[0].payload == {"rows": 42}

    old_replay_frame = old_pair.send_json_frame(image_message)
    old_outcome = backlog.replay_frame(
        "batch-pending-7",
        old_pair.client,
        old_replay_frame,
    )

    assert old_outcome.delivered
    assert [message.message_id for message in image_messages] == ["img-pending-001"]
    assert backlog.assert_owned_by("batch-pending-7", "old-conn") is old_pair.client.receipt
    allocated_batch = backlog.mark_allocated("batch-pending-7", "old-conn")
    assert allocated_batch.state == "allocated"
    assert allocated_batch.allocated_connection_id == "old-conn"
    assert new_pair.client.receipt.granted_capabilities == frozenset(
        {CAPABILITY_SUMMARY_TABLE},
    )


def test_original_batch_receipt_does_not_elevate_new_connection() -> None:
    old_receipt = CapabilityReceipt(
        connection_id="old-conn",
        accepted_subprotocol=PROTOCOL_PROFILE_SUBPROTOCOL,
        requested_capabilities=(CAPABILITY_FAST_IMAGE,),
        granted_capabilities=frozenset({CAPABILITY_FAST_IMAGE}),
    )
    new_receipt = CapabilityReceipt(
        connection_id="new-conn",
        accepted_subprotocol=PROTOCOL_PROFILE_SUBPROTOCOL,
        requested_capabilities=(CAPABILITY_SUMMARY_TABLE,),
        granted_capabilities=frozenset({CAPABILITY_SUMMARY_TABLE}),
    )
    dispatcher = MessageDispatcher()
    dispatcher.bind_receipt(new_receipt)
    dispatcher.subscribe("new-conn", [APP_MESSAGE_KIND_IMAGE])

    delivered: list[AppMessage] = []
    dispatcher.register_handler(APP_MESSAGE_KIND_IMAGE, delivered.append)

    message = AppMessage(
        message_id="img-002",
        kind=APP_MESSAGE_KIND_IMAGE,
        origin_connection_id="old-conn",
    )
    outcome = dispatcher.dispatch(
        message,
        connection_id="new-conn",
        receipt=new_receipt,
        ownership_receipt=old_receipt,
        attempt_id="original-receipt-must-not-elevate",
    )

    assert not outcome.delivered
    assert outcome.first_blocking_layer == LAYER_CAPABILITY_GRANT
    assert delivered == []
    assert dispatcher.table.failed_layers(outcome.attempt_id) == [
        LAYER_CAPABILITY_GRANT,
    ]


def test_missing_receipt_fails_closed_but_optional_mode_can_serve_legacy() -> None:
    secure_dispatcher = MessageDispatcher()
    secure_dispatcher.subscribe("legacy-conn", [APP_MESSAGE_KIND_IMAGE])
    secure_messages: list[AppMessage] = []
    secure_dispatcher.register_handler(APP_MESSAGE_KIND_IMAGE, secure_messages.append)

    secure_outcome = secure_dispatcher.dispatch(
        AppMessage("img-legacy", APP_MESSAGE_KIND_IMAGE),
        connection_id="legacy-conn",
        attempt_id="missing-receipt",
    )
    assert not secure_outcome.delivered
    assert secure_outcome.first_blocking_layer == LAYER_RECEIPT
    assert secure_messages == []

    optional_dispatcher = MessageDispatcher(require_receipt=False)
    optional_dispatcher.subscribe("plain-conn", [APP_MESSAGE_KIND_SUMMARY])
    optional_messages: list[AppMessage] = []
    optional_dispatcher.register_handler(
        APP_MESSAGE_KIND_SUMMARY,
        optional_messages.append,
    )

    optional_outcome = optional_dispatcher.dispatch(
        AppMessage("sum-legacy", APP_MESSAGE_KIND_SUMMARY),
        connection_id="plain-conn",
        attempt_id="optional-receipt",
    )
    assert optional_outcome.delivered
    assert [message.message_id for message in optional_messages] == ["sum-legacy"]

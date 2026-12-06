"""Local replay for optional capability receipts.

Run from the repository root with the project virtualenv:

    .venv/bin/python example/capability_receipt_replay.py

The script creates two in-memory ``wsproto`` client/server pairs.  The old
connection negotiates both business capabilities through its receipt; the
reconnect requests the same capabilities but receives a summary-only receipt.
An image message from the old pending batch is replayed over the new
connection, while a summary message is delivered normally.
"""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from wsproto.app import (  # noqa: E402
    APP_MESSAGE_KIND_IMAGE,
    APP_MESSAGE_KIND_SUMMARY,
    CAPABILITY_FAST_IMAGE,
    CAPABILITY_SUMMARY_TABLE,
    LAYER_CAPABILITY_GRANT,
    LAYER_SUBSCRIPTION,
    AppMessage,
    BatchBacklog,
    DispatchTable,
    LocalCapabilityPair,
    MessageDispatcher,
    PendingBatch,
)

OLD_CONNECTION_ID = "duty-old-001"
NEW_CONNECTION_ID = "duty-new-002"
BATCH_ID = "batch-image-pending-7"
IMAGE_MESSAGE_ID = "img-pending-001"
SUMMARY_MESSAGE_ID = "sum-table-001"


def main() -> int:
    """Run the old/new connection replay and verify the dispatch evidence."""
    table = DispatchTable()
    dispatcher = MessageDispatcher(table)
    delivered_images: list[AppMessage] = []
    delivered_summaries: list[AppMessage] = []
    dispatcher.register_handler(APP_MESSAGE_KIND_IMAGE, delivered_images.append)
    dispatcher.register_handler(APP_MESSAGE_KIND_SUMMARY, delivered_summaries.append)

    old_pair = LocalCapabilityPair.create(
        connection_id=OLD_CONNECTION_ID,
        granted_capabilities=[CAPABILITY_FAST_IMAGE, CAPABILITY_SUMMARY_TABLE],
        dispatcher=dispatcher,
    )
    new_pair = LocalCapabilityPair.create(
        connection_id=NEW_CONNECTION_ID,
        granted_capabilities=[CAPABILITY_SUMMARY_TABLE],
        dispatcher=dispatcher,
    )

    dispatcher.subscribe(OLD_CONNECTION_ID, [APP_MESSAGE_KIND_IMAGE, APP_MESSAGE_KIND_SUMMARY])
    dispatcher.subscribe(NEW_CONNECTION_ID, [APP_MESSAGE_KIND_SUMMARY])

    print("== Handshake polling and accepted subprotocols ==")
    for label, pair in (("old", old_pair), ("new", new_pair)):
        receipt = pair.client.receipt
        assert receipt is not None
        print(
            f"{label}: connection={receipt.connection_id} "
            f"requested={list(receipt.requested_capabilities)} "
            f"accepted_subprotocol={receipt.accepted_subprotocol!r} "
            f"granted={sorted(receipt.granted_capabilities)} "
            f"receipt={receipt.receipt_id}",
        )
        print(f"{label}: raw Sec-WebSocket-Protocol offer={pair.request.subprotocols}")

    image_message = AppMessage(
        message_id=IMAGE_MESSAGE_ID,
        kind=APP_MESSAGE_KIND_IMAGE,
        payload={"image_id": "image-7", "width": 1920, "height": 1080},
        batch_id=BATCH_ID,
        origin_connection_id=OLD_CONNECTION_ID,
    )
    pending_batch = PendingBatch(
        batch_id=BATCH_ID,
        owner_connection_id=OLD_CONNECTION_ID,
        receipt=old_pair.client.receipt,
        messages=[image_message],
    )
    backlog = BatchBacklog()
    backlog.add(pending_batch)

    print("\n== Replay old pending image over the summary-only reconnect ==")
    replay_frame = new_pair.send_json_frame(image_message)
    print(f"Replayed wsproto text frame: {len(replay_frame)} bytes, first byte=0x{replay_frame[0]:02x}")
    blocked_outcome = backlog.replay_frame(
        BATCH_ID,
        new_pair.client,
        replay_frame,
        attempt_id="replay-old-image-on-new-connection",
    )
    print(table.render_attempt(blocked_outcome))

    print("\n== Summary message on the new connection ==")
    summary_message = AppMessage(
        message_id=SUMMARY_MESSAGE_ID,
        kind=APP_MESSAGE_KIND_SUMMARY,
        payload={"table": "duty-summary", "rows": 37},
        origin_connection_id=NEW_CONNECTION_ID,
    )
    summary_outcome = new_pair.deliver(
        summary_message,
        attempt_id="summary-on-new-connection",
    )[0]
    print(table.render_attempt(summary_outcome))

    print("\n== Allocate the same batch through its original old receipt ==")
    old_replay_frame = old_pair.send_json_frame(image_message)
    old_outcome = backlog.replay_frame(
        BATCH_ID,
        old_pair.client,
        old_replay_frame,
        attempt_id="replay-old-image-on-old-connection",
    )
    print(table.render_attempt(old_outcome))
    backlog.mark_allocated(BATCH_ID, OLD_CONNECTION_ID)

    print("\n== Dispatch table index ==")
    for outcome in table.outcomes:
        destination = "delivered"
        if not outcome.delivered:
            destination = f"blocked at {outcome.first_blocking_layer}"
        print(
            f"- {outcome.attempt_id}: connection={outcome.connection_id} "
            f"message={outcome.message.message_id} -> {destination}",
        )

    checks = (
        blocked_outcome.first_blocking_layer == LAYER_SUBSCRIPTION,
        LAYER_CAPABILITY_GRANT in blocked_outcome.blocking_layers,
        not blocked_outcome.delivered,
        summary_outcome.delivered,
        len(delivered_summaries) == 1,
        len(delivered_images) == 1,
        old_outcome.delivered,
        new_pair.client.receipt.granted_capabilities == frozenset(
            {CAPABILITY_SUMMARY_TABLE},
        ),
        pending_batch.receipt.connection_id == OLD_CONNECTION_ID,
        backlog.get(BATCH_ID).state == "allocated",
    )

    print("\n== Invariant checks ==")
    for index, passed in enumerate(checks, start=1):
        print(f"{index:02d}. {'PASS' if passed else 'FAIL'}")

    if not all(checks):
        print("Scenario failed: capability attribution or dispatch expectation changed.")
        return 1

    print(
        "RESULT: The old batch remains owned by the old dual-capability receipt; "
        "the reconnect stays summary-only. The image misses the new subscription "
        "layer and is also rejected by the capability-receipt layer, while the "
        "summary message is delivered.",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

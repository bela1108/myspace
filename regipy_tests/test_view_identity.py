import hashlib
import json
import os
import struct

import pytest
from click.testing import CliRunner

from regipy.cli import view_receipt
from regipy.exceptions import ViewIdentityError
from regipy.registry import RegistryHive
from regipy.view_identity import (
    ViewReceipt,
    ViewRegistry,
    build_view_receipt,
    build_view_set,
    replay_view_receipt,
    verify_receipt_file,
)


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _corrupt_system_log2(source_log_path, destination_path):
    """Flip one page-data byte in the first HvLE entry of SYSTEM_B.LOG2."""
    with open(source_log_path, "rb") as handle:
        log_data = bytearray(handle.read())
    (dirty_pages_count,) = struct.unpack_from("<I", log_data, 512 + 20)
    data_start = 512 + 40 + 8 * dirty_pages_count
    log_data[data_start] ^= 0xFF
    with open(destination_path, "wb") as handle:
        handle.write(bytes(log_data))
    return destination_path


def test_original_and_recovered_views_get_distinct_receipts(transaction_ntuser, transaction_log, tmp_path):
    recovered_path = str(tmp_path / "recovered.dat")
    original_receipt = build_view_receipt(transaction_ntuser, view_name="original")
    recovered_receipt = build_view_receipt(
        transaction_ntuser,
        [transaction_log],
        view_name="recovered",
        restored_hive_path=recovered_path,
    )

    assert original_receipt.view_id.startswith("vr1:")
    assert recovered_receipt.view_id.startswith("vr1:")
    assert original_receipt.view_id != recovered_receipt.view_id

    # The recovered receipt binds the exact applied scope of the LOG1 fixture.
    assert recovered_receipt.applied_scope.pages_applied == 132
    assert recovered_receipt.applied_scope.last_sequence == 588
    assert recovered_receipt.applied_scope.first_sequence == 566
    assert sum(log.entries_applied for log in recovered_receipt.applied_scope.logs) == 23

    # The result digest is the hash of the view bytes actually produced.
    assert recovered_receipt.result.sha256 == _sha256(recovered_path)
    assert recovered_receipt.result.readable is True
    assert RegistryHive(recovered_path).header.primary_sequence_num == 588

    # The original-only receipt identifies the untouched file and records the
    # fact that no recovery was applied (the fixture header is dirty: 567/566).
    assert original_receipt.result.sha256 == original_receipt.original.sha256
    gap_kinds = {gap.kind for gap in original_receipt.gaps}
    assert "no_logs_applied" in gap_kinds
    assert "unrecovered_dirty_hive" in gap_kinds
    assert original_receipt.applied_scope.pages_applied == 0

    # LOG1 starts exactly at the hive secondary sequence (566) and scans to
    # its normal trailing object, so a clean single-log recovery has no gaps.
    assert recovered_receipt.gaps == []


def test_minimal_difference_between_readable_views_changes_receipt(ntuser_hive, second_hive_path):
    """Two readable hives differing in ~1.4 KB must leave different receipts."""
    assert _sha256(ntuser_hive) != _sha256(second_hive_path)
    RegistryHive(ntuser_hive)  # both views are normally readable
    RegistryHive(second_hive_path)

    receipt_a = build_view_receipt(ntuser_hive, view_name="ntuser")
    receipt_b = build_view_receipt(second_hive_path, view_name="ntuser_modified")

    assert receipt_a.view_id != receipt_b.view_id
    assert receipt_a.result.sha256 != receipt_b.result.sha256
    assert receipt_a.identity_core() != receipt_b.identity_core()
    assert receipt_a.verify_view_id() and receipt_b.verify_view_id()


def test_replay_same_inputs_is_stable(transaction_system, system_tr_log_1, system_tr_log_2, tmp_path):
    output_one = str(tmp_path / "view_one.dat")
    output_two = str(tmp_path / "view_two.dat")
    receipt_one = build_view_receipt(
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=output_one,
    )
    receipt_two = build_view_receipt(
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=output_two,
    )

    assert receipt_one.view_id == receipt_two.view_id
    assert receipt_one.identity_core() == receipt_two.identity_core()
    assert receipt_one.result.sha256 == receipt_two.result.sha256

    # Re-running with the same output path reproduces the full document too
    # (no timestamps or random values are embedded).
    receipt_three = build_view_receipt(
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=output_one,
    )
    assert receipt_three.to_json() == receipt_one.to_json()

    receipt_path = tmp_path / "receipt.json"
    receipt_one.save(str(receipt_path))
    loaded = ViewReceipt.load(str(receipt_path))
    assert loaded.view_id == receipt_one.view_id
    assert loaded.verify_view_id()
    assert verify_receipt_file(str(receipt_path)) is True
    assert json.loads(receipt_path.read_text(encoding="utf-8"))["schema"] == "regipy.view_receipt/v1"

    replay = replay_view_receipt(
        receipt_one,
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=str(tmp_path / "replayed.dat"),
    )
    assert replay.matched is True, replay.mismatches
    assert replay.source_hashes_match is True
    assert replay.result_hash_match is True
    assert replay.replayed_view_id == receipt_one.view_id


def test_argument_order_does_not_change_canonical_view_identity(transaction_system, system_tr_log_1, system_tr_log_2, tmp_path):
    receipt_ab = build_view_receipt(
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=str(tmp_path / "ab.dat"),
    )
    receipt_ba = build_view_receipt(
        transaction_system,
        [system_tr_log_2, system_tr_log_1],
        restored_hive_path=str(tmp_path / "ba.dat"),
    )
    assert receipt_ab.view_id == receipt_ba.view_id
    assert receipt_ab.result.sha256 == receipt_ba.result.sha256


def test_chain_break_identity_canonical_across_argument_order(
    transaction_ntuser,
    transaction_log,
    transaction_log_2,
    tmp_path,
):
    forward = build_view_receipt(
        transaction_ntuser,
        [transaction_log, transaction_log_2],
        restored_hive_path=str(tmp_path / "chain_forward.dat"),
    )
    reversed_order = build_view_receipt(
        transaction_ntuser,
        [transaction_log_2, transaction_log],
        restored_hive_path=str(tmp_path / "chain_reversed.dat"),
    )
    assert forward.applied_scope.pages_applied == 9
    assert reversed_order.applied_scope.pages_applied == 9
    assert forward.view_id == reversed_order.view_id
    assert {gap.kind for gap in forward.gaps} == {gap.kind for gap in reversed_order.gaps}


def test_alternative_import_paths_and_aliases(ntuser_hive):
    import regipy
    from regipy.view_identity import ViewIdentity, ViewReceiptStore, build_receipt
    from regipy.view_receipt import ViewReceipt as ReceiptFromModule
    from regipy.view_receipt import build_view_receipt as build_from_receipt_module

    assert ViewIdentity is ViewReceipt
    assert ViewReceiptStore is ViewRegistry
    assert build_receipt is build_view_receipt
    assert build_from_receipt_module is build_view_receipt
    assert ReceiptFromModule is ViewReceipt
    assert regipy.ViewReceipt is ViewReceipt
    assert regipy.build_view_receipt is build_view_receipt

    receipt = build_receipt(ntuser_hive)
    assert isinstance(receipt, ReceiptFromModule)
    assert receipt.view_id.startswith("vr1:")


def test_multiple_log_combinations_coexist_in_registry(transaction_system, system_tr_log_1, system_tr_log_2, tmp_path):
    bundle_dir = str(tmp_path / "bundle")
    views_dir = str(tmp_path / "views")
    registry = build_view_set(
        transaction_system,
        {
            "original": [],
            "log1": [system_tr_log_1],
            "log1+log2": [system_tr_log_1, system_tr_log_2],
            "log2": [system_tr_log_2],
        },
        output_dir=views_dir,
        registry_dir=bundle_dir,
    )

    assert len(registry) == 4
    assert len(set(registry.view_ids())) == 4
    assert registry.by_name("original").applied_scope.pages_applied == 0
    assert registry.by_name("log1").applied_scope.pages_applied == 10
    assert registry.by_name("log2").applied_scope.pages_applied == 305
    assert registry.by_name("log1+log2").applied_scope.pages_applied == 315

    for name in ("original", "log1", "log1+log2", "log2"):
        receipt = registry.by_name(name)
        assert receipt.result.readable is True
        if name != "original":
            assert os.path.exists(receipt.result.path)
            RegistryHive(receipt.result.path)

    reloaded = ViewRegistry.load(bundle_dir)
    assert len(reloaded) == 4
    assert set(reloaded.names()) == {"original", "log1", "log1+log2", "log2"}
    assert reloaded.by_name("log1+log2").view_id == registry.by_name("log1+log2").view_id
    assert os.path.exists(os.path.join(bundle_dir, "index.json"))


def test_gaps_bind_chain_break_and_corrupt_tail(
    transaction_ntuser,
    transaction_log,
    transaction_log_2,
    transaction_system,
    system_tr_log_1,
    system_tr_log_2,
    tmp_path,
):
    # The bundled NTUSER logs do not chain: log2 holds seq 562 while log1
    # starts at 566. Content ordering applies the older log2 and records the
    # cross-log break plus the missing 563-565 range.
    gap_receipt = build_view_receipt(
        transaction_ntuser,
        [transaction_log, transaction_log_2],
        restored_hive_path=str(tmp_path / "chain_gap.dat"),
    )
    assert gap_receipt.applied_scope.pages_applied == 9
    chain_gaps = [gap for gap in gap_receipt.gaps if gap.kind == "log_chain_break"]
    assert len(chain_gaps) == 1
    details = chain_gaps[0].details
    assert details["previous_last_sequence"] == 562
    assert details["next_first_sequence"] == 566
    assert details["missing_sequence_start"] == 563
    assert details["missing_sequence_end"] == 565
    assert details["dropped_log_index"] == 0

    # A hash-corrupt second log stops scanning at entry 2111; only LOG1 applies.
    corrupt_log = _corrupt_system_log2(system_tr_log_2, str(tmp_path / "SYSTEM_B.LOG2.corrupt"))
    corrupt_receipt = build_view_receipt(
        transaction_system,
        [system_tr_log_1, corrupt_log],
        restored_hive_path=str(tmp_path / "corrupt_tail.dat"),
    )
    assert corrupt_receipt.applied_scope.pages_applied == 10
    scan_gaps = [gap for gap in corrupt_receipt.gaps if gap.kind == "log_scan_stopped"]
    assert len(scan_gaps) == 1
    assert scan_gaps[0].details["stop_reason"] == "hash_mismatch"
    assert scan_gaps[0].details["rejected_sequence"] == 2111
    corrupt_scope = [log for log in corrupt_receipt.applied_scope.logs if log.format == "hvle"][1]
    assert corrupt_scope.chain_status == "no_valid_entries"

    clean_receipt = build_view_receipt(
        transaction_system,
        [system_tr_log_1, system_tr_log_2],
        restored_hive_path=str(tmp_path / "clean.dat"),
    )
    assert corrupt_receipt.view_id != clean_receipt.view_id


def test_replay_detects_source_substitution(transaction_ntuser, transaction_log, ntuser_hive, tmp_path):
    receipt = build_view_receipt(
        transaction_ntuser,
        [transaction_log],
        restored_hive_path=str(tmp_path / "evidence.dat"),
    )

    outcome = replay_view_receipt(
        receipt,
        ntuser_hive,
        [transaction_log],
        restored_hive_path=str(tmp_path / "wrong_source_replay.dat"),
    )
    assert outcome.matched is False
    assert outcome.source_hashes_match is False
    assert any("sha256 mismatch" in mismatch for mismatch in outcome.mismatches)

    with pytest.raises(ViewIdentityError):
        replay_view_receipt(receipt, "/no/such/hive/NTUSER.DAT", [transaction_log])


def test_view_registry_name_conflict_requires_overwrite(transaction_ntuser, transaction_log, tmp_path):
    registry = ViewRegistry()
    first = build_view_receipt(transaction_ntuser, view_name="first")
    second = build_view_receipt(
        transaction_ntuser,
        [transaction_log],
        view_name="second",
        restored_hive_path=str(tmp_path / "second.dat"),
    )
    assert first.view_id != second.view_id
    registry.add(first, name="same-name")
    with pytest.raises(ViewIdentityError):
        registry.add(second, name="same-name")
    registry.add(second, name="same-name", overwrite=True)
    assert registry.by_name("same-name").view_id == second.view_id


def test_cli_view_receipt(transaction_ntuser, transaction_log, tmp_path):
    runner = CliRunner()
    receipt_path = str(tmp_path / "cli_receipt.json")
    recovered_path = str(tmp_path / "cli_recovered.dat")

    result = runner.invoke(
        view_receipt,
        [
            transaction_ntuser,
            "--log",
            transaction_log,
            "-o",
            recovered_path,
            "-r",
            receipt_path,
            "--name",
            "cli-view",
            "--replay",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "View identity: vr1:" in result.output
    assert "Replay verification: MATCH" in result.output
    assert os.path.exists(receipt_path)

    payload = json.loads(open(receipt_path, encoding="utf-8").read())
    assert payload["view_id"].startswith("vr1:")
    assert payload["view_name"] == "cli-view"
    assert payload["applied_scope"]["pages_applied"] == 132
    assert payload["result"]["sha256"] == _sha256(recovered_path)

    original_receipt_path = str(tmp_path / "cli_original.json")
    original_result = runner.invoke(
        view_receipt,
        [transaction_ntuser, "-r", original_receipt_path],
    )
    assert original_result.exit_code == 0, original_result.output
    original_payload = json.loads(open(original_receipt_path, encoding="utf-8").read())
    assert "no_logs_applied" in {gap["kind"] for gap in original_payload["gaps"]}

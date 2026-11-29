import os
from tempfile import mkdtemp

import pytest

from regipy.recovery import apply_transaction_logs
from regipy.recovery_verification import (
    ApplicationReceipt,
    VerificationStatus,
    verify_application_receipts,
)


@pytest.fixture()
def restored_transaction_ntuser(transaction_ntuser, transaction_log):
    restored_path = os.path.join(mkdtemp(), "restored.dat")
    apply_transaction_logs(transaction_ntuser, transaction_log, restored_hive_path=restored_path)
    return restored_path


def test_verify_receipts_full_application(transaction_ntuser, restored_transaction_ntuser):
    receipts = [
        ApplicationReceipt(
            receipt_id="rotate-flight",
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting",
            value_name="RotateFlight",
            expected_before=1,
            expected_after=0,
            sequence=1,
        ),
        ApplicationReceipt(
            receipt_id="run-mru",
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
            value_name="b",
            expected_before=None,
            expected_after=r"c:\Windows\System32\config\1",
            sequence=2,
        ),
    ]

    report = verify_application_receipts(transaction_ntuser, restored_transaction_ntuser, receipts)

    assert report.applied_count == 2
    assert report.not_applied_count == 0
    assert report.inaccessible_count == 0
    assert report.conflicting_receipt_count == 0
    assert all(result.reason for result in report.results)
    assert [result.receipt.receipt_id for result in report.results] == ["rotate-flight", "run-mru"]


def test_verify_receipts_partial_application(transaction_ntuser, restored_transaction_ntuser):
    receipts = [
        ApplicationReceipt(
            receipt_id="applied",
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting",
            value_name="RotateFlight",
            expected_before=1,
            expected_after=0,
        ),
        ApplicationReceipt(
            receipt_id="missing-value",
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting",
            value_name="MissingValue",
            expected_before=1,
            expected_after=2,
        ),
        ApplicationReceipt(
            receipt_id="missing-key",
            key_path=r"\Software\Microsoft\Missing\ReceiptTarget",
            value_name="State",
            expected_before=1,
            expected_after=2,
        ),
    ]

    report = verify_application_receipts(transaction_ntuser, restored_transaction_ntuser, receipts)
    results = {result.receipt.receipt_id: result for result in report.results}

    assert results["applied"].status == VerificationStatus.APPLIED
    assert results["missing-value"].status == VerificationStatus.NOT_APPLIED
    assert "declared before value" in results["missing-value"].reason
    assert results["missing-value"].observed_before.exists is False
    assert results["missing-value"].observed_after.exists is False
    assert results["missing-key"].status == VerificationStatus.NOT_APPLIED
    assert "declared before value" in results["missing-key"].reason
    assert results["missing-key"].observed_before.exists is False
    assert results["missing-key"].observed_after.exists is False
    assert results["missing-key"].observed_before.accessible is True
    assert results["missing-key"].observed_after.accessible is True
    assert report.applied_count == 1
    assert report.not_applied_count == 2
    assert report.inaccessible_count == 0


def test_verify_receipts_conflicting_overlapping_receipts(transaction_ntuser, restored_transaction_ntuser):
    target_key = r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting"
    receipts = [
        ApplicationReceipt(
            receipt_id="first-declaration",
            key_path=target_key,
            value_name="RotateFlight",
            expected_before=1,
            expected_after=0,
            sequence=1,
        ),
        ApplicationReceipt(
            receipt_id="last-declaration",
            key_path=target_key,
            value_name="RotateFlight",
            expected_before=1,
            expected_after=99,
            sequence=2,
        ),
    ]

    report = verify_application_receipts(transaction_ntuser, restored_transaction_ntuser, receipts)
    first_result, last_result = report.results

    assert report.applied_count == 0
    assert report.conflicting_receipt_count == 2
    assert first_result.status == VerificationStatus.CONFLICTING_RECEIPT
    assert last_result.status == VerificationStatus.CONFLICTING_RECEIPT
    assert first_result.conflicting_receipt_ids == ["last-declaration"]
    assert last_result.conflicting_receipt_ids == ["first-declaration"]
    assert "Overlapping receipts" in first_result.reason
    assert "Overlapping receipts" in last_result.reason
    assert first_result.observed_after.value == 0
    assert last_result.observed_after.value == 0


def test_verify_receipts_inaccessible_record(transaction_ntuser):
    inaccessible_dir = mkdtemp()
    inaccessible_hive = os.path.join(inaccessible_dir, "truncated.dat")
    with open(transaction_ntuser, "rb") as source, open(inaccessible_hive, "wb") as target:
        target.write(source.read(8192))
    receipts = [
        ApplicationReceipt(
            receipt_id="inaccessible",
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting",
            value_name="RotateFlight",
            expected_before=1,
            expected_after=0,
        )
    ]
    report = verify_application_receipts(transaction_ntuser, inaccessible_hive, receipts)

    assert report.inaccessible_count == 1
    assert report.results[0].status == VerificationStatus.INACCESSIBLE
    assert report.results[0].observed_before.accessible is True
    assert report.results[0].observed_after.accessible is False
    assert "restored hive" in report.results[0].reason
    assert report.results[0].observed_after.accessible is False


def test_verify_receipts_ordered_chain_is_reconciled(transaction_ntuser, restored_transaction_ntuser):
    target_key = r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting"
    receipts = [
        ApplicationReceipt(
            receipt_id="chain-start",
            key_path=target_key,
            value_name="RotateFlight",
            expected_before=1,
            expected_after=7,
            sequence=1,
        ),
        ApplicationReceipt(
            receipt_id="chain-end",
            key_path=target_key,
            value_name="RotateFlight",
            expected_before=7,
            expected_after=0,
            sequence=2,
        ),
    ]

    report = verify_application_receipts(transaction_ntuser, restored_transaction_ntuser, receipts)

    assert report.applied_count == 2
    assert report.conflicting_receipt_count == 0
    assert all("ordered overlapping receipt chain" in result.reason for result in report.results)


def test_verify_receipts_invalid_boolean_sequence(transaction_ntuser, restored_transaction_ntuser):
    with pytest.raises(ValueError, match="sequence"):
        ApplicationReceipt(
            key_path=r"\Software\Microsoft\Windows\CurrentVersion\Search\Flighting",
            value_name="RotateFlight",
            expected_before=1,
            expected_after=0,
            sequence=True,
        )


def test_verify_receipts_malformed_receipt(transaction_ntuser, restored_transaction_ntuser):
    report = verify_application_receipts(
        transaction_ntuser,
        restored_transaction_ntuser,
        [ApplicationReceipt(key_path="", value_name="State")],
    )

    assert report.invalid_receipt_count == 1
    assert report.results[0].status == VerificationStatus.INVALID_RECEIPT
    assert "key_path" in report.results[0].reason

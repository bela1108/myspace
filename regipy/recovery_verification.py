from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from construct import ConstructError

from regipy.exceptions import RegistryKeyNotFoundException, RegistryParsingException
from regipy.registry import DEFAULT_VALUE, RegistryHive


class VerificationStatus(str, Enum):
    APPLIED = "applied"
    NOT_APPLIED = "not_applied"
    INACCESSIBLE = "inaccessible"
    CONFLICTING_RECEIPT = "conflicting_receipt"
    INVALID_RECEIPT = "invalid_receipt"


@dataclass(frozen=True)
class ObservedValue:
    value: Any = None
    value_type: Optional[str] = None
    exists: bool = False
    accessible: bool = True
    error: Optional[str] = None


@dataclass(frozen=True)
class ApplicationReceipt:
    key_path: str
    value_name: str = DEFAULT_VALUE
    expected_before: Any = None
    expected_after: Any = None
    sequence: Optional[int] = None
    receipt_id: Optional[str] = None

    def __post_init__(self) -> None:
        if self.sequence is not None and isinstance(self.sequence, bool):
            raise ValueError("Receipt sequence must be an integer or None.")


@dataclass
class ReceiptVerificationResult:
    receipt: ApplicationReceipt
    status: VerificationStatus
    reason: str
    declared_before: Any = None
    declared_after: Any = None
    observed_before: Optional[ObservedValue] = None
    observed_after: Optional[ObservedValue] = None
    conflicting_receipt_ids: list[str] = field(default_factory=list)


@dataclass
class RecoveryVerificationReport:
    results: list[ReceiptVerificationResult]

    @property
    def applied_count(self) -> int:
        return sum(result.status == VerificationStatus.APPLIED for result in self.results)

    @property
    def not_applied_count(self) -> int:
        return sum(result.status == VerificationStatus.NOT_APPLIED for result in self.results)

    @property
    def inaccessible_count(self) -> int:
        return sum(result.status == VerificationStatus.INACCESSIBLE for result in self.results)

    @property
    def conflicting_receipt_count(self) -> int:
        return sum(result.status == VerificationStatus.CONFLICTING_RECEIPT for result in self.results)

    @property
    def invalid_receipt_count(self) -> int:
        return sum(result.status == VerificationStatus.INVALID_RECEIPT for result in self.results)


def _read_observed_value(registry_hive: RegistryHive, key_path: str, value_name: str) -> ObservedValue:
    try:
        key = registry_hive.get_key(key_path)
        for value in key.iter_values(as_json=True, trim_values=False):
            if value.name == value_name:
                return ObservedValue(value=value.value, value_type=value.value_type, exists=True)
        return ObservedValue(exists=False)
    except RegistryKeyNotFoundException:
        return ObservedValue(exists=False)
    except (RegistryParsingException, ValueError, TypeError) as ex:
        return ObservedValue(accessible=False, error=str(ex))


def _observed_matches(observed_value: ObservedValue, expected_value: Any) -> bool:
    if not observed_value.accessible:
        return False
    if expected_value is None:
        return not observed_value.exists or observed_value.value is None
    return observed_value.exists and observed_value.value == expected_value


def _receipt_identifier(index: int, receipt: ApplicationReceipt) -> str:
    return receipt.receipt_id or f"receipt-{index + 1}"


def _validate_receipt(receipt: ApplicationReceipt) -> Optional[str]:
    key_path = getattr(receipt, "key_path", None)
    if not isinstance(key_path, str) or not key_path.strip():
        return "Receipt key_path must be a non-empty string."
    value_name = getattr(receipt, "value_name", None)
    if not isinstance(value_name, str) or not value_name:
        return "Receipt value_name must be a non-empty string."
    if receipt.sequence is not None and (isinstance(receipt.sequence, bool) or not isinstance(receipt.sequence, int)):
        return "Receipt sequence must be an integer or None."
    return None


def _receipt_target(receipt: ApplicationReceipt) -> tuple[str, str]:
    return receipt.key_path.lower(), receipt.value_name.lower()


def _ordered_group(group: Sequence[tuple[int, ApplicationReceipt]]) -> list[tuple[int, ApplicationReceipt]]:
    sequences = [receipt.sequence for _, receipt in group]
    if all(sequence is not None for sequence in sequences):
        return sorted(group, key=lambda item: item[1].sequence)
    return list(group)


def _same_declaration(first: ApplicationReceipt, second: ApplicationReceipt) -> bool:
    return (
        first.expected_before == second.expected_before
        and first.expected_after == second.expected_after
        and first.sequence == second.sequence
    )


def _chain_conflict_reason(group: Sequence[tuple[int, ApplicationReceipt]]) -> Optional[str]:
    sequences = [receipt.sequence for _, receipt in group]
    if any(sequence is not None for sequence in sequences) and any(sequence is None for sequence in sequences):
        return "Overlapping receipts mix explicit and implicit sequence declarations."

    declared_sequences = [sequence for sequence in sequences if sequence is not None]
    if len(declared_sequences) != len(set(declared_sequences)):
        non_duplicate_pairs = [
            (_receipt_identifier(first_index, first), _receipt_identifier(second_index, second))
            for first_index, first in group
            for second_index, second in group
            if first_index < second_index and first.sequence == second.sequence and not _same_declaration(first, second)
        ]
        if non_duplicate_pairs:
            return "Overlapping receipts declare different operations at the same sequence."

    unique_group: list[tuple[int, ApplicationReceipt]] = []
    for item in group:
        if not any(_same_declaration(item[1], existing[1]) for existing in unique_group):
            unique_group.append(item)

    ordered_group = _ordered_group(unique_group)
    for index, (_, current) in enumerate(ordered_group):
        if index > 0 and current.expected_before != ordered_group[index - 1][1].expected_after:
            return "Overlapping receipts do not connect in declared order: an after value is not the next before value."
    return None


def _verify_single_receipt(
    receipt: ApplicationReceipt,
    observed_before: ObservedValue,
    observed_after: ObservedValue,
    chain_reconciled: bool = False,
) -> ReceiptVerificationResult:
    result = ReceiptVerificationResult(
        receipt=receipt,
        status=VerificationStatus.NOT_APPLIED,
        reason="",
        declared_before=receipt.expected_before,
        declared_after=receipt.expected_after,
        observed_before=observed_before,
        observed_after=observed_after,
    )

    if not observed_before.accessible or not observed_after.accessible:
        inaccessible_side = "original hive" if not observed_before.accessible else "restored hive"
        error = observed_before.error if not observed_before.accessible else observed_after.error
        result.status = VerificationStatus.INACCESSIBLE
        result.reason = f"The target record could not be read from the {inaccessible_side}: {error}"
        return result

    before_matches = _observed_matches(observed_before, receipt.expected_before)
    after_matches = _observed_matches(observed_after, receipt.expected_after)

    if before_matches and after_matches:
        result.status = VerificationStatus.APPLIED
        result.reason = (
            "The receipt was reconciled in an ordered overlapping receipt chain."
            if chain_reconciled
            else "The restored hive contains the declared after value at the target key."
        )
        return result

    if not before_matches:
        result.reason = (
            "The receipt did not land on the expected key because the original hive does not contain the declared before value."
        )
    elif not after_matches:
        result.reason = (
            "The receipt did not land on the expected key because the restored hive does not contain the declared after value."
        )
    return result


def _inaccessible_result(receipt: ApplicationReceipt, side: str, error: str) -> ReceiptVerificationResult:
    inaccessible_value = ObservedValue(accessible=False, error=error)
    if side == "original":
        observed_before = inaccessible_value
        observed_after = ObservedValue(accessible=False, error="Original hive was not readable.")
    else:
        observed_before = ObservedValue(exists=False)
        observed_after = inaccessible_value

    return ReceiptVerificationResult(
        receipt=receipt,
        status=VerificationStatus.INACCESSIBLE,
        reason=f"The target record could not be read from the {side} hive: {error}",
        declared_before=receipt.expected_before,
        declared_after=receipt.expected_after,
        observed_before=observed_before,
        observed_after=observed_after,
    )


def verify_application_receipts(
    original_hive_path: str,
    restored_hive_path: str,
    receipts: Iterable[ApplicationReceipt],
) -> RecoveryVerificationReport:
    """Read-only verification of caller-provided registry application receipts.

    Receipt order is preserved. Overlapping receipts for the same key and value
    are reconciled by their declared sequence and contents; a disagreement is
    reported as a conflict instead of selecting the last receipt as truth.
    """
    receipt_list = list(receipts)
    results_by_index: dict[int, ReceiptVerificationResult] = {}

    try:
        original_hive = RegistryHive(original_hive_path)
    except (ConstructError, OSError, RegistryParsingException, ValueError) as ex:
        return RecoveryVerificationReport(
            results=[_inaccessible_result(receipt, "original", str(ex)) for receipt in receipt_list]
        )

    try:
        restored_hive = RegistryHive(restored_hive_path)
    except (ConstructError, OSError, RegistryParsingException, ValueError) as ex:
        return RecoveryVerificationReport(
            results=[_inaccessible_result(receipt, "restored", str(ex)) for receipt in receipt_list]
        )

    for index, receipt in enumerate(receipt_list):
        validation_error = _validate_receipt(receipt)
        if validation_error:
            results_by_index[index] = ReceiptVerificationResult(
                receipt=receipt,
                status=VerificationStatus.INVALID_RECEIPT,
                reason=validation_error,
                declared_before=getattr(receipt, "expected_before", None),
                declared_after=getattr(receipt, "expected_after", None),
            )
            continue
        results_by_index[index] = ReceiptVerificationResult(
            receipt=receipt,
            status=VerificationStatus.NOT_APPLIED,
            reason="",
            declared_before=receipt.expected_before,
            declared_after=receipt.expected_after,
        )

    valid_receipts = [
        (index, receipt)
        for index, receipt in enumerate(receipt_list)
        if results_by_index.get(index) is not None and results_by_index[index].status == VerificationStatus.NOT_APPLIED
    ]

    groups: dict[tuple[str, str], list[tuple[int, ApplicationReceipt]]] = {}
    for index, receipt in valid_receipts:
        groups.setdefault(_receipt_target(receipt), []).append((index, receipt))

    for valid_group in groups.values():
        if not valid_group:
            continue

        first_receipt = valid_group[0][1]
        observed_before = _read_observed_value(original_hive, first_receipt.key_path, first_receipt.value_name)
        observed_after = _read_observed_value(restored_hive, first_receipt.key_path, first_receipt.value_name)
        conflict_reason = _chain_conflict_reason(valid_group)
        identifiers = [_receipt_identifier(index, receipt) for index, receipt in valid_group]

        for index, receipt in valid_group:
            result = results_by_index[index]
            result.observed_before = observed_before
            result.observed_after = observed_after

            if conflict_reason:
                result.status = VerificationStatus.CONFLICTING_RECEIPT
                result.reason = f"{conflict_reason} No receipt in the overlap was selected as truth: {', '.join(identifiers)}."
                result.conflicting_receipt_ids = [
                    identifier for identifier in identifiers if identifier != _receipt_identifier(index, receipt)
                ]
                continue

            if not observed_before.accessible or not observed_after.accessible:
                inaccessible_side = "original hive" if not observed_before.accessible else "restored hive"
                error = observed_before.error if not observed_before.accessible else observed_after.error
                result.status = VerificationStatus.INACCESSIBLE
                result.reason = f"The target record could not be read from the {inaccessible_side}: {error}"
                continue

            ordered_group = _ordered_group(valid_group)
            unique_group: list[tuple[int, ApplicationReceipt]] = []
            for item in ordered_group:
                if not any(_same_declaration(item[1], existing[1]) for existing in unique_group):
                    unique_group.append(item)

            chain_reconciled = (
                len(unique_group) > 1
                and _observed_matches(observed_before, unique_group[0][1].expected_before)
                and _observed_matches(observed_after, unique_group[-1][1].expected_after)
            )

            if chain_reconciled:
                result.status = VerificationStatus.APPLIED
                result.reason = "The receipt was reconciled in an ordered overlapping receipt chain."
                continue

            single_result = _verify_single_receipt(receipt, observed_before, observed_after)
            result.status = single_result.status
            result.reason = single_result.reason

    return RecoveryVerificationReport(results=[results_by_index[index] for index, _ in enumerate(receipt_list)])

"""Offline rehearsal for JSON-Patch-configured protected-statistics budgets.

Domain context
--------------
The fictional research-archive (研究归档) service hosts protected statistical
queries over archived research data.  Query capacity is measured in fictional
quota units (FQU).  The budget ledger is a plain JSON document and every
budget change is proposed as an RFC 6902 JSON Patch draft.

All budget arithmetic uses decimal.Decimal (loaded from JSON with
parse_float=Decimal or constructed from strings/ints).  Python float budget
values are rejected so that reallocation and carry-over math stays exact and
reproducible.

The offline rehearsal has three validation layers:

1. Patch mechanics -- each operation is applied one at a time through
   jsonpatch on a deep copy of the ledger.  RFC 6902 test operations are
   operation-before preconditions; a failed test (or any other operation)
   aborts the draft and leaves the caller's ledger untouched.
2. Item legality -- per-account decimal invariants: non-negative money paths,
   carry-over bounded by the previous period's unused quota (times the
   configured ratio), and revocation only for drafts still in draft status
   (not yet effective).  Recognised cross-account moves are traced as paired
   debit/credit deltas.
3. Total contract -- a configurable TotalContract checks the aggregate result:
   the current-period total cap over account grant values and the carry-over
   cap over account carryover values.

A draft may therefore be legal operation-by-operation while still violating
the total contract.  Rehearsal is side-effect free with respect to approvals;
commit_draft records exactly one approval consumption only after a draft
passes all layers and its patch has been applied.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Mapping

import jsonpatch
from jsonpatch import JsonPatchException
from jsonpointer import JsonPointerException

#: Quantization used for every monetary/quota amount (two decimal places).
MONEY_QUANTUM = Decimal("0.01")

#: Decimal zero with the standard money scale.
ZERO = Decimal("0.00")

#: Decimal one, used as the default carry-over ratio.
ONE = Decimal("1.00")

# Draft lifecycle statuses.
STATUS_DRAFT = "draft"
STATUS_EFFECTIVE = "effective"
STATUS_REVOKED = "revoked"

# Issue / violation codes (stable strings used by acceptance and tests).
CODE_PATCH_FAILED = "PATCH_OPERATION_FAILED"
CODE_NEGATIVE_AMOUNT = "NEGATIVE_BUDGET_AMOUNT"
CODE_CARRY_EXCEEDS_UNUSED = "CARRYOVER_EXCEEDS_UNUSED"
CODE_REVOKE_NOT_DRAFT = "REVOKE_NOT_DRAFT"
CODE_PERIOD_TOTAL_EXCEEDED = "PERIOD_TOTAL_EXCEEDED"
CODE_CARRY_TOTAL_EXCEEDED = "CARRYOVER_TOTAL_EXCEEDED"

_ACCOUNT_MONEY_PATH = re.compile(
    r"^/accounts/(?P<account>[^/]+)/(?P<field>grant|carryover|used|balance)$")
_DRAFT_STATUS_PATH = re.compile(r"^/drafts/(?P<draft>[^/]+)/status$")


class BudgetRehearsalError(Exception):
    """Base class for budget rehearsal failures."""


class BudgetDecimalError(BudgetRehearsalError):
    """A budget value cannot be handled as an exact decimal value."""


class DraftFormatError(BudgetRehearsalError):
    """A draft or contract document is structurally invalid."""


# ---------------------------------------------------------------------------
# Decimal helpers and JSON loading
# ---------------------------------------------------------------------------


def to_decimal(value: Any, *, what: str = "budget value") -> Decimal:
    """Convert a decimal-ish value to Decimal.

    Decimal, int and decimal str inputs are accepted.  float inputs are
    deliberately rejected: budget values must never pass through binary
    floating point.
    """
    if isinstance(value, bool):
        raise BudgetDecimalError(f"{what} must be a decimal number, got bool")
    if isinstance(value, Decimal):
        return value
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        raise BudgetDecimalError(
            f"{what} is a binary float ({value!r}); use a decimal JSON "
            "literal (for example 1200.00), a string, or Decimal")
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise BudgetDecimalError(f"{what} is an empty string")
        try:
            return Decimal(text)
        except InvalidOperation as exc:
            raise BudgetDecimalError(
                f"{what} is not a decimal value: {value!r}") from exc
    raise BudgetDecimalError(
        f"unsupported decimal {what} type: {type(value).__name__}")


def money(value: Any, *, what: str = "budget amount") -> Decimal:
    """Convert value to a two-place Decimal money amount."""
    return to_decimal(value, what=what).quantize(MONEY_QUANTUM)


def loads_decimal(text: str) -> Any:
    """Parse JSON text so that every fractional number becomes Decimal."""
    return json.loads(text, parse_float=Decimal)


def load_json_decimal(path: str | Path) -> Any:
    """Load a JSON file with fractional numbers kept as Decimal."""
    return loads_decimal(Path(path).read_text(encoding="utf-8"))


def decimal_to_jsonable(value: Any) -> Any:
    """Recursively convert Decimal values to plain decimal strings."""
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, Mapping):
        return {str(key): decimal_to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [decimal_to_jsonable(item) for item in value]
    return value


def dump_json_decimal(obj: Any, *, indent: int = 2) -> str:
    """Serialize a report-like object; decimals render as decimal strings."""
    return json.dumps(decimal_to_jsonable(obj), ensure_ascii=False,
                      indent=indent) + chr(10)


_MISSING = object()


def read_path(doc: Any, path: str) -> Any:
    """Read an RFC 6901 pointer value, returning _MISSING when absent."""
    try:
        return jsonpatch.JsonPointer(path).get(doc)
    except (JsonPointerException, KeyError, IndexError, TypeError, ValueError):
        return _MISSING


# ---------------------------------------------------------------------------
# Contract, draft and totals
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TotalContract:
    """Configurable aggregate limits enforced by the offline rehearsal.

    period_total_cap bounds the sum of account grant values (the fresh
    current-period allocation).  carryover_total_cap bounds the sum of account
    carryover values (quotas carried in from the previous period).
    carryover_ratio_max optionally bounds each account carry-over as a
    fraction of its recorded previous-period unused quota.
    """

    contract_id: str
    period: str
    period_total_cap: Decimal
    carryover_total_cap: Decimal
    carryover_ratio_max: Decimal = ONE

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TotalContract":
        if not isinstance(data, Mapping):
            raise DraftFormatError("total contract must be a JSON object")
        try:
            return cls(
                contract_id=str(data["contract_id"]),
                period=str(data["period"]),
                period_total_cap=money(
                    data["period_total_cap"], what="period_total_cap"),
                carryover_total_cap=money(
                    data["carryover_total_cap"], what="carryover_total_cap"),
                carryover_ratio_max=to_decimal(
                    data.get("carryover_ratio_max", "1.00"),
                    what="carryover_ratio_max"),
            )
        except KeyError as exc:
            raise DraftFormatError(
                "total contract missing required member "
                f"{exc.args[0]!r}") from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "period": self.period,
            "period_total_cap": format(self.period_total_cap, "f"),
            "carryover_total_cap": format(self.carryover_total_cap, "f"),
            "carryover_ratio_max": format(self.carryover_ratio_max, "f"),
        }


@dataclass
class Draft:
    """A named JSON Patch proposal against the budget ledger."""

    draft_id: str
    title: str
    ops: list[dict[str, Any]]
    description: str = ""
    source_path: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any], *,
                  source_path: str | None = None) -> "Draft":
        if not isinstance(data, Mapping):
            raise DraftFormatError("draft document must be a JSON object")
        ops = data.get("patch", data.get("operations"))
        if not isinstance(ops, list) or not ops:
            raise DraftFormatError(
                "draft requires a non-empty 'patch' array of JSON Patch ops")
        draft_id = data.get("draft_id")
        if not draft_id:
            raise DraftFormatError("draft requires a 'draft_id' member")
        return cls(
            draft_id=str(draft_id),
            title=str(data.get("title") or draft_id),
            ops=[dict(op) for op in ops],
            description=str(data.get("description", "")),
            source_path=source_path,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Draft":
        path = Path(path)
        return cls.from_dict(load_json_decimal(path), source_path=str(path))


@dataclass(frozen=True)
class AccountTotals:
    account_id: str
    grant: Decimal
    carryover: Decimal
    used: Decimal


@dataclass(frozen=True)
class BudgetTotals:
    period: str | None
    period_total: Decimal
    carryover_total: Decimal
    used_total: Decimal
    accounts: Mapping[str, AccountTotals]

    def to_dict(self) -> dict[str, Any]:
        return {
            "period": self.period,
            "period_total": format(self.period_total, "f"),
            "carryover_total": format(self.carryover_total, "f"),
            "used_total": format(self.used_total, "f"),
            "accounts": {
                account_id: {
                    "grant": format(item.grant, "f"),
                    "carryover": format(item.carryover, "f"),
                    "used": format(item.used, "f"),
                }
                for account_id, item in self.accounts.items()
            },
        }


def compute_totals(ledger: Mapping[str, Any]) -> BudgetTotals:
    """Sum the decimal budget components of every account."""
    accounts = ledger.get("accounts")
    if not isinstance(accounts, Mapping):
        raise BudgetRehearsalError("budget ledger has no 'accounts' object")

    per_account: dict[str, AccountTotals] = {}
    period_total = ZERO
    carryover_total = ZERO
    used_total = ZERO
    for account_id, account in accounts.items():
        if not isinstance(account, Mapping):
            raise BudgetRehearsalError(
                f"account {account_id!r} must be a JSON object")
        grant = money(account.get("grant", ZERO),
                      what=f"accounts.{account_id}.grant")
        carryover = money(account.get("carryover", ZERO),
                          what=f"accounts.{account_id}.carryover")
        used = money(account.get("used", ZERO),
                     what=f"accounts.{account_id}.used")
        per_account[str(account_id)] = AccountTotals(
            str(account_id), grant, carryover, used)
        period_total += grant
        carryover_total += carryover
        used_total += used

    period_info = ledger.get("period")
    current_period = (period_info.get("current")
                      if isinstance(period_info, Mapping) else None)
    return BudgetTotals(
        period=str(current_period) if current_period is not None else None,
        period_total=period_total.quantize(MONEY_QUANTUM),
        carryover_total=carryover_total.quantize(MONEY_QUANTUM),
        used_total=used_total.quantize(MONEY_QUANTUM),
        accounts=per_account,
    )


# ---------------------------------------------------------------------------
# Rehearsal report model
# ---------------------------------------------------------------------------


@dataclass
class OperationStep:
    index: int
    op: Mapping[str, Any]
    op_name: str
    path: str
    status: str
    detail: str = ""
    before: Any = None
    after: Any = None
    has_before: bool = False
    has_after: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "op": decimal_to_jsonable(dict(self.op)),
            "op_name": self.op_name,
            "path": self.path,
            "status": self.status,
            "detail": self.detail,
            "before": decimal_to_jsonable(self.before) if self.has_before else None,
            "after": decimal_to_jsonable(self.after) if self.has_after else None,
        }


@dataclass
class ItemIssue:
    code: str
    message: str
    op_index: int | None = None
    path: str | None = None
    actual: str | None = None
    limit: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "op_index": self.op_index,
            "path": self.path,
            "actual": self.actual,
            "limit": self.limit,
        }


@dataclass
class ContractViolation:
    code: str
    message: str
    path: str
    actual: str
    limit: str
    excess: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "actual": self.actual,
            "limit": self.limit,
            "excess": self.excess,
        }


@dataclass(frozen=True)
class TransferTrace:
    """A recognised cross-account quota move (paired debit/credit)."""

    source: str
    target: str
    amount: Decimal
    field: str
    debit_op: int
    credit_op: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "amount": format(self.amount, "f"),
            "field": self.field,
            "debit_op": self.debit_op,
            "credit_op": self.credit_op,
        }


@dataclass
class RehearsalReport:
    draft_id: str
    contract_id: str
    accepted: bool
    patch_applied: bool
    steps: list[OperationStep]
    item_issues: list[ItemIssue]
    contract_violations: list[ContractViolation]
    transfers: list[TransferTrace]
    before_totals: BudgetTotals
    after_totals: BudgetTotals | None
    result_state: dict[str, Any] | None
    failure: str | None = None
    test_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "draft_id": self.draft_id,
            "contract_id": self.contract_id,
            "accepted": self.accepted,
            "patch_applied": self.patch_applied,
            "test_count": self.test_count,
            "failure": self.failure,
            "before_totals": self.before_totals.to_dict(),
            "after_totals": self.after_totals.to_dict()
            if self.after_totals else None,
            "transfers": [item.to_dict() for item in self.transfers],
            "item_issues": [item.to_dict() for item in self.item_issues],
            "contract_violations": [
                item.to_dict() for item in self.contract_violations],
            "steps": [step.to_dict() for step in self.steps],
        }


# ---------------------------------------------------------------------------
# Contract evaluation and item-level validation
# ---------------------------------------------------------------------------


def evaluate_contract(ledger: Mapping[str, Any],
                      contract: TotalContract) -> list[ContractViolation]:
    """Check aggregate totals against the configurable total contract."""
    totals = compute_totals(ledger)
    violations: list[ContractViolation] = []

    if totals.period_total > contract.period_total_cap:
        excess = (totals.period_total - contract.period_total_cap).quantize(
            MONEY_QUANTUM)
        violations.append(ContractViolation(
            code=CODE_PERIOD_TOTAL_EXCEEDED,
            message=(
                f"current-period total {totals.period_total} exceeds "
                f"period_total_cap {contract.period_total_cap} "
                f"(excess {excess})"),
            path="/accounts",
            actual=format(totals.period_total, "f"),
            limit=format(contract.period_total_cap, "f"),
            excess=format(excess, "f"),
        ))

    if totals.carryover_total > contract.carryover_total_cap:
        excess = (totals.carryover_total - contract.carryover_total_cap).quantize(
            MONEY_QUANTUM)
        violations.append(ContractViolation(
            code=CODE_CARRY_TOTAL_EXCEEDED,
            message=(
                f"total carry-over {totals.carryover_total} exceeds "
                f"carryover_total_cap {contract.carryover_total_cap} "
                f"(excess {excess})"),
            path="/accounts/*/carryover",
            actual=format(totals.carryover_total, "f"),
            limit=format(contract.carryover_total_cap, "f"),
            excess=format(excess, "f"),
        ))

    return violations


def _last_op_index_for_path(steps: list[OperationStep], path: str) -> int | None:
    for step in reversed(steps):
        if step.path == path:
            return step.index
    return None


def _step_money_delta(step: OperationStep) -> tuple[Decimal, Decimal] | None:
    if not step.has_before or not step.has_after:
        return None
    try:
        before = money(step.before, what=f"op {step.index} before value")
        after = money(step.after, what=f"op {step.index} after value")
    except BudgetDecimalError:
        return None
    return before, after


def extract_transfers(steps: list[OperationStep]) -> list[TransferTrace]:
    """Pair equal-and-opposite money deltas into cross-account moves.

    Only mutations of /accounts/<id>/<money-field> are considered.  A debit
    delta and a credit delta of the same magnitude and field are paired as
    one cross-account transfer.  Unpaired changes (for example a
    supplemental appropriation) are left to the contract layer.
    """
    mutations: list[tuple[int, str, str, Decimal]] = []
    for step in steps:
        if step.op_name not in ("replace", "add"):
            continue
        match = _ACCOUNT_MONEY_PATH.match(step.path)
        if match is None:
            continue
        delta_pair = _step_money_delta(step)
        if delta_pair is None:
            continue
        before, after = delta_pair
        delta = after - before
        if delta == ZERO:
            continue
        mutations.append((
            step.index,
            match.group("account"),
            match.group("field"),
            delta,
        ))

    used: set[int] = set()
    transfers: list[TransferTrace] = []
    for debit_index, source, field, delta in mutations:
        if delta >= ZERO or debit_index in used:
            continue
        amount = (-delta).quantize(MONEY_QUANTUM)
        for credit_index, target, credit_field, credit_delta in mutations:
            if credit_index in used or credit_field != field:
                continue
            if credit_delta == amount:
                transfers.append(TransferTrace(
                    source=source, target=target, amount=amount, field=field,
                    debit_op=debit_index, credit_op=credit_index))
                used.add(debit_index)
                used.add(credit_index)
                break
    return transfers


def validate_item_rules(base: Mapping[str, Any],
                       contract: TotalContract,
                       steps: list[OperationStep],
                       result: Mapping[str, Any]) -> list[ItemIssue]:
    """Check per-operation / per-account legality (not aggregate caps)."""
    issues: list[ItemIssue] = []

    # Every observed post-operation money value must stay non-negative, which
    # also proves a cross-account debit never overdraws the source account at
    # the intermediate step where the debit happens.
    for step in steps:
        if step.op_name not in ("replace", "add") or not step.path:
            continue
        match = _ACCOUNT_MONEY_PATH.match(step.path)
        if match is None or not step.has_after:
            continue
        amount = money(step.after, what=step.path)
        if amount < ZERO:
            issues.append(ItemIssue(
                code=CODE_NEGATIVE_AMOUNT,
                message=(
                    f"operation {step.index} sets {step.path} to negative "
                    f"amount {amount}"),
                op_index=step.index, path=step.path,
                actual=format(amount, "f"), limit="0.00",
            ))

    accounts = result.get("accounts", {})
    if isinstance(accounts, Mapping):
        for account_id, account in accounts.items():
            if not isinstance(account, Mapping):
                continue
            for field in ("grant", "carryover", "used", "balance"):
                if field not in account:
                    continue
                amount = money(account[field],
                               what=f"/accounts/{account_id}/{field}")
                if amount < ZERO:
                    issues.append(ItemIssue(
                        code=CODE_NEGATIVE_AMOUNT,
                        message=(
                            f"account {account_id} field {field} is negative "
                            f"({amount}) in the resulting ledger"),
                        path=f"/accounts/{account_id}/{field}",
                        actual=format(amount, "f"), limit="0.00",
                    ))

    # Carry-over per account is bounded by the previous period's unused
    # quota, optionally scaled by the contract ratio.  The aggregate cap is
    # evaluated separately by the total contract.
    period_info = base.get("period")
    previous_period = (period_info.get("previous")
                      if isinstance(period_info, Mapping) else None)
    carry_book = base.get("carryover_ledger", {})
    previous_book = (carry_book.get(str(previous_period), {})
                     if isinstance(carry_book, Mapping) else {})
    if isinstance(accounts, Mapping):
        for account_id, account in accounts.items():
            if not isinstance(account, Mapping):
                continue
            carryover = money(account.get("carryover", ZERO),
                              what=f"/accounts/{account_id}/carryover")
            path = f"/accounts/{account_id}/carryover"
            entry = (previous_book.get(str(account_id))
                     if isinstance(previous_book, Mapping) else None)
            if not isinstance(entry, Mapping) or "unused" not in entry:
                if carryover > ZERO:
                    issues.append(ItemIssue(
                        code=CODE_CARRY_EXCEEDS_UNUSED,
                        message=(
                            f"account {account_id} carries {carryover} into "
                            f"{contract.period} but no previous-period unused "
                            f"quota is recorded for {previous_period}"),
                        op_index=_last_op_index_for_path(steps, path),
                        path=path, actual=format(carryover, "f"),
                        limit="0.00",
                    ))
                continue
            unused = money(entry["unused"],
                            what=f"carryover_ledger.{previous_period}."
                                 f"{account_id}.unused")
            allowed = (unused * contract.carryover_ratio_max).quantize(
                MONEY_QUANTUM)
            if carryover > allowed:
                issues.append(ItemIssue(
                    code=CODE_CARRY_EXCEEDS_UNUSED,
                    message=(
                        f"account {account_id} carry-over {carryover} exceeds "
                        f"previous-period unused {unused} times ratio "
                        f"{contract.carryover_ratio_max} (allowed {allowed})"),
                    op_index=_last_op_index_for_path(steps, path),
                    path=path, actual=format(carryover, "f"),
                    limit=format(allowed, "f"),
                ))

    # Revocation is only legal for drafts that have not yet taken effect.
    for step in steps:
        if step.op_name not in ("replace", "add") or not step.path:
            continue
        match = _DRAFT_STATUS_PATH.match(step.path)
        if match is None:
            continue
        revoked = step.has_after and str(step.after) == STATUS_REVOKED
        if not revoked:
            continue
        before_status = step.before if step.has_before else None
        if before_status != STATUS_DRAFT:
            issues.append(ItemIssue(
                code=CODE_REVOKE_NOT_DRAFT,
                message=(
                    f"operation {step.index} revokes draft "
                    f"{match.group('draft')!r} whose status before the op was "
                    f"{before_status!r}; only {STATUS_DRAFT!r} drafts "
                    "(not yet effective) may be revoked"),
                op_index=step.index, path=step.path,
                actual=str(before_status), limit=STATUS_DRAFT,
            ))

    return issues


# ---------------------------------------------------------------------------
# Offline rehearsal and approval-gated commit
# ---------------------------------------------------------------------------


def rehearse(ledger: Mapping[str, Any], draft: Draft,
             contract: TotalContract) -> RehearsalReport:
    """Rehearse draft against ledger under contract.

    The caller's ledger is never modified.  The returned report is accepted
    only when the patch applies completely (including every test), all item
    rules pass and the total contract holds.
    """
    if not isinstance(ledger, Mapping):
        raise BudgetRehearsalError("ledger must be a JSON object")

    base = copy.deepcopy(dict(ledger))
    report = RehearsalReport(
        draft_id=draft.draft_id,
        contract_id=contract.contract_id,
        accepted=False,
        patch_applied=False,
        steps=[],
        item_issues=[],
        contract_violations=[],
        transfers=[],
        before_totals=compute_totals(base),
        after_totals=None,
        result_state=None,
    )

    working = copy.deepcopy(base)
    for index, raw_op in enumerate(draft.ops):
        op = copy.deepcopy(raw_op)
        op_name = str(op.get("op", ""))
        path = str(op.get("path", ""))
        before = read_path(working, path) if path else _MISSING
        step = OperationStep(
            index=index, op=op, op_name=op_name, path=path,
            status="applied",
            before=None if before is _MISSING else before,
            has_before=before is not _MISSING,
        )
        if op_name == "test":
            report.test_count += 1

        try:
            working = jsonpatch.apply_patch(working, [op])
        except (JsonPatchException, JsonPointerException) as exc:
            step.status = "failed"
            step.detail = f"{type(exc).__name__}: {exc}"
            report.steps.append(step)
            report.failure = (
                f"operation {index} ({op_name} {path}) failed: {step.detail}")
            break

        after = read_path(working, path) if path else _MISSING
        step.after = None if after is _MISSING else after
        step.has_after = after is not _MISSING
        step.status = "test-passed" if op_name == "test" else "applied"
        report.steps.append(step)
    else:
        report.patch_applied = True

    if report.patch_applied:
        report.result_state = working
        report.after_totals = compute_totals(working)
        report.transfers = extract_transfers(report.steps)
        report.item_issues = validate_item_rules(
            base, contract, report.steps, working)
        report.contract_violations = evaluate_contract(working, contract)

    report.accepted = (
        report.patch_applied
        and not report.item_issues
        and not report.contract_violations
    )
    return report


@dataclass
class ApprovalEvent:
    seq: int
    draft_id: str
    period: str | None
    period_total: str
    carryover_total: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "draft_id": self.draft_id,
            "period": self.period,
            "period_total": self.period_total,
            "carryover_total": self.carryover_total,
        }


class ApprovalBook:
    """Approval consumption ledger.

    Offline rehearsal never receives or touches this book.  A committed
    draft consumes exactly one approval event, atomically after the full
    patch has been applied and validated; rejected or failed drafts consume
    nothing.
    """

    def __init__(self) -> None:
        self.consumed = 0
        self.events: list[ApprovalEvent] = []

    def consume(self, draft_id: str, totals: BudgetTotals) -> ApprovalEvent:
        self.consumed += 1
        event = ApprovalEvent(
            seq=self.consumed,
            draft_id=draft_id,
            period=totals.period,
            period_total=format(totals.period_total, "f"),
            carryover_total=format(totals.carryover_total, "f"),
        )
        self.events.append(event)
        return event

    def to_dict(self) -> dict[str, Any]:
        return {
            "consumed": self.consumed,
            "events": [event.to_dict() for event in self.events],
        }


@dataclass
class CommitResult:
    committed: bool
    ledger: dict[str, Any] | None
    report: RehearsalReport
    approval: ApprovalEvent | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "committed": self.committed,
            "approval": self.approval.to_dict() if self.approval else None,
            "report": self.report.to_dict(),
        }


def commit_draft(ledger: Mapping[str, Any], draft: Draft,
                 contract: TotalContract, approvals: ApprovalBook,
                 *, register_effective: bool = True) -> CommitResult:
    """Rehearse and, only when accepted, apply the patch and consume approval.

    The input ledger is not mutated.  On rejection no approval is consumed
    and no ledger is returned.
    """
    report = rehearse(ledger, draft, contract)
    if not report.accepted:
        return CommitResult(committed=False, ledger=None, report=report)

    committed_ledger = jsonpatch.apply_patch(ledger, draft.ops)
    totals = compute_totals(committed_ledger)
    approval = approvals.consume(draft.draft_id, totals)

    if register_effective:
        registry = committed_ledger.setdefault("drafts", {})
        if isinstance(registry, dict):
            registry[draft.draft_id] = {
                "status": STATUS_EFFECTIVE,
                "title": draft.title,
                "approval_seq": approval.seq,
            }
    return CommitResult(committed=True, ledger=committed_ledger,
                        report=report, approval=approval)


# ---------------------------------------------------------------------------
# Draft authoring helper (emits guarded JSON Patch operations)
# ---------------------------------------------------------------------------


class DraftBuilder:
    """Build a decimal JSON Patch draft with operation-before test guards.

    The builder keeps a simulated copy of the ledger so guard values and
    resulting amounts are computed exactly with Decimal.  It is the
    programmatic counterpart of the hand-authored scenario files.
    """

    def __init__(self, ledger: Mapping[str, Any], draft_id: str,
                 title: str) -> None:
        self._state = copy.deepcopy(dict(ledger))
        self.draft_id = draft_id
        self.title = title
        self.ops: list[dict[str, Any]] = []

    def _account(self, account_id: str) -> dict[str, Any]:
        accounts = self._state.get("accounts")
        if not isinstance(accounts, Mapping) or account_id not in accounts:
            raise DraftFormatError(f"unknown account {account_id!r}")
        account = accounts[account_id]
        if not isinstance(account, dict):
            raise DraftFormatError(
                f"account {account_id!r} is not an object")
        return account

    def guard(self, path: str, expected: Any) -> "DraftBuilder":
        """Append an RFC 6902 test precondition."""
        self.ops.append({"op": "test", "path": path, "value": expected})
        return self

    def transfer_grant(self, source: str, target: str,
                       amount: Any) -> "DraftBuilder":
        """Append a guarded cross-account grant move (debit + credit)."""
        move_amount = money(amount, what="transfer amount")
        if move_amount <= ZERO:
            raise BudgetDecimalError(
                "cross-account move amount must be positive")
        source_account = self._account(source)
        target_account = self._account(target)
        source_before = money(source_account.get("grant", ZERO),
                              what=f"accounts.{source}.grant")
        target_before = money(target_account.get("grant", ZERO),
                              what=f"accounts.{target}.grant")
        if source_before < move_amount:
            raise BudgetRehearsalError(
                f"cross-account move {source} -> {target}: source grant "
                f"{source_before} is smaller than move amount {move_amount}")
        source_after = source_before - move_amount
        target_after = target_before + move_amount
        self.ops.extend([
            {"op": "test", "path": f"/accounts/{source}/grant",
             "value": source_before},
            {"op": "test", "path": f"/accounts/{target}/grant",
             "value": target_before},
            {"op": "replace", "path": f"/accounts/{source}/grant",
             "value": source_after},
            {"op": "replace", "path": f"/accounts/{target}/grant",
             "value": target_after},
        ])
        source_account["grant"] = source_after
        target_account["grant"] = target_after
        return self

    def add_carryover(self, account_id: str, amount: Any,
                      *, previous_unused: Any = None) -> "DraftBuilder":
        """Append a guarded carry-over increase for one account."""
        carry_amount = money(amount, what="carry-over amount")
        if carry_amount < ZERO:
            raise BudgetDecimalError(
                "carry-over amount must be non-negative")
        account = self._account(account_id)
        current = money(account.get("carryover", ZERO),
                        what=f"accounts.{account_id}.carryover")
        if previous_unused is not None:
            unused = money(previous_unused,
                           what=f"previous unused for {account_id}")
            if carry_amount > unused:
                raise BudgetRehearsalError(
                    f"carry-over {carry_amount} for {account_id} exceeds "
                    f"previous-period unused {unused}")
        new_value = current + carry_amount
        self.ops.append({
            "op": "test",
            "path": f"/accounts/{account_id}/carryover",
            "value": current,
        })
        self.ops.append({
            "op": "replace",
            "path": f"/accounts/{account_id}/carryover",
            "value": new_value,
        })
        account["carryover"] = new_value
        return self

    def revoke_draft(self, draft_id: str) -> "DraftBuilder":
        """Append a guarded revocation of a not-yet-effective draft."""
        registry = self._state.setdefault("drafts", {})
        if not isinstance(registry, Mapping) or draft_id not in registry:
            raise DraftFormatError(f"unknown draft {draft_id!r}")
        raw_status = registry[draft_id].get("status") if isinstance(
            registry[draft_id], Mapping) else None
        if raw_status != STATUS_DRAFT:
            raise BudgetRehearsalError(
                f"draft {draft_id!r} has status {raw_status!r}; only "
                f"{STATUS_DRAFT!r} drafts can be revoked")
        self.ops.append({
            "op": "test", "path": f"/drafts/{draft_id}/status",
            "value": STATUS_DRAFT,
        })
        self.ops.append({
            "op": "replace", "path": f"/drafts/{draft_id}/status",
            "value": STATUS_REVOKED,
        })
        registry[draft_id]["status"] = STATUS_REVOKED
        return self

    def replace_grant(self, account_id: str, value: Any,
                      *, guard: bool = True) -> "DraftBuilder":
        """Append a guarded replacement of an account grant total."""
        new_value = money(value, what=f"accounts.{account_id}.grant")
        account = self._account(account_id)
        current = money(account.get("grant", ZERO),
                        what=f"accounts.{account_id}.grant")
        if guard:
            self.ops.append({
                "op": "test", "path": f"/accounts/{account_id}/grant",
                "value": current,
            })
        self.ops.append({
            "op": "replace", "path": f"/accounts/{account_id}/grant",
            "value": new_value,
        })
        account["grant"] = new_value
        return self

    def build(self, *, description: str = "") -> Draft:
        return Draft(draft_id=self.draft_id, title=self.title,
                     ops=list(self.ops), description=description)


__all__ = [
    "ApprovalBook",
    "ApprovalEvent",
    "BudgetDecimalError",
    "BudgetRehearsalError",
    "BudgetTotals",
    "CommitResult",
    "ContractViolation",
    "Draft",
    "DraftBuilder",
    "DraftFormatError",
    "ItemIssue",
    "OperationStep",
    "RehearsalReport",
    "TotalContract",
    "TransferTrace",
    "compute_totals",
    "commit_draft",
    "decimal_to_jsonable",
    "dump_json_decimal",
    "evaluate_contract",
    "extract_transfers",
    "load_json_decimal",
    "loads_decimal",
    "money",
    "read_path",
    "rehearse",
    "to_decimal",
    "validate_item_rules",
]

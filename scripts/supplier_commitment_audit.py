#!/usr/bin/env python3
# ruff: noqa: E402
"""Supplier audit parameter-commitment acceptance scenario.

The supplier-audit plugin receives one review business object carrying the
four approved parameters in a single dictionary.  Two hook implementations
borrow that same dictionary in execution order and adjust parameters in place
for downstream use; an optional wrapper surrounds the chain.  The
ParameterCommitmentAuditor records the pre-call view, the declared allowed
transformations and the post-call view and attributes every change of each
of the four parameters to the exact stage that produced it.

Run:
    python scripts/supplier_commitment_audit.py
    python scripts/supplier_commitment_audit.py --json
    python scripts/supplier_commitment_audit.py --json --output report.json
    python scripts/supplier_commitment_audit.py --strict

The default run prints the Chinese review report for three scenarios: the
compliant two-implementation relay, an undeclared mutation counterexample,
and a plain-dictionary compatibility call.  With --strict the process exits
with status 1 when any report contains a denied transformation.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
from pathlib import Path
import sys
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
# The worker venv also ships a frozen copy of pluggy in site-packages and a
# .pth that appends src at the end; force the live src tree to take precedence.
sys.path.insert(0, str(SRC_DIR))

from pluggy import HookimplMarker  # noqa: E402
from pluggy import HookspecMarker  # noqa: E402
from pluggy import PluginManager  # noqa: E402
from pluggy.commitment import CommitmentReport  # noqa: E402
from pluggy.commitment import ParameterCommitmentAuditor  # noqa: E402
from pluggy.commitment import TransformDeclaration  # noqa: E402
from pluggy.commitment import TransformDeclarationSet  # noqa: E402
from pluggy.commitment import TransformKind  # noqa: E402


PROJECT = "supplier_audit"
spec_marker = HookspecMarker(PROJECT)
impl_marker = HookimplMarker(PROJECT)

FOUR_PARAMETERS: tuple[str, ...] = (
    "supplier_id",
    "approval_limit",
    "risk_grade",
    "approved_by",
)

PARAMETER_LABELS: dict[str, str] = {
    "supplier_id": "供应商编号",
    "approval_limit": "批准额度(元)",
    "risk_grade": "风险等级",
    "approved_by": "批准人",
}

PHASE_LABELS_CN: dict[str, str] = {
    "before_call": "调用前视图",
    "impl": "实现执行",
    "wrapper_setup": "包装器前置",
    "wrapper_teardown": "包装器后置",
    "after_call": "调用后视图",
}

KIND_LABELS_CN: dict[str, str] = {
    TransformKind.SET: "就地赋值",
    TransformKind.NORMALIZE: "规范化",
    TransformKind.COERCE: "类型转换",
    TransformKind.ROUND: "数值取整",
    TransformKind.REDACT: "脱敏",
    TransformKind.ADD: "新增键",
    TransformKind.DELETE: "删除键",
}

VERDICT_LABELS_CN: dict[str, str] = {
    "allowed": "声明允许",
    "denied": "越界",
    "undeclared": "未声明",
}


def default_declaration() -> TransformDeclarationSet:
    """The commitment declared by the reviewer for the four parameters."""
    return TransformDeclarationSet(
        [
            TransformDeclaration(
                "supplier_id",
                frozenset({TransformKind.NORMALIZE}),
                "去除首尾空白并统一为大写供应商编号",
            ),
            TransformDeclaration(
                "approval_limit",
                frozenset({TransformKind.SET}),
                "允许按复核后的风险等级就地核减批准额度，供下游额度系统使用",
            ),
            TransformDeclaration(
                "risk_grade",
                frozenset({TransformKind.NORMALIZE}),
                "风险等级字母统一为大写",
            ),
            TransformDeclaration(
                "approved_by",
                frozenset({TransformKind.SET}),
                "允许补全下游审计工号后缀",
            ),
        ]
    )


def initial_parameters() -> dict[str, Any]:
    """Raw four approval parameters as received from the intake step."""
    return {
        "supplier_id": " sup-7741 ",
        "approval_limit": 500000,
        "risk_grade": "b",
        "approved_by": "wang.review",
    }


class SupplierReview:
    """The supplier-audit business object handed to the plugin chain."""

    def __init__(
        self,
        case_id: str,
        parameters: dict[str, Any],
        declaration: TransformDeclarationSet | None = None,
    ) -> None:
        self.case_id = case_id
        #: The single dictionary the two implementations borrow in sequence.
        self.parameters = parameters
        self.declaration = declaration or default_declaration()
        self.wrapper_seen = False

    # -- Optional parameter-commitment interface -------------------------

    def commitment_parameters(self) -> dict[str, Any]:
        """Return the live shared parameter dictionary."""
        return self.parameters

    def commitment_parameter_names(self) -> Sequence[str]:
        """The four approved parameters under commitment."""
        return FOUR_PARAMETERS

    def commitment_allowed_transforms(self) -> TransformDeclarationSet:
        """The transformations the review owner declares are allowed."""
        return self.declaration


class SupplierAuditSpec:
    """Hook specification for the supplier audit chain."""

    @spec_marker
    def audit_supplier(self, review: SupplierReview) -> list[dict[str, Any]]:
        """Audit one supplier review and collect implementation notes."""
        raise NotImplementedError


class ParameterNormalizer:
    """Implementation one: canonicalize identifiers before downstream use."""

    @impl_marker(tryfirst=True)
    def audit_supplier(self, review: SupplierReview) -> dict[str, Any]:
        parameters = review.parameters
        parameters["supplier_id"] = str(parameters["supplier_id"]).strip().upper()
        parameters["risk_grade"] = str(parameters["risk_grade"]).strip().upper()
        return {
            "plugin": "supplier-normalizer",
            "normalized": ["supplier_id", "risk_grade"],
        }


class LimitAdjuster:
    """Implementation two: borrow the same dict and adapt the limit."""

    GRADE_HAIRCUT: dict[str, float] = {"A": 1.0, "B": 0.9, "C": 0.75, "D": 0.5}

    @impl_marker
    def audit_supplier(self, review: SupplierReview) -> dict[str, Any]:
        parameters = review.parameters
        grade = str(parameters["risk_grade"])
        factor = self.GRADE_HAIRCUT.get(grade, 1.0)
        parameters["approval_limit"] = int(
            round(float(parameters["approval_limit"]) * factor)
        )
        login = str(parameters["approved_by"])
        parameters["approved_by"] = f"{login}#A1024"
        return {
            "plugin": "supplier-limit-adjuster",
            "grade": grade,
            "haircut_factor": factor,
        }


class ReviewSealWrapper:
    """Wrapper around the chain; it observes the outcome and stamps the case."""

    @impl_marker(wrapper=True)
    def audit_supplier(self, review: SupplierReview) -> Any:
        outcome = yield
        review.wrapper_seen = True
        return outcome


class GradeOverrider:
    """Counterexample implementation that performs an undeclared upgrade."""

    @impl_marker
    def audit_supplier(self, review: SupplierReview) -> dict[str, Any]:
        review.parameters["risk_grade"] = "A"
        return {"plugin": "risk-grade-overrider", "risk_grade": "A"}


class PlainAuditSpec:
    """A hook taking a bare dictionary, for the plain-object compatibility."""

    @spec_marker
    def audit_params(self, approval_params: dict[str, Any]) -> None:
        """Audit a plain parameter mapping."""
        raise NotImplementedError


class PlainNormalizer:
    """A hook implementation used with an ordinary plain dict."""

    @impl_marker
    def audit_params(self, approval_params: dict[str, Any]) -> None:
        approval_params["supplier_id"] = (
            str(approval_params["supplier_id"]).strip().upper()
        )


def _build_manager() -> tuple[PluginManager, ParameterCommitmentAuditor]:
    manager = PluginManager(PROJECT)
    auditor = ParameterCommitmentAuditor()
    auditor.attach(manager)
    return manager, auditor


def run_compliant_scenario() -> tuple[SupplierReview, list[Any], CommitmentReport]:
    """Two compliant implementations relay on one shared dictionary."""
    manager, auditor = _build_manager()
    manager.add_hookspecs(SupplierAuditSpec)
    manager.register(ParameterNormalizer(), name="supplier-normalizer")
    manager.register(LimitAdjuster(), name="supplier-limit-adjuster")
    manager.register(ReviewSealWrapper(), name="review-seal-wrapper")
    review = SupplierReview("CASE-SUP-2026-043", initial_parameters())
    results = manager.hook.audit_supplier(review=review)
    report = auditor.last_report
    assert report is not None
    return review, results, report


def run_violation_scenario() -> CommitmentReport:
    """One implementation changes a parameter outside the declaration."""
    manager, auditor = _build_manager()
    manager.add_hookspecs(SupplierAuditSpec)
    manager.register(ParameterNormalizer(), name="supplier-normalizer")
    manager.register(GradeOverrider(), name="risk-grade-overrider")
    review = SupplierReview("CASE-SUP-2026-043-RISK", initial_parameters())
    manager.hook.audit_supplier(review=review)
    report = auditor.last_report
    assert report is not None
    return report


def run_plain_dict_scenario() -> CommitmentReport:
    """A ordinary dict without the commitment interface still passes through."""
    manager = PluginManager(PROJECT)
    manager.add_hookspecs(PlainAuditSpec)
    auditor = ParameterCommitmentAuditor(parameters=FOUR_PARAMETERS)
    auditor.attach(manager)
    manager.register(PlainNormalizer(), name="plain-normalizer")
    plain_parameters = initial_parameters()
    manager.hook.audit_params(approval_params=plain_parameters)
    report = auditor.last_report
    assert report is not None
    assert plain_parameters["supplier_id"] == "SUP-7741"
    return report


def fmt_value(value: Any) -> str:
    """Render a parameter value unambiguously in the text report."""
    if value is None:
        return "null"
    return json.dumps(value, ensure_ascii=False)


def render_chinese_report(title: str, report: CommitmentReport) -> str:
    """Render the stage-traced review report in Chinese."""
    lines: list[str] = []
    lines.append("=" * 78)
    lines.append(title)
    lines.append(
        f"钩子: {report.hook_name} | 参数 {len(report.parameters)} 项 "
        f"| 阶段 {len(report.stages)} 个"
    )
    lines.append("=" * 78)
    lines.append("")
    lines.append("【调用前视图】调用链执行前的独立快照")
    for key in report.parameters:
        label = PARAMETER_LABELS.get(key, key)
        lines.append(f"  - {label} {key} = {fmt_value(report.pre_call.get(key))}")
    lines.append("")
    lines.append("【声明允许的变换】承诺方对每项参数的变换授权")
    if report.declaration is None:
        lines.append("  （本次调用未携带变换声明）")
    else:
        for key in report.parameters:
            label = PARAMETER_LABELS.get(key, key)
            declaration = report.declaration.get(key)
            if declaration is None:
                lines.append(f"  - {label} {key}: 未声明")
                continue
            kinds = "、".join(
                KIND_LABELS_CN.get(kind, kind) for kind in sorted(declaration.kinds)
            )
            rule = f"；{declaration.rule}" if declaration.rule else ""
            lines.append(f"  - {label} {key}: 允许 {kinds}{rule}")
    lines.append("")
    lines.append("【阶段序列】按 Pluggy 实际执行顺序")
    for stage in report.stages:
        phase_cn = PHASE_LABELS_CN.get(stage.phase, stage.phase)
        changed = (
            "、".join(PARAMETER_LABELS.get(key, key) for key in stage.changed_keys)
            or "无参数变动"
        )
        lines.append(f"  #{stage.sequence:02d} [{phase_cn}] {stage.stage} -> {changed}")
    lines.append("")
    lines.append("【四项批准参数逐项追溯】")
    for key in report.parameters:
        trace = report.traces[key]
        label = PARAMETER_LABELS.get(key, key)
        lines.append(f"● {label} {key}")
        if not trace.events:
            lines.append(f"    全程未变动；值 = {fmt_value(trace.initial)}")
            continue
        lines.append(f"    调用前: {fmt_value(trace.initial)}")
        for event in trace.events:
            kind_cn = KIND_LABELS_CN.get(event.transform, event.transform)
            verdict_cn = VERDICT_LABELS_CN.get(event.verdict, event.verdict)
            lines.append(f"    -> 变动阶段: {event.stage}")
            lines.append(
                f"       {fmt_value(event.old_value)} => "
                f"{fmt_value(event.new_value)}"
                f"（推断变换: {kind_cn}；判定: {verdict_cn}）"
            )
        lines.append(f"    调用后: {fmt_value(trace.final)}")
    lines.append("")
    lines.append("【调用后视图】整条链（含 wrapper 收尾）完成后的快照")
    for key in report.parameters:
        label = PARAMETER_LABELS.get(key, key)
        lines.append(f"  - {label} {key} = {fmt_value(report.post_call.get(key))}")
    lines.append("")
    changes = report.all_changes()
    denied = report.violations()
    undeclared = [change for change in changes if change.verdict == "undeclared"]
    if denied:
        lines.append(f"【复核结论】{len(denied)} 项变换超出声明：")
        for change in denied:
            label = PARAMETER_LABELS.get(change.key, change.key)
            lines.append(
                f"  [越界] {label} {change.key} 在阶段 {change.stage} 变动："
                f"{change.reason}"
            )
    else:
        allowed_changes = [change for change in changes if change.verdict == "allowed"]
        conclusion = [f"共追溯到 {len(changes)} 次参数变动"]
        if allowed_changes:
            conclusion.append(f"{len(allowed_changes)} 次符合声明")
        if undeclared:
            conclusion.append(f"{len(undeclared)} 次无声明记录")
        lines.append("【复核结论】" + "，".join(conclusion) + "。")
    return "\n".join(lines)


def build_scenarios() -> list[tuple[str, CommitmentReport]]:
    """Run all acceptance scenarios and return titled reports."""
    _, _, compliant = run_compliant_scenario()
    violation = run_violation_scenario()
    plain = run_plain_dict_scenario()
    return [
        (
            "场景一：两个审核实现依次借用同一字典（合规接力）",
            compliant,
        ),
        (
            "场景二：某实现就地越界调整风险等级（复核反例）",
            violation,
        ),
        (
            "场景三：普通 dict 不实现承诺接口仍可传用并被追溯",
            plain,
        ),
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=("供应商审核四项批准参数的承诺接口与阶段追溯演示。")
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="输出机器可读的 JSON 报告（而非中文文本报告）。",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="把 JSON 报告同时写入指定文件。",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="存在越界变换时以退出码 1 结束。",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    options = build_parser().parse_args(argv)
    scenarios = build_scenarios()
    if options.json or options.output is not None:
        payload = [
            {"scenario": title, "report": report.to_dict()}
            for title, report in scenarios
        ]
        payload_text = json.dumps(payload, ensure_ascii=False, indent=2)
        if options.output is not None:
            options.output.write_text(payload_text + "\n", encoding="utf-8")
            print(f"JSON 报告已写入: {options.output}")
        if options.json:
            print(payload_text)
    else:
        for title, report in scenarios:
            print(render_chinese_report(title, report))
            print()
    denied_total = sum(len(report.violations()) for _, report in scenarios)
    if options.strict and denied_total:
        print(
            f"严格模式：共发现 {denied_total} 项越界变换。",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

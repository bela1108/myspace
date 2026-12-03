"""端到端可重复验证：三个虚拟工件 + 小型清单 + 源路径失效后案件重审。

执行弧线（每一步都有 PASS/FAIL 断言并写入 VERIFICATION.md）：

1. 把 fixtures 暂存到 runtime/，用 detect-secrets 分别扫描源与工件，
   写出 source.baseline.json / artifacts.baseline.json（baseline 写）；
2. 搭配调用方构建清单与历史线索建立案件并首次重审（阶段 A，路径全在位）；
3. 把 sources/ 目录改名模拟“源路径失效”，再次重审（阶段 B），
   并在独立 Python 进程中调用 CLI review 证明案件可脱离建案进程重审；
4. 为 ART-03 生成链缺口登记哈希钉住的补录材料，第三次重审（阶段 C），
   验证 L1 -> L2 的证据等级变化；
5. 对 case_store 做明文保密扫描与阳性对照。

运行：python -m provenance_review.demo
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict
from typing import List
from typing import Optional

from detect_secrets.__version__ import VERSION as detect_secrets_version

from . import __version__ as package_version
from .fingerprints import utc_now
from .hygiene import find_plaintext_leaks
from .ingest import scan_paths_to_baseline
from .ingest import verify_baseline_file
from .models import STATE_MISSING
from .models import STATE_RESCAN_CONFIRMED
from .review import review_case
from .store import add_supplement
from .store import build_case
from .store import case_dir
from .store import load_case


PKG_DIR = Path(__file__).resolve().parent
FIXTURES_DIR = PKG_DIR / "fixtures"
DEMO_DIR = PKG_DIR / "demo"
DEFAULT_STAGE = DEMO_DIR / "runtime"
CANONICAL_REPORT = DEMO_DIR / "VERIFICATION.md"
CASE_ID = "CASE-DEMO-096"

# 夹具内使用的虚构样例明文（detect-secrets 测试/文档中的公开假值），
# 仅用于验证案件记录与报告中绝不出现这些明文。
DEMO_SECRET_VALUES = [
    "AKIAIOSFODNN7EXAMPLE",
    "xoxb-34532454-e039d02840a0b9379c",
    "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",
]

HERO_TYPES = {
    "aws": "AWS Access Key",
    "slack": "Slack Token",
    "github": "GitHub Token",
}


@dataclass
class Step:
    name: str
    ok: bool
    detail: str


@dataclass
class DemoResult:
    ok: bool
    stage: Path
    case_dir: Path
    steps: List[Step]
    timeline: Dict[str, Dict[str, str]]
    leaks: List[str]
    verification_md: Optional[Path]


def _copy_fixtures(stage: Path) -> None:
    stage.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURES_DIR / "sources", stage / "sources")
    shutil.copytree(FIXTURES_DIR / "artifacts", stage / "artifacts")
    shutil.copy2(FIXTURES_DIR / "build_manifest.json", stage / "build_manifest.json")
    shutil.copy2(FIXTURES_DIR / "historical_lead.json", stage / "historical_lead.json")
    materials = stage / "materials"
    materials.mkdir(exist_ok=True)
    shutil.copy2(
        FIXTURES_DIR / "supplements" / "legacy_chain_attestation.json",
        materials / "legacy_chain_attestation.json",
    )


def _finding(case, detector_type: str):
    for finding in case.findings:
        if finding.detector_type == detector_type:
            return finding
    return None


def _state_for_path(result, case, path: str) -> str:
    occ_ids = {o.occurrence_id for o in case.occurrences if o.path == path}
    for check in result.occurrence_checks:
        if check["occurrence_id"] in occ_ids:
            return check["state"]
    return "unknown"


def run_verification(
    stage: Optional[Path] = None,
    write_canonical: bool = True,
) -> DemoResult:
    stage = Path(stage) if stage is not None else DEFAULT_STAGE
    if stage.exists():
        shutil.rmtree(stage)
    _copy_fixtures(stage)

    steps: List[Step] = []
    timeline: Dict[str, Dict[str, str]] = {
        "aws": {}, "slack": {}, "github": {},
    }

    def record(name: str, ok: bool, detail: str) -> None:
        steps.append(Step(name=name, ok=bool(ok), detail=detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name} -- {detail}")

    cdir = case_dir(stage / "case_store", CASE_ID)

    # ---- 步骤 1：detect-secrets 扫描夹具并写出两份 baseline ----
    evidence = stage / "evidence"
    evidence.mkdir(parents=True, exist_ok=True)
    source_baseline = evidence / "source.baseline.json"
    artifact_baseline = evidence / "artifacts.baseline.json"
    source_col = scan_paths_to_baseline(
        stage,
        ["sources/payments_config.py", "sources/notifier_template.py"],
        source_baseline,
    )
    artifact_col = scan_paths_to_baseline(
        stage,
        [
            "artifacts/gsb-service-1.0.0.bundle.js",
            "artifacts/generated/runtime.config.json",
            "artifacts/legacy_hotfix_2025q1.txt",
        ],
        artifact_baseline,
    )
    source_count = verify_baseline_file(source_baseline)
    artifact_count = verify_baseline_file(artifact_baseline)
    record(
        "baseline 读写闭环",
        source_baseline.is_file() and artifact_baseline.is_file()
        and source_count == 2 and artifact_count == 3
        and bool(source_col) and bool(artifact_col),
        f"源 baseline 重建发现 {source_count} 条，工件 baseline {artifact_count} 条；"
        "两份 baseline 均可被 detect-secrets baseline.load 重新解析。",
    )

    # ---- 步骤 2：建案 + 阶段 A 重审（全部路径在位） ----
    build_case(
        case_id=CASE_ID,
        title="历史线索来源溯源演示案件",
        root=stage,
        manifest_path="build_manifest.json",
        baseline_paths=[
            "evidence/source.baseline.json",
            "evidence/artifacts.baseline.json",
        ],
        lead_paths=["historical_lead.json"],
        case_store_root=stage / "case_store",
    )
    review_case(cdir, note="阶段A：源文件与工件路径全部在位")
    case_a = load_case(cdir)
    aws_a = _finding(case_a, HERO_TYPES["aws"])
    slack_a = _finding(case_a, HERO_TYPES["slack"])
    gh_a = _finding(case_a, HERO_TYPES["github"])
    timeline["aws"]["A"] = aws_a.grade if aws_a else "MISSING"
    timeline["slack"]["A"] = slack_a.grade if slack_a else "MISSING"
    timeline["github"]["A"] = gh_a.grade if gh_a else "MISSING"
    record(
        "阶段A 同摘要多源闭合(L4)",
        bool(aws_a and aws_a.grade == "L4" and aws_a.multi_source and aws_a.live_verified)
        and bool(slack_a and slack_a.grade == "L4" and slack_a.multi_source
                and "LEAD-HIST-2024-0719" in slack_a.lead_ids),
        f"AWS={aws_a.grade if aws_a else None}（多源={aws_a.multi_source if aws_a else None}）；"
        f"Slack={slack_a.grade if slack_a else None}（线索挂接={slack_a.lead_ids if slack_a else None}）",
    )
    record(
        "阶段A ART-03 生成链缺口(L1)",
        bool(gh_a and gh_a.grade == "L1"
             and "chain_input_unmapped" in gh_a.gap_codes
             and gh_a.live_verified),
        f"GitHub={gh_a.grade if gh_a else None}，缺口={gh_a.gap_codes if gh_a else None}；"
        "工件侧发现本身可现场复现，缺的是清单生成关系。",
    )
    record(
        "案件记录与报告落盘",
        (cdir / "case.json").is_file()
        and (cdir / "baselines" / "case-baseline.json").is_file()
        and (cdir / "reports" / "latest.md").is_file()
        and (cdir / "journal.jsonl").is_file(),
        "case.json、case-baseline.json、reports/latest.md|json、journal.jsonl 均已生成。",
    )

    # ---- 步骤 3：模拟源路径失效 ----
    sources_dir = stage / "sources"
    invalidated_dir = stage / "sources_INVALIDATED"
    if invalidated_dir.exists():
        shutil.rmtree(invalidated_dir)
    os.rename(sources_dir, invalidated_dir)
    source_gone = not sources_dir.exists() and (
        invalidated_dir / "payments_config.py"
    ).is_file()
    record(
        "源路径失效模拟",
        source_gone,
        "sources/ 已改名 sources_INVALIDATED/；原路径不存在，"
        "但失效前的哈希留痕与发现对象仍在案件记录中。",
    )

    # ---- 步骤 4：阶段 B 重审（同进程 + 独立进程 CLI） ----
    report_b = review_case(cdir, note="阶段B：源目录失效后重审")
    case_b = load_case(cdir)
    aws_b = _finding(case_b, HERO_TYPES["aws"])
    slack_b = _finding(case_b, HERO_TYPES["slack"])
    gh_b = _finding(case_b, HERO_TYPES["github"])
    timeline["aws"]["B"] = aws_b.grade if aws_b else "MISSING"
    timeline["slack"]["B"] = slack_b.grade if slack_b else "MISSING"
    timeline["github"]["B"] = gh_b.grade if gh_b else "MISSING"

    aws_source_state = _state_for_path(report_b, case_b, "sources/payments_config.py")
    aws_artifact_state = _state_for_path(
        report_b, case_b, "artifacts/gsb-service-1.0.0.bundle.js"
    )
    slack_source_state = _state_for_path(
        report_b, case_b, "sources/notifier_template.py"
    )
    slack_artifact_state = _state_for_path(
        report_b, case_b, "artifacts/generated/runtime.config.json"
    )
    gh_artifact_state = _state_for_path(
        report_b, case_b, "artifacts/legacy_hotfix_2025q1.txt"
    )
    record(
        "阶段B 源失效后案件仍可重审且等级如实降级(L3)",
        report_b.summary["re_reviewable"] is True
        and len(case_b.findings) == len(case_a.findings)
        and bool(aws_b and aws_b.grade == "L3"
                 and "source_path_unavailable" in aws_b.gap_codes)
        and bool(slack_b and slack_b.grade == "L3"
                 and "source_path_unavailable" in slack_b.gap_codes)
        and aws_source_state == STATE_MISSING
        and aws_artifact_state == STATE_RESCAN_CONFIRMED
        and slack_source_state == STATE_MISSING
        and slack_artifact_state == STATE_RESCAN_CONFIRMED
        and gh_artifact_state == STATE_RESCAN_CONFIRMED
        and bool(gh_b and gh_b.grade == "L1"),
        f"AWS {timeline['aws']['A']}->{timeline['aws']['B']}（源点={aws_source_state}，"
        f"工件点={aws_artifact_state}）；Slack {timeline['slack']['A']}->"
        f"{timeline['slack']['B']}（源点={slack_source_state}，工件点={slack_artifact_state}）；"
        f"GitHub 保持 {timeline['github']['B']}（工件点={gh_artifact_state}）。",
    )

    cli_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "provenance_review.cli",
            "review",
            "--case-store",
            str(cdir),
            "--note",
            "阶段B2：独立进程 CLI 重审",
        ],
        cwd=str(PKG_DIR.parent),
        capture_output=True,
        text=True,
        timeout=120,
    )
    cli_ok = (
        cli_proc.returncode == 0
        and "CASE-DEMO-096" in cli_proc.stdout
        and "L3" in cli_proc.stdout
    )
    stderr_tail = cli_proc.stderr.strip().splitlines()[-1] if cli_proc.stderr.strip() else "无"
    record(
        "独立进程 CLI 重审",
        cli_ok,
        "新 Python 进程执行 python -m provenance_review.cli review 退出码 0，"
        f"并打印 L3 等级摘要；stderr 末尾：{stderr_tail}",
    )

    # ---- 步骤 5：补录可追溯材料 + 阶段 C 重审 ----
    gh_fid = gh_b.finding_id if gh_b else ""
    supplement = add_supplement(
        cdir,
        target_type="finding",
        target_id=gh_fid,
        kind="build_chain_attestation",
        title="历史热修复 ART-03 构建链补录单",
        material_path="materials/legacy_chain_attestation.json",
        provided_by="build-engineer（演示补录角色）",
        note="调用方补录的哈希钉住构建链材料，声明 ART-03 的手工拷贝来源",
        attests_chain=True,
    )
    report_c = review_case(cdir, note="阶段C：补录材料登记后重审")
    case_c = load_case(cdir)
    gh_c = _finding(case_c, HERO_TYPES["github"])
    aws_c = _finding(case_c, HERO_TYPES["aws"])
    slack_c = _finding(case_c, HERO_TYPES["slack"])
    timeline["aws"]["C"] = aws_c.grade if aws_c else "MISSING"
    timeline["slack"]["C"] = slack_c.grade if slack_c else "MISSING"
    timeline["github"]["C"] = gh_c.grade if gh_c else "MISSING"
    sup_check = next(
        (c for c in report_c.supplement_checks
         if c["supplement_id"] == supplement.supplement_id),
        None,
    )
    gh_gap = next(
        (g for g in case_c.gaps if g.code == "chain_input_unmapped"), None
    )
    record(
        "补录材料核验与等级升级(L1->L2)",
        bool(sup_check and sup_check["state"] == "verified")
        and bool(gh_c and gh_c.grade == "L2"
                 and supplement.supplement_id in gh_c.supplement_ids)
        and bool(gh_gap and gh_gap.status == "supplemented"
                 and supplement.supplement_id in gh_gap.supplement_ids)
        and aws_c is not None and aws_c.grade == "L3"
        and slack_c is not None and slack_c.grade == "L3",
        f"材料 {supplement.supplement_id} 核验={sup_check['state'] if sup_check else None}，"
        f"GitHub 等级 {timeline['github']['B']}->{timeline['github']['C']}；"
        "AWS/Slack 不受补录影响仍为 L3；缺口标记 supplemented（最终归属仍需人工确认）。",
    )

    # ---- 步骤 6：记录保密检查 + 阳性/阴性对照 ----
    leaks = find_plaintext_leaks(cdir, DEMO_SECRET_VALUES)
    probe_dir = Path(
        tempfile.mkdtemp(prefix="prov_hygiene_", dir=os.environ.get("TMPDIR"))
    )
    try:
        (probe_dir / "dirty.txt").write_text(
            "token=" + DEMO_SECRET_VALUES[0], encoding="utf-8"
        )
        (probe_dir / "clean.txt").write_text(
            "nothing here but hashes", encoding="utf-8"
        )
        positive = find_plaintext_leaks(probe_dir, DEMO_SECRET_VALUES)
        negative = find_plaintext_leaks(probe_dir, ["__not_a_real_value__"])
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    record(
        "案件记录无明文密钥",
        leaks == [] and len(positive) == 1 and negative == [],
        f"case_store 明文命中文件数={len(leaks)}（应为 0）；保密扫描阳性对照命中 "
        f"{len(positive)} 个、阴性对照 {len(negative)} 个。记录中仅有 hashed_secret 与 SHA-256 摘要。",
    )

    ok = all(step.ok for step in steps)
    verification_md: Optional[Path] = None
    if write_canonical:
        DEMO_DIR.mkdir(parents=True, exist_ok=True)
        verification_md = CANONICAL_REPORT
        verification_md.write_text(
            render_verification_md(
                steps=steps,
                timeline=timeline,
                stage=stage,
                cdir=cdir,
                leaks=leaks,
                ok=ok,
            ),
            encoding="utf-8",
        )

    return DemoResult(
        ok=ok,
        stage=stage,
        case_dir=cdir,
        steps=steps,
        timeline=timeline,
        leaks=leaks,
        verification_md=verification_md,
    )


def render_verification_md(
    *,
    steps: List[Step],
    timeline: Dict[str, Dict[str, str]],
    stage: Path,
    cdir: Path,
    leaks: List[str],
    ok: bool,
) -> str:
    nl = chr(10)
    lines: List[str] = []
    lines.append("# 来源溯源任务端到端验证记录")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{utc_now()}")
    lines.append(f"- 包版本：provenance_review {package_version}；detect-secrets {detect_secrets_version}")
    lines.append(f"- 暂存目录：{stage}")
    lines.append(f"- 案件目录：{cdir}")
    lines.append(f"- 总体结论：{'全部检查通过 PASS' if ok else '存在失败项 FAIL'}")
    lines.append("")
    lines.append("## 场景与夹具")
    lines.append("")
    lines.append(
        "历史线索 LEAD-HIST-2024-0719 的路径从源模板迁移到生成目录 "
        "artifacts/generated/runtime.config.json。调用方构建清单 "
        "build_manifest.json 登记 3 个虚拟工件："
    )
    lines.append("")
    lines.append(
        "- ART-01 artifacts/gsb-service-1.0.0.bundle.js（bundle，输入 "
        "sources/payments_config.py）：AWS 样例摘要同摘要双来源。"
    )
    lines.append(
        "- ART-02 artifacts/generated/runtime.config.json（codegen，输入 "
        "sources/notifier_template.py）：Slack 样例摘要同摘要双来源，历史线索挂接此项。"
    )
    lines.append(
        "- ART-03 artifacts/legacy_hotfix_2025q1.txt（legacy_hotfix，inputs 为空）："
        "GitHub 样例，演示生成链缺口与补录。"
    )
    lines.append("")
    lines.append("## 检查步骤")
    lines.append("")
    lines.append("| 步骤 | 结果 | 证据说明 |")
    lines.append("| --- | --- | --- |")
    for step in steps:
        detail = step.detail.replace("|", "／").replace(nl, " ")
        lines.append(f"| {step.name} | {'PASS' if step.ok else 'FAIL'} | {detail} |")
    lines.append("")
    lines.append("## 证据等级时间线")
    lines.append("")
    lines.append("| 摘要组 | 阶段A 路径在位 | 阶段B 源路径失效 | 阶段C 补录后 |")
    lines.append("| --- | --- | --- | --- |")
    label_map = {
        "aws": "AWS Access Key（ART-01）",
        "slack": "Slack Token（ART-02 + 历史线索）",
        "github": "GitHub Token（ART-03 链缺口）",
    }
    for key in ["aws", "slack", "github"]:
        row = timeline[key]
        lines.append(
            f"| {label_map[key]} | {row.get('A', '-')} | "
            f"{row.get('B', '-')} | {row.get('C', '-')} |"
        )
    lines.append("")
    lines.append(
        "等级含义：L4 全链复验·多源闭合；L3 多源留痕·单端复验（源失效后的典型等级）；"
        "L2 链路可溯/补录佐证；L1 生成链缺口；L0 仅历史线索。"
    )
    lines.append("")
    lines.append("## 复现方式")
    lines.append("")
    lines.append("在仓库根目录执行：bash provenance_review/run_demo.sh")
    lines.append("或：.venv/bin/python -m provenance_review.demo")
    lines.append("")
    lines.append("运行后可人工查看：")
    lines.append(f"- 案件记录：{cdir / 'case.json'}")
    lines.append(f"- 最新报告：{cdir / 'reports' / 'latest.md'}")
    lines.append(f"- 标准 baseline：{cdir / 'baselines' / 'case-baseline.json'}")
    lines.append(f"- 追加日志：{cdir / 'journal.jsonl'}")
    lines.append("")
    lines.append(
        "本验证记录与案件数据只含摘要/哈希/元数据，不含密钥明文或工件内容；"
        f"保密扫描命中数：{len(leaks)}。"
    )
    lines.append("")
    return nl.join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="provenance_review 端到端验证")
    parser.add_argument(
        "--stage",
        default=None,
        help="自定义暂存目录（默认 provenance_review/demo/runtime）",
    )
    args = parser.parse_args(argv)
    result = run_verification(stage=Path(args.stage) if args.stage else None)
    print("")
    print(
        f"验证总体结果: {'PASS' if result.ok else 'FAIL'}；"
        f"报告: {result.verification_md or '(仅暂存目录)'}"
    )
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

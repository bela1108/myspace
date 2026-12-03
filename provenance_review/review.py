"""案件重审：重新核验磁盘证据、运行 detect-secrets 复扫、重算等级并出报告。

重审是只读核验 + 报告追加：不会改写原始 baseline 或调用方清单，
只更新 case.json 中的最新核验状态与 review_history，并在 reports/ 下留痕。
即使源路径已经失效，只要 case.json 与工件/补录材料仍在，重审即可完成。
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from . import REVIEW_SCHEMA
from .fingerprints import sha256_file
from .fingerprints import utc_now
from .grading import Evaluation
from .grading import OccurrenceCheck
from .grading import PathCheck
from .grading import SupplementCheck
from .grading import evaluate_case
from .ingest import scan_file_discoveries
from .models import GRADE_LABELS
from .models import STATE_HASH_CHANGED
from .models import STATE_MISSING
from .models import STATE_NOT_REPRODUCED
from .models import STATE_RESCAN_CONFIRMED
from .models import CaseRecord
from .models import ReviewSnapshot
from .report import render_console
from .report import render_markdown
from .store import append_journal
from .store import load_case
from .store import reports_dir
from .store import save_case


@dataclass
class ReviewResult:
    schema: str
    case_id: str
    reviewed_at: str
    root: str
    root_exists: bool
    note: str
    summary: Dict[str, Any]
    findings: List[Dict[str, Any]]
    gaps: List[Dict[str, Any]]
    occurrence_checks: List[Dict[str, Any]]
    path_checks: List[Dict[str, Any]]
    supplement_checks: List[Dict[str, Any]]
    report_json: str
    report_md: str


def _manifest_digest_index(case: CaseRecord) -> Dict[str, str]:
    index: Dict[str, str] = {}
    for link in case.links:
        if link.sha256:
            index[link.path] = link.sha256
        for item in link.inputs:
            if item.sha256:
                index[item.path] = item.sha256
    return index


def build_path_checks(case: CaseRecord, root: Path) -> List[PathCheck]:
    """对所有留痕/清单涉及的路径做存在性与哈希核验（不读取内容语义）。"""
    manifest_digests = _manifest_digest_index(case)
    all_paths = set(case.pins.keys())
    all_paths.update(manifest_digests.keys())
    all_paths.update(occ.path for occ in case.occurrences)

    checks: List[PathCheck] = []
    for relative in sorted(all_paths):
        file_path = root / relative
        pin = case.pins.get(relative)
        recorded = pin.sha256 if pin is not None else manifest_digests.get(relative)
        if file_path.is_file():
            current = sha256_file(file_path)
            matches = current == recorded if recorded else None
            checks.append(
                PathCheck(
                    path=relative,
                    exists=True,
                    sha256=current,
                    size=file_path.stat().st_size,
                    recorded_sha256=recorded,
                    matches_recorded=matches,
                )
            )
        else:
            checks.append(
                PathCheck(
                    path=relative,
                    exists=False,
                    sha256=None,
                    size=None,
                    recorded_sha256=recorded,
                    matches_recorded=None,
                )
            )
    return checks


def build_occurrence_checks(
    case: CaseRecord,
    root: Path,
    path_check_by_path: Dict[str, PathCheck],
    reviewed_at: str,
) -> List[OccurrenceCheck]:
    """对每个发现点：路径核验 + detect-secrets 重新扫描复现。"""
    # 每个现存文件只扫描一次。
    rescan_index: Dict[str, set[tuple[str, str]]] = {}
    for occurrence in case.occurrences:
        path = occurrence.path
        if path in rescan_index:
            continue
        path_check = path_check_by_path.get(path)
        if path_check is None or not path_check.exists:
            rescan_index[path] = set()
            continue
        discoveries = scan_file_discoveries(root, path)
        rescan_index[path] = {
            (secret.type, secret.secret_hash) for secret in discoveries
        }

    checks: List[OccurrenceCheck] = []
    for occurrence in case.occurrences:
        path_check = path_check_by_path.get(occurrence.path)
        pin_prefix = (occurrence.pin_sha256 or "")[:12]
        if path_check is None or not path_check.exists:
            state = STATE_MISSING
            detail = f"路径当前不可读；建案留痕 SHA-256={pin_prefix}…"
            occurrence.verify_state = state
            occurrence.verify_detail = detail
            occurrence.last_reviewed_at = reviewed_at
            checks.append(
                OccurrenceCheck(
                    occurrence_id=occurrence.occurrence_id,
                    state=state,
                    detail=detail,
                    rescan_matched=False,
                    hash_matches_pin=None,
                    current_sha256=None,
                )
            )
            continue

        hash_matches = path_check.matches_recorded
        matched = (
            (occurrence.detector_type, occurrence.hashed_secret)
            in rescan_index.get(occurrence.path, set())
        )
        if hash_matches is False:
            state = STATE_HASH_CHANGED
            detail = "当前文件 SHA-256 与建案/清单留痕不一致"
        elif matched:
            state = STATE_RESCAN_CONFIRMED
            detail = (
                "detect-secrets 重扫复现该摘要，且文件哈希与留痕一致"
                if hash_matches is not False
                else "detect-secrets 复现该摘要"
            )
        else:
            state = STATE_NOT_REPRODUCED
            detail = "文件可读且哈希一致，但 detect-secrets 本次未复现该摘要"

        occurrence.verify_state = state
        occurrence.verify_detail = detail
        occurrence.last_reviewed_at = reviewed_at
        checks.append(
            OccurrenceCheck(
                occurrence_id=occurrence.occurrence_id,
                state=state,
                detail=detail,
                rescan_matched=matched,
                hash_matches_pin=hash_matches,
                current_sha256=path_check.sha256,
            )
        )
    return checks


def build_supplement_checks(case: CaseRecord, root: Path) -> List[SupplementCheck]:
    checks: List[SupplementCheck] = []
    for supplement in case.supplements:
        material = Path(supplement.material_path)
        if not material.is_absolute():
            material = root / material
        if material.is_file():
            current = sha256_file(material)
            matches = current == supplement.sha256
            supplement.material_present = True
            supplement.digest_matches = matches
            if matches:
                checks.append(
                    SupplementCheck(
                        supplement_id=supplement.supplement_id,
                        state="verified",
                        material_present=True,
                        digest_matches=True,
                        detail="补录材料存在且 SHA-256 与登记一致",
                    )
                )
            else:
                checks.append(
                    SupplementCheck(
                        supplement_id=supplement.supplement_id,
                        state="digest_mismatch",
                        material_present=True,
                        digest_matches=False,
                        detail="补录材料 SHA-256 与登记不一致",
                    )
                )
        else:
            supplement.material_present = False
            supplement.digest_matches = None
            checks.append(
                SupplementCheck(
                    supplement_id=supplement.supplement_id,
                    state="recorded_only",
                    material_present=False,
                    digest_matches=None,
                    detail="补录材料文件当前不在位，仅保留登记摘要",
                )
            )
    return checks


def review_case(
    case_dir_path: str | Path,
    root_override: Optional[str | Path] = None,
    note: str = "",
) -> ReviewResult:
    """加载案件并执行一次完整重审，写出报告并更新案件留痕。"""
    case_dir = Path(case_dir_path)
    case = load_case(case_dir)
    reviewed_at = utc_now()
    root = Path(root_override or case.workspace_root)
    root_exists = root.exists()

    path_checks = build_path_checks(case, root)
    path_check_by_path = {check.path: check for check in path_checks}
    occurrence_checks = build_occurrence_checks(
        case, root, path_check_by_path, reviewed_at
    )
    supplement_checks = build_supplement_checks(case, root)

    evaluation: Evaluation = evaluate_case(
        case, occurrence_checks, path_checks, supplement_checks
    )
    case.findings = evaluation.findings
    case.gaps = evaluation.gaps

    grade_counts: Dict[str, int] = {}
    for finding in evaluation.findings:
        grade_counts[finding.grade] = grade_counts.get(finding.grade, 0) + 1
    open_gaps = sum(1 for gap in evaluation.gaps if gap.status == "open")
    verified_supplements = sum(
        1 for check in supplement_checks if check.state == "verified"
    )
    summary = {
        "findings_total": len(evaluation.findings),
        "by_grade": {grade: grade_counts.get(grade, 0) for grade in [
            "L4", "L3", "L2", "L1", "L0"
        ]},
        "gaps_total": len(evaluation.gaps),
        "open_gaps": open_gaps,
        "supplements_total": len(case.supplements),
        "supplements_verified": verified_supplements,
        "root_exists": root_exists,
        "re_reviewable": True,
    }
    case.last_review = {
        "reviewed_at": reviewed_at,
        "summary": summary,
        "note": note,
    }

    result = ReviewResult(
        schema=REVIEW_SCHEMA,
        case_id=case.case_id,
        reviewed_at=reviewed_at,
        root=str(root),
        root_exists=root_exists,
        note=note,
        summary=summary,
        findings=[asdict(item) for item in evaluation.findings],
        gaps=[asdict(item) for item in evaluation.gaps],
        occurrence_checks=[asdict(item) for item in occurrence_checks],
        path_checks=[asdict(item) for item in path_checks],
        supplement_checks=[asdict(item) for item in supplement_checks],
        report_json="",
        report_md="",
    )
    result.report_md = render_markdown(case, result)
    result.report_json = json.dumps(asdict(result), indent=2, ensure_ascii=False)

    report_dir = reports_dir(case_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    stamp = reviewed_at.replace("-", "").replace(":", "").rstrip("Z")
    unique_suffix = uuid.uuid4().hex[:8]
    report_stem = f"review-{stamp}-{unique_suffix}"
    json_path = report_dir / f"{report_stem}.json"
    md_path = report_dir / f"{report_stem}.md"
    json_path.write_text(result.report_json + "\n", encoding="utf-8")
    md_path.write_text(result.report_md + "\n", encoding="utf-8")
    (report_dir / "latest.json").write_text(
        result.report_json + "\n", encoding="utf-8"
    )
    (report_dir / "latest.md").write_text(
        result.report_md + "\n", encoding="utf-8"
    )

    snapshot = ReviewSnapshot(
        reviewed_at=reviewed_at,
        report_json=json_path.name,
        report_md=md_path.name,
        grades={f.finding_id: f.grade for f in evaluation.findings},
        open_gaps=open_gaps,
        note=note,
    )
    case.review_history.append(snapshot)
    save_case(case_dir, case)
    append_journal(
        case_dir,
        {
            "event": "review_completed",
            "reviewed_at": reviewed_at,
            "grades": snapshot.grades,
            "open_gaps": open_gaps,
            "report_json": json_path.name,
            "report_md": md_path.name,
            "note": note,
        },
    )
    return result


def console_summary(case_dir_path: str | Path) -> str:
    """供 CLI 在重审后打印的紧凑中文摘要（不含任何密钥明文）。"""
    case = load_case(case_dir_path)
    return render_console(case, case.last_review)


def grade_label(grade: str) -> str:
    return GRADE_LABELS.get(grade, grade)

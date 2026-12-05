"""Build the synthetic but realistic evidence set for the audit.

The backup system is modelled as two complete TinyDB JSON byte strings. The
earlier dump contains the protected field on every case record; the later
dump is the state after the scenario's rewrites. An independent approval
register is authored separately (a different system), so scope matching can
be demonstrated without treating the backups as logs.

All personal-looking numbers are fictional. The builder is deterministic and
uses the TinyDB checkout vendored in this repository so the emitted bytes are
genuine TinyDB JSON serialization.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tinydb import TinyDB  # noqa: E402
from tinydb.table import Document  # noqa: E402

from .core import (  # noqa: E402
    APPROVALS_FILENAME,
    DEFAULT_TABLE,
    EARLIER_FILENAME,
    LATER_FILENAME,
    parse_timestamp,
)

EARLIER_REWRITE_TIME = "2026-11-20T02:14:37+08:00"
LATER_REWRITE_TIME = "2026-12-02T03:07:12+08:00"

# Material A: the earlier complete TinyDB dump. Doc ids are assigned 1..5 by
# insertion order and are the stable record keys used by the mapper.
EARLIER_RECORDS: list[dict[str, Any]] = [
    {
        "case_no": "MY-2026-0101",
        "title": "商户资质复核",
        "id_card": "11010119900307123X",
        "display_note": "材料已收讫",
    },
    {
        "case_no": "MY-2026-0102",
        "title": "合同争议问询",
        "id_card": "310104198511224517",
        "display_note": "电话复核备注",
    },
    {
        "case_no": "MY-2026-0103",
        "title": "账号注销申请",
        "id_card": "440305199207150028",
        "display_note": "用户要求回电",
    },
    {
        "case_no": "MY-2026-0104",
        "title": "发票异常核查",
        "id_card": "330106198801096621",
        "display_note": "已补传凭证",
    },
    {
        "case_no": "MY-2026-0105",
        "title": "违规内容处置",
        "id_card": "510107199512303314",
        "display_note": "待结案",
    },
]

# Material B: the later complete dump.
# * doc 1 and doc 4 are unchanged (protected field survives as direct evidence).
# * doc 2 and doc 3 keep the record but lose both display_note and id_card.
#   The display_note removal is covered by APPR-2026-1127-001; id_card is not.
# * doc 5 is gone entirely (covered by APPR-2026-1201-002 record removal).
# * doc 6 is a new record with an explicit id so mapping stays identity-based.
LATER_RECORDS: dict[int, dict[str, Any]] = {
    1: {
        "case_no": "MY-2026-0101",
        "title": "商户资质复核",
        "id_card": "11010119900307123X",
        "display_note": "材料已收讫",
    },
    2: {
        "case_no": "MY-2026-0102",
        "title": "合同争议问询",
    },
    3: {
        "case_no": "MY-2026-0103",
        "title": "账号注销申请",
    },
    4: {
        "case_no": "MY-2026-0104",
        "title": "发票异常核查",
        "id_card": "330106198801096621",
        "display_note": "已补传凭证",
    },
    6: {
        "case_no": "MY-2026-0106",
        "title": "新入驻商户登记",
        "id_card": "120103199905057733",
        "display_note": "自助注册",
    },
}

APPROVALS_REGISTER: dict[str, Any] = {
    "register": "independent-approval-receipts",
    "description": (
        "独立审批系统导出的手据登记，与 TinyDB 备份字节串分属两个系统；"
        "审批编号用于精确范围匹配，不提供数据库操作日志。"
    ),
    "approvals": [
        {
            "approval_no": "APPR-2026-1127-001",
            "issued_at": "2026-11-27T10:05:00+08:00",
            "approver": {
                "name": "林岚",
                "role": "数据治理审批人",
                "id": "U-DG-014",
            },
            "status": "approved",
            "scope": {
                "table": DEFAULT_TABLE,
                "doc_ids": [2, 3],
                "fields": ["display_note"],
                "record_action": "field_remove",
            },
            "purpose": "清理超过展示期限的客服展示备注字段",
            "execution_window": [
                "2026-11-27T09:00:00+08:00",
                "2026-11-30T18:00:00+08:00",
            ],
        },
        {
            "approval_no": "APPR-2026-1201-002",
            "issued_at": "2026-12-01T16:40:00+08:00",
            "approver": {
                "name": "周审计",
                "role": "案卷移交负责人",
                "id": "U-CASE-007",
            },
            "status": "approved",
            "scope": {
                "table": DEFAULT_TABLE,
                "doc_ids": [5],
                "fields": None,
                "record_action": "record_remove",
            },
            "purpose": "MY-2026-0105 结案后从在线库移除整条记录",
            "execution_window": [
                "2026-12-01T16:40:00+08:00",
                "2026-12-02T02:00:00+08:00",
            ],
        },
        {
            "approval_no": "APPR-2026-1128-003",
            "issued_at": "2026-11-28T11:20:00+08:00",
            "approver": {
                "name": "陈默",
                "role": "安全合规审批人",
                "id": "U-SEC-021",
            },
            "status": "approved",
            "scope": {
                "table": DEFAULT_TABLE,
                "doc_ids": [7],
                "fields": ["id_card"],
                "record_action": "field_remove",
            },
            "purpose": "对 doc_id=7 的在审记录执行身份证件号清理（两份备份中均无该记录）",
            "execution_window": [
                "2026-11-28T11:20:00+08:00",
                "2026-11-29T18:00:00+08:00",
            ],
        },
    ],
}


def _freeze_mtime(path: Path, iso_timestamp: str) -> None:
    epoch = parse_timestamp(iso_timestamp).timestamp()
    os.utime(path, (epoch, epoch))


def build_evidence(out_dir: str | Path) -> dict[str, Path]:
    """Write the two TinyDB byte strings and the approval register."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)

    earlier_path = target / EARLIER_FILENAME
    later_path = target / LATER_FILENAME
    approvals_path = target / APPROVALS_FILENAME

    if earlier_path.exists():
        earlier_path.unlink()
    db_earlier = TinyDB(str(earlier_path), indent=2, ensure_ascii=False)
    try:
        table_earlier = db_earlier.table(DEFAULT_TABLE)
        for record in EARLIER_RECORDS:
            table_earlier.insert(dict(record))
    finally:
        db_earlier.close()
    _freeze_mtime(earlier_path, EARLIER_REWRITE_TIME)

    if later_path.exists():
        later_path.unlink()
    db_later = TinyDB(str(later_path), indent=2, ensure_ascii=False)
    try:
        table_later = db_later.table(DEFAULT_TABLE)
        for doc_id, record in LATER_RECORDS.items():
            table_later.insert(Document(dict(record), doc_id=doc_id))
    finally:
        db_later.close()
    _freeze_mtime(later_path, LATER_REWRITE_TIME)

    approvals_path.write_text(
        json.dumps(APPROVALS_REGISTER, ensure_ascii=False, indent=2) + chr(10),
        encoding="utf-8",
    )

    return {
        "earlier": earlier_path,
        "later": later_path,
        "approvals": approvals_path,
    }

"""案件来源关系的数据模型与证据等级定义。

所有持久化对象都可 JSON 序列化；模型中不存在任何密钥明文字段。
hashed_secret 是 detect-secrets PotentialSecret.secret_hash
（对密钥明文取 SHA-1），属于可用于人工比对的摘要而非密钥本身。
"""

from __future__ import annotations

from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from . import CASE_SCHEMA


# ---------------------------------------------------------------------------
# 证据等级（针对“同一摘要”的来源归属结论，等级越高、可核实性越强）
# ---------------------------------------------------------------------------

GRADE_L4 = "L4"  # 全链复验：同摘要多来源 + 清单链闭合 + 所有节点当场复现
GRADE_L3 = "L3"  # 多源留痕、单端复验：链上留痕完整，至少一个节点可现场复验
GRADE_L2 = "L2"  # 链路可溯：清单/留痕完整，或链缺口已被核验过的补录材料佐证
GRADE_L1 = "L1"  # 生成链缺口：有发现对象，但构建关系缺失/断裂
GRADE_L0 = "L0"  # 仅历史线索：没有可对应的发现对象或清单条目

GRADE_LABELS: Dict[str, str] = {
    GRADE_L4: "L4 全链复验·多源闭合",
    GRADE_L3: "L3 多源留痕·单端复验",
    GRADE_L2: "L2 链路可溯·留痕完整",
    GRADE_L1: "L1 生成链缺口",
    GRADE_L0: "L0 仅历史线索",
}

GRADE_ORDER = [GRADE_L4, GRADE_L3, GRADE_L2, GRADE_L1, GRADE_L0]


# 来源角色
ROLE_SOURCE = "source"          # 源文件（构建输入）
ROLE_ARTIFACT = "artifact"     # 发布工件 / 生成目录产物（构建输出）
ROLE_UNKNOWN = "unknown"        # 无法通过清单判定角色


# 单个发现点在一次重审中的核验状态
STATE_RESCAN_CONFIRMED = "rescan_confirmed"    # detect-secrets 重新扫描复现 + 哈希一致
STATE_NOT_REPRODUCED = "not_reproduced"        # 文件可读且哈希一致，但摘要未再被检出
STATE_HASH_CHANGED = "hash_changed"            # 当前文件哈希与留痕不一致
STATE_MISSING = "missing"                      # 路径当前不可读（如源路径已失效）

STATE_LABELS: Dict[str, str] = {
    STATE_RESCAN_CONFIRMED: "现场复验一致",
    STATE_NOT_REPRODUCED: "摘要未复现",
    STATE_HASH_CHANGED: "文件哈希变化",
    STATE_MISSING: "路径不可读",
}


# 缺口代码
GAP_MISSING_MANIFEST_ENTRY = "missing_manifest_entry"
GAP_CHAIN_INPUT_UNMAPPED = "chain_input_unmapped"
GAP_CHAIN_NODE_UNPINNED = "chain_node_unpinned"
GAP_SOURCE_UNAVAILABLE = "source_path_unavailable"
GAP_ARTIFACT_UNAVAILABLE = "artifact_path_unavailable"
GAP_DIGEST_MISMATCH = "digest_mismatch"
GAP_FINDING_NOT_REPRODUCED = "finding_not_reproduced"
GAP_LEAD_UNMATCHED = "lead_unmatched"


@dataclass
class FilePin:
    """文件的哈希留痕（只存摘要，不存内容）。"""

    path: str
    sha256: str
    size: int
    captured_at: str


@dataclass
class BuildInput:
    """构建清单中声明的输入节点（源文件）。"""

    path: str
    role: str = ROLE_SOURCE
    sha256: Optional[str] = None
    size: Optional[int] = None


@dataclass
class BuildLink:
    """构建清单中的一个工件条目及其声明的生成关系。"""

    artifact_id: str
    path: str
    kind: str
    build_step: str
    sha256: Optional[str] = None
    size: Optional[int] = None
    build_command: Optional[str] = None
    inputs: List[BuildInput] = field(default_factory=list)
    manifest_ref: str = ""


@dataclass
class HistoricalLead:
    """安全同事交接的一条历史线索（路径可能已迁移到生成目录）。"""

    lead_id: str
    case_ref: str
    received_at: str
    reporter: str
    summary: str
    original_path: Optional[str] = None
    original_line: Optional[int] = None
    current_path: Optional[str] = None
    current_line: Optional[int] = None
    detector_type: Optional[str] = None
    hashed_secret: Optional[str] = None
    note: str = ""


@dataclass
class Occurrence:
    """一个 detect-secrets 发现对象在某个位置的来源化记录。

    对应一个 PotentialSecret，但只保留 PotentialSecret.json() 中
    可持久化的字段（type / filename / hashed_secret / line_number 等），
    绝不携带 secret_value 明文。
    """

    occurrence_id: str
    detector_type: str
    hashed_secret: str
    path: str
    line_number: Optional[int] = None
    origin: str = ""
    role: str = ROLE_UNKNOWN
    artifact_id: Optional[str] = None
    artifact_kind: Optional[str] = None
    pin_sha256: Optional[str] = None
    pin_size: Optional[int] = None
    verify_state: Optional[str] = None
    verify_detail: str = ""
    last_reviewed_at: Optional[str] = None


@dataclass
class Gap:
    """生成链/来源关系上的一个明确缺口。"""

    gap_id: str
    code: str
    message: str
    finding_id: Optional[str] = None
    paths: List[str] = field(default_factory=list)
    status: str = "open"  # open | supplemented | resolved
    supplement_ids: List[str] = field(default_factory=list)


@dataclass
class Supplement:
    """审查组补录的可追溯材料（哈希钉住，只记录元数据与摘要）。"""

    supplement_id: str
    target_type: str  # finding | gap | chain
    target_id: str
    kind: str
    title: str
    material_path: str
    sha256: str
    size: Optional[int]
    provided_by: str
    provided_at: str
    note: str = ""
    attests_chain: bool = False
    created_at: str = ""
    material_present: Optional[bool] = None
    digest_matches: Optional[bool] = None


@dataclass
class CaseFinding:
    """按“检测器类型 + 密钥摘要”聚合的一个案件发现项。

    同一摘要在源文件与多个工件中出现时，会聚合为同一项并挂接多个来源点。
    """

    finding_id: str
    detector_type: str
    hashed_secret: str
    occurrence_ids: List[str]
    paths: List[str]
    roles: List[str]
    multi_source: bool
    grade: str
    grade_label: str
    reasons: List[str]
    gap_codes: List[str] = field(default_factory=list)
    gap_ids: List[str] = field(default_factory=list)
    lead_ids: List[str] = field(default_factory=list)
    supplement_ids: List[str] = field(default_factory=list)
    live_verified: bool = False


@dataclass
class ReviewSnapshot:
    """一次重审的留痕快照。"""

    reviewed_at: str
    report_json: str
    report_md: str
    grades: Dict[str, str]
    open_gaps: int
    note: str = ""


@dataclass
class CaseRecord:
    """一个审查案件的完整可重审记录（case.json 的内存模型）。"""

    case_id: str
    title: str
    schema_version: str
    created_at: str
    updated_at: str
    workspace_root: str
    manifest_path: str
    manifest_id: Optional[str]
    baseline_refs: List[str]
    lead_refs: List[str]
    pins: Dict[str, FilePin]
    links: List[BuildLink]
    leads: List[HistoricalLead]
    occurrences: List[Occurrence]
    supplements: List[Supplement] = field(default_factory=list)
    findings: List[CaseFinding] = field(default_factory=list)
    gaps: List[Gap] = field(default_factory=list)
    review_history: List[ReviewSnapshot] = field(default_factory=list)
    last_review: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CaseRecord":
        return cls(
            case_id=data["case_id"],
            title=data.get("title", data["case_id"]),
            schema_version=data.get("schema_version", CASE_SCHEMA),
            created_at=data["created_at"],
            updated_at=data["updated_at"],
            workspace_root=data["workspace_root"],
            manifest_path=data["manifest_path"],
            manifest_id=data.get("manifest_id"),
            baseline_refs=list(data.get("baseline_refs", [])),
            lead_refs=list(data.get("lead_refs", [])),
            pins={
                key: FilePin(**value)
                for key, value in data.get("pins", {}).items()
            },
            links=[
                BuildLink(
                    artifact_id=item["artifact_id"],
                    path=item["path"],
                    kind=item.get("kind", ""),
                    build_step=item.get("build_step", ""),
                    sha256=item.get("sha256"),
                    size=item.get("size"),
                    build_command=item.get("build_command"),
                    inputs=[BuildInput(**inp) for inp in item.get("inputs", [])],
                    manifest_ref=item.get("manifest_ref", ""),
                )
                for item in data.get("links", [])
            ],
            leads=[HistoricalLead(**item) for item in data.get("leads", [])],
            occurrences=[Occurrence(**item) for item in data.get("occurrences", [])],
            supplements=[Supplement(**item) for item in data.get("supplements", [])],
            findings=[CaseFinding(**item) for item in data.get("findings", [])],
            gaps=[Gap(**item) for item in data.get("gaps", [])],
            review_history=[
                ReviewSnapshot(**item) for item in data.get("review_history", [])
            ],
            last_review=data.get("last_review"),
        )

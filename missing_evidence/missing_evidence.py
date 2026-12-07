"""缺失证据判定：结合 EVT/EVTX 读取范围与离线采集回执。

仅凭导出文件内零条目无法定性"无事件"。本脚本对每份空白导出件
分别评估文件侧证据（记录数、块完整性、dirty 标志）与回执侧证据
（采集身份权限、通道可用性、时间窗覆盖），给出保留状态：

- NO_EVENT_WITNESS        覆盖完整，可出具无事件见证
- INSUFFICIENT_PERMISSION 权限不全，保留差异原因
- CHANNEL_UNAVAILABLE     通道不可用，保留差异原因
- FILE_MISSING_CHUNKS     文件缺块，保留差异原因

判定只使用目标通道自身的回执与文件证据；相邻通道的完整覆盖
不为目标通道背书。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from dissect.eventlog import Evt, Evtx
from dissect.eventlog.exceptions import Error as EventlogError

EVTX_CHUNK_SIZE = 0x10000

STATE_NO_EVENT_WITNESS = "NO_EVENT_WITNESS"
STATE_INSUFFICIENT_PERMISSION = "INSUFFICIENT_PERMISSION"
STATE_CHANNEL_UNAVAILABLE = "CHANNEL_UNAVAILABLE"
STATE_FILE_MISSING_CHUNKS = "FILE_MISSING_CHUNKS"
STATE_INCOMPLETE_COVERAGE = "INCOMPLETE_COVERAGE"

STATE_LABELS = {
    STATE_NO_EVENT_WITNESS: "覆盖完整：可出具无事件见证",
    STATE_INSUFFICIENT_PERMISSION: "权限不全：保留，不出具无事件见证",
    STATE_CHANNEL_UNAVAILABLE: "通道不可用：保留，不出具无事件见证",
    STATE_FILE_MISSING_CHUNKS: "文件缺块：保留，不出具无事件见证",
    STATE_INCOMPLETE_COVERAGE: "时间窗覆盖不全：保留，不出具无事件见证",
}


def assess_evtx(path: Path) -> dict:
    """评估 EVTX 文件侧读取范围：记录数与块完整性。"""
    size = path.stat().st_size
    with path.open("rb") as fh:
        evtx = Evtx(fh)
        header = evtx.header
        expected_chunks = header.num_chunks
        present_chunks = max(0, (size - header.header_block_size) // EVTX_CHUNK_SIZE)
        records = sum(1 for _ in evtx)
    return {
        "format": "evtx",
        "file_size": size,
        "records_read": records,
        "expected_chunks": expected_chunks,
        "present_chunks": present_chunks,
        "missing_chunks": expected_chunks - present_chunks,
        "integrity_ok": present_chunks >= expected_chunks,
    }


def assess_evt(path: Path) -> dict:
    """评估 EVT 文件侧读取范围：记录数、dirty 标志与记录号跨度。"""
    with path.open("rb") as fh:
        evt = Evt(fh)
        records = sum(1 for _ in evt)
        span = evt.current_record_number - evt.oldest_record_number
        dirty = bool(evt.flags & 0x1)
    return {
        "format": "evt",
        "records_read": records,
        "dirty_flag": dirty,
        "record_span": span,
        "integrity_ok": records >= span,
    }


def assess_file(path: Path) -> dict:
    suffix = path.suffix.lower()
    if suffix == ".evtx":
        return assess_evtx(path)
    if suffix == ".evt":
        return assess_evt(path)
    raise ValueError(f"不支持的导出格式: {path}")


def determine(receipt: dict, file_evidence: dict) -> dict:
    """按回执与文件证据判定状态。仅用目标通道自身证据，不做跨通道背书。"""
    reasons = []

    if not receipt["channel_available"]:
        state = STATE_CHANNEL_UNAVAILABLE
        reasons.append("采集回执记录通道在采集时不可用，导出为空属采集失败而非无事件")
    elif not receipt["access"]["read_permission"] or receipt["access"]["denied_errors"]:
        state = STATE_INSUFFICIENT_PERMISSION
        denied = ", ".join(receipt["access"]["denied_errors"]) or "读取权限缺失"
        reasons.append(
            f"采集身份 {receipt['collector_identity']} 权限不全（{denied}），"
            "已发生记录对采集身份不可见，零条目不可信"
        )
    elif receipt["window_coverage"] != "complete":
        state = STATE_INCOMPLETE_COVERAGE
        reasons.append(f"采集时间窗覆盖为 {receipt['window_coverage']}，窗口外事件无法排除")
    elif not file_evidence["integrity_ok"]:
        state = STATE_FILE_MISSING_CHUNKS
        if file_evidence["format"] == "evtx":
            reasons.append(
                f"文件缺块：头部声明 {file_evidence['expected_chunks']} 块，"
                f"实际仅存 {file_evidence['present_chunks']} 块，"
                f"缺失 {file_evidence['missing_chunks']} 块，零可读条目是缺块假象"
            )
        else:
            reasons.append("EVT 文件记录跨度与可读记录数不符，存在缺失记录")
    elif file_evidence["records_read"] == 0:
        state = STATE_NO_EVENT_WITNESS
        reasons.append("回执确认权限完整、通道可用、时间窗全覆盖，文件完整且零条目，可出具无事件见证")
    else:
        state = STATE_NO_EVENT_WITNESS
        reasons.append(f"文件内含 {file_evidence['records_read']} 条记录，非空白材料")

    return {
        "state": state,
        "state_label": STATE_LABELS[state],
        "no_event_witness": state == STATE_NO_EVENT_WITNESS and file_evidence["records_read"] == 0,
        "reasons": reasons,
        "source_record_index": receipt["source_record_index"],
    }


def run_case(receipt_path: Path, base_dir: Path) -> dict:
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    export_path = base_dir / receipt["export_file"]
    try:
        file_evidence = assess_file(export_path)
        file_error = None
    except (EventlogError, ValueError, OSError) as exc:
        file_evidence = {
            "format": export_path.suffix.lstrip("."),
            "records_read": 0,
            "integrity_ok": False,
        }
        file_error = str(exc)

    result = determine(receipt, file_evidence)
    if file_error and result["state"] == STATE_NO_EVENT_WITNESS:
        result["state"] = STATE_FILE_MISSING_CHUNKS
        result["state_label"] = STATE_LABELS[STATE_FILE_MISSING_CHUNKS]
        result["no_event_witness"] = False
        result["reasons"] = [f"文件无法完整解析（{file_error}），零条目不可信"]

    return {
        "case": receipt_path.stem,
        "receipt_id": receipt["receipt_id"],
        "channel": receipt["channel"],
        "file_evidence": file_evidence,
        "determination": result,
    }


def main(argv: list[str]) -> int:
    base_dir = Path(argv[1]) if len(argv) > 1 else Path(__file__).resolve().parent
    receipts_dir = base_dir / "receipts"
    results = [run_case(p, base_dir) for p in sorted(receipts_dir.glob("*.json"))]

    out_path = base_dir / "results" / "determinations.json"
    out_path.parent.mkdir(exist_ok=True)
    out_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    for r in results:
        d = r["determination"]
        witness = "是" if d["no_event_witness"] else "否"
        print(f"[{r['case']}] 通道={r['channel']} 状态={d['state']} 无事件见证={witness}")
        for reason in d["reasons"]:
            print(f"  - {reason}")
        print(f"  - 原始采集记录索引: {d['source_record_index']}")
    print(f"判定结果已写入 {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

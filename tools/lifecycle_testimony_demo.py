from __future__ import annotations

import argparse
import io
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING
from uuid import UUID

from dissect.etl.testimony import Coverage, Lifecycle, Pause, ProviderWindow, TimeRange, build_report, read_etl
from tools.etl_fixture import BufferSpec, EventSpec, build_etl

if TYPE_CHECKING:
    from collections.abc import Sequence

    from dissect.etl.testimony import MissingRecord, TestimonyReport


PROVIDER = UUID("6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11")
START_EVENT_ID = 4101
STOP_EVENT_ID = 4102
UTC = timezone.utc


def main() -> None:
    """Build both ETL fixtures, verify them, and write the combined report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "reports",
        help="directory for the ETL fixtures and Markdown report",
    )
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)

    sequence_a_blob, sequence_a_case = sequence_a()
    sequence_b_blob, sequence_b_case = sequence_b()

    (args.output_dir / "sequence-a-pause.etl").write_bytes(sequence_a_blob)
    (args.output_dir / "sequence-b-covered.etl").write_bytes(sequence_b_blob)

    report_a = _report("Sequence A：生命周期横跨暂停", "sequence-a-pause.etl", sequence_a_blob, sequence_a_case)
    report_b = _report("Sequence B：完整落在启用期", "sequence-b-covered.etl", sequence_b_blob, sequence_b_case)

    markdown = "\n\n---\n\n".join(
        [
            report_a.to_markdown(),
            report_b.to_markdown(),
            _render_comparison((report_a, report_b)),
        ]
    )
    target = args.output_dir / "lifecycle-testimony.md"
    target.write_text(markdown + "\n", encoding="utf-8")
    print(f"wrote {target}")


def _report(
    label: str,
    etl_name: str,
    blob: bytes,
    scenario: tuple[Coverage, tuple[Lifecycle, ...]],
) -> TestimonyReport:
    coverage, lifecycles = scenario
    evidence = read_etl(io.BytesIO(blob))
    coverage = Coverage(
        session=coverage.session,
        provider_windows=coverage.provider_windows,
        pauses=coverage.pauses,
        record_gaps=coverage.record_gaps + evidence.derived_gaps,
    )
    return build_report(label, etl_name, evidence, coverage, lifecycles)


def sequence_a() -> tuple[bytes, tuple[Coverage, tuple[Lifecycle, ...]]]:
    base = datetime(2026, 11, 30, 9, 50, tzinfo=UTC)

    def at(minutes: int) -> datetime:
        return base + timedelta(minutes=minutes)

    def activity(number: int) -> UUID:
        return UUID(f"aaaaaaaa-0000-0000-0000-{number:012d}")

    a0, a1, a2, a3 = (activity(index) for index in range(1, 5))
    events = (
        EventSpec(at(12), PROVIDER, START_EVENT_ID, 1, a0),
        EventSpec(at(18), PROVIDER, STOP_EVENT_ID, 2, a0),
        EventSpec(at(25), PROVIDER, STOP_EVENT_ID, 2, a1),
        EventSpec(at(48), PROVIDER, STOP_EVENT_ID, 2, a2),
        EventSpec(at(52), PROVIDER, START_EVENT_ID, 1, a3),
        EventSpec(at(58), PROVIDER, STOP_EVENT_ID, 2, a3),
    )
    blob = build_etl([BufferSpec(events)], start=at(0), end=at(60))
    coverage = Coverage(
        session=TimeRange(at(0), at(60)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(at(10), at(60)), "provider enabled"),),
        pauses=(Pause(TimeRange(at(30), at(40)), "scheduled ETW pause"),),
    )
    lifecycles = (
        Lifecycle("A0-control", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, a0, at(12), at(18)),
        Lifecycle("A1-provider-off", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, a1, at(5), at(25)),
        Lifecycle("A2-spans-pause", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, a2, at(35), at(48)),
        Lifecycle("A3-control", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, a3, at(52), at(58)),
    )
    return blob, (coverage, lifecycles)


def sequence_b() -> tuple[bytes, tuple[Coverage, tuple[Lifecycle, ...]]]:
    base = datetime(2026, 11, 30, 10, 50, tzinfo=UTC)

    def at(minutes: int) -> datetime:
        return base + timedelta(minutes=minutes)

    def activity(number: int) -> UUID:
        return UUID(f"bbbbbbbb-0000-0000-0000-{number:012d}")

    b0, b1, b2, b3 = (activity(index) for index in range(1, 5))
    buffer_zero = BufferSpec(
        (
            EventSpec(at(4), PROVIDER, START_EVENT_ID, 1, b0),
            EventSpec(at(10), PROVIDER, STOP_EVENT_ID, 2, b0),
            EventSpec(at(20), PROVIDER, STOP_EVENT_ID, 2, b1),
        )
    )
    buffer_one = BufferSpec(
        (
            EventSpec(at(32), PROVIDER, STOP_EVENT_ID, 2, b2),
            EventSpec(at(40), PROVIDER, START_EVENT_ID, 1, b3),
            EventSpec(at(46), PROVIDER, STOP_EVENT_ID, 2, b3),
        ),
        lost=True,
    )
    blob = build_etl([buffer_zero, buffer_one], start=at(0), end=at(70))
    coverage = Coverage(
        session=TimeRange(at(0), at(70)),
        provider_windows=(ProviderWindow(PROVIDER, TimeRange(at(0), at(70)), "provider enabled"),),
    )
    lifecycles = (
        Lifecycle("B0-control", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, b0, at(4), at(10)),
        Lifecycle("B1-fully-covered", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, b1, at(12), at(20)),
        Lifecycle("B2-buffer-loss", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, b2, at(24), at(32)),
        Lifecycle("B3-control", PROVIDER, START_EVENT_ID, STOP_EVENT_ID, b3, at(40), at(46)),
    )
    return blob, (coverage, lifecycles)


def _render_comparison(reports: Sequence[TestimonyReport]) -> str:
    lines = [
        "# 两序列对比",
        "",
        "> 证据来源：`sequence-a-pause.etl` / `sequence-b-covered.etl` 均由 `dissect.etl` 解析；"
        "它们是按题目条件构造的可复现 fixture，不包含真实客户数据。",
        "> 重新生成：`python -m tools.lifecycle_testimony_demo`（默认写入 `reports/`）。",
        "",
        "| 序列 | 生命周期 | 症状 | 覆盖证据 | 判定 | 责任 |",
        "|---|---|---|---|---|---|",
    ]
    lines.extend(
        (
            f"| {report.label.split('：')[0]} | `{finding.lifecycle.name}` | "
            f"{problem.role} 未观测到 | {_coverage_summary(problem)} | "
            f"`{problem.verdict.value}` | {', '.join(problem.owners)} |"
        )
        for report in reports
        for finding in report.lifecycles
        for problem in finding.problems
    )

    lines.extend(
        [
            "",
            "## 对比结论",
            "",
            "- **A2-spans-pause** 与 **B1-fully-covered** 表面症状相同：都只有 stop 记录、start 未观测到。",
            "- 对照生命周期 A0/A3/B0/B3 都成对出现，说明正常路径下 start/stop 都能被采集；"
            "因此 B1 不是“该类事件天然只有 stop”的问题。",
            "- A2 的 start 落在确认的会话暂停内，ETW 本来就不应有该记录；这不能作为采集方漏采证据，"
            "只能找服务方从自身日志补 start。",
            "- B1 的 start 候选时间完全落在会话内、provider 启用期内，且不在暂停/记录间隙中；"
            "这是覆盖可证的缺失，只能找采集方从 buffer/上游 ETW 会话找回。",
            "- B2 的 start 落在 `EVENTS_LOST` 推导出的 buffer 间隙内；只能找采集方解释/找回 ETL 记录，"
            "在间隙补齐前不能把未观测记录归因于服务方。",
            "- A1 的 start 落在 provider 未启用区间；只能找服务方补录，采集方当时不可见。",
            "",
            "## 对双方声明的核验",
            "",
            "- 运维“服务正常”与 B1 不矛盾：如果服务确实产生了 start，那么覆盖可证时它本应出现在 ETL 中；"
            "缺失指向采集侧，而不是服务未启动。",
            "- 采集组“采集正常”被 B1 反驳：同一条会话、同一个 provider、完整启用期内，stop 在而 start 不在，"
            "且没有暂停/间隙可解释。",
            "- A1/A2 不构成对采集组的反驳：它们分别落在 provider 未启用和会话暂停的盲区；"
            "服务方自己的生命周期日志才是可补来源。",
            "",
        ]
    )
    return "\n".join(lines)


def _coverage_summary(problem: MissingRecord) -> str:
    if problem.verdict.value == "missing_confirmed":
        return "候选时间全部可见（会话内 + provider 启用 + 无暂停/间隙）"
    kinds = sorted({blocker.kind.value for blocker in problem.blockers})
    return "盲区：" + ", ".join(kinds)


if __name__ == "__main__":
    main()

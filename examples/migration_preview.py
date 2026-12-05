#!/usr/bin/env python3
"""Migration preview CLI for the test-zone to partner-review migration.

This example drives dns.migration with the canonical data-center scenario:
a subset of records leaves the test zone testlab.example. for partner
review in partner-review.example., while operations aliases are allowed to
depend on the confidential zone ops-secret.internal.

The two records that look like nothing more than a local-name change are:

* portal CNAME app -- its closure ends in public address records, so it
  enters the public package;
* ops-portal CNAME ops-app CNAME bastion.ops-secret.internal. -- its
  closure reaches the confidential zone, so it becomes an internal audit
  entry and its real dependency names never appear in public output.

Run the bundled demo:

    python examples/migration_preview.py --output-dir migration_preview_out

Or run against custom inputs:

    python examples/migration_preview.py --zone-file path/to/source.zone \
        --plan-file path/to/plan.json --output-dir out/

The plan JSON format is:

    {
      "source_origin": "testlab.example.",
      "target_origin": "partner-review.example.",
      "protected_zones": ["ops-secret.internal."],
      "seeds": [{"owner": "portal", "rdtype": "CNAME"}]
    }

Written artifacts:
    public_package.zone   partner-ready rebound zone (public closure only)
    public_manifest.json  structured public ticket manifest
    audit_list.json       internal audit entries with real dependency names
    audit_report.md       Chinese internal audit report
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

# Allow running the script directly from a checkout without installing
# dnspython (the normal supported flow is an editable install or PYTHONPATH).
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import dns.migration as migration  # noqa: E402
import dns.rdatatype  # noqa: E402
import dns.zone  # noqa: E402
import dns.exception  # noqa: E402

SOURCE_ORIGIN = "testlab.example."
TARGET_ORIGIN = "partner-review.example."
PROTECTED_ZONES = ["ops-secret.internal."]
DEFAULT_OUTPUT_DIR = "migration_preview_out"

#: Bundled source/test zone.  Comments are ASCII on purpose; the Chinese
#: business narrative lives in the generated audit report and console output.
SCENARIO_ZONE_TEXT = """\
$ORIGIN testlab.example.
$TTL 300
@          IN SOA  ns1.testlab.example. ops.testlab.example. 2026120601 7200 3600 1209600 300
@          IN NS   ns1
ns1        IN A    198.51.100.10

; Migration batch: records selected to leave the test zone for partner review.
portal     IN CNAME app
app        IN A    198.51.100.30
app        IN AAAA 2001:db8::30

www        IN A    198.51.100.20
web        IN CNAME www
docs       IN CNAME docs-cdn
docs-cdn   IN CNAME cdn.public-cdn.example.

; Operations aliases that depend on the confidential operations zone.
ops-portal IN CNAME ops-app
ops-app    IN CNAME bastion.ops-secret.internal.
monitor    IN CNAME monitor.ops-secret.internal.
"""

SEED_PLAN: list[migration.Seed] = [
    migration.Seed("portal", "CNAME"),
    migration.Seed("ops-portal", "CNAME"),
    migration.Seed("web", "CNAME"),
    migration.Seed("www", "A"),
    migration.Seed("docs", "CNAME"),
    migration.Seed("monitor", "CNAME"),
]


def load_plan(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise migration.MigrationError(f"plan file {path} must contain a JSON object")
    return data


def seeds_from_plan(plan: dict[str, Any]) -> list[migration.Seed]:
    raw_seeds = plan.get("seeds")
    if not isinstance(raw_seeds, list) or not raw_seeds:
        raise migration.MigrationError("plan must define a non-empty seeds list")
    seeds: list[migration.Seed] = []
    for entry in raw_seeds:
        if isinstance(entry, str):
            seeds.append(migration.Seed(entry))
        elif isinstance(entry, dict) and isinstance(entry.get("owner"), str):
            rdtype = entry.get("rdtype")
            rdtype = rdtype if isinstance(rdtype, str) else None
            seeds.append(migration.Seed(entry["owner"], rdtype))
        else:
            raise migration.MigrationError(f"invalid seed entry: {entry!r}")
    return seeds


def build_preview_from_args(args: argparse.Namespace) -> migration.MigrationPreview:
    if args.plan_file is not None:
        plan = load_plan(Path(args.plan_file))
        source_origin = str(plan.get("source_origin", args.source_origin))
        target_origin = str(plan.get("target_origin", args.target_origin))
        protected = plan.get("protected_zones", args.protected_zone or PROTECTED_ZONES)
        seeds = seeds_from_plan(plan)
    else:
        source_origin = args.source_origin
        target_origin = args.target_origin
        protected = args.protected_zone or PROTECTED_ZONES
        seeds = SEED_PLAN

    if args.zone_file is not None:
        zone_text = Path(args.zone_file).read_text(encoding="utf-8")
    else:
        zone_text = SCENARIO_ZONE_TEXT

    # Migration inputs may be partial zone excerpts (selected records only),
    # so do not require the apex SOA/NS that a complete zone would contain.
    zone = dns.zone.from_text(
        zone_text,
        origin=source_origin,
        relativize=True,
        check_origin=False,
    )
    policy = migration.DisclosurePolicy.create(protected)
    return migration.build_preview(zone, seeds, target_origin, policy)


def _hop_line(hop: migration.ChainHop, blocked_names: set[str]) -> str:
    edge = ""
    if hop.referenced is not None:
        marker = " [保密依赖]" if hop.referenced.to_text() in blocked_names else ""
        edge = f" -> {hop.referenced.to_text()}{marker}"
    rdtype_text = dns.rdatatype.to_text(hop.rdtype)
    return (
        f"    - [{hop.relation}] {hop.owner.to_text()} "
        f"{rdtype_text} {hop.rdata_text}{edge}"
    )


def render_audit_report(preview: migration.MigrationPreview) -> str:
    """Render the Chinese internal-audit Markdown report with real names."""
    zone_list = ", ".join(zone.to_text() for zone in preview.protected_zones)
    lines: list[str] = [
        "# DNS 迁移预览 · 内审待审清单",
        "",
        "> **内部资料 / INTERNAL ONLY**：本文件包含保密区真实依赖名，"
        "仅供内审处理，不得随合作方公开工单发出。",
        "",
        f"- 源区（测试区）：{preview.source_origin.to_text()}",
        f"- 目标区（合作方复核区）：{preview.target_origin.to_text()}",
        f"- 保密区策略后缀：{zone_list}",
        "",
        "## 分流结论",
        "",
        f"- 迁移种子记录：{len(preview.items)} 条；"
        f"进入公开包：{len(preview.public_items)} 条；"
        f"进入待审清单：{len(preview.audit_entries)} 条。",
        f"- 公开包共 {len(preview.public_records)} 行重绑定记录，"
        "已通过泄漏守卫校验，不含任何内审依赖名。",
        "- 两条看似只改本地名称的记录中：portal 的闭包仅含可披露记录，"
        "进入公开包；ops-portal 的别名闭包触及保密区，进入本清单。",
        "",
        "## 待审条目",
        "",
    ]

    for entry in preview.audit_entries:
        blocked = set(entry.blocked_names)
        lines.extend(
            [
                f"### {entry.audit_id} · {entry.seed_owner}（{entry.seed_rdtype}）",
                "",
                "- 处置：暂缓公开，转内审",
                "- 命中保密区：" + ", ".join(entry.protected_zones),
                "- 阻塞依赖名：" + ", ".join(entry.blocked_names),
                "- 判定原因：",
            ]
        )
        for reason in entry.reasons:
            lines.append(f"  - {reason}")
        lines.append("- 依赖闭包链路（含内部真实名称）：")
        for hop in entry.chain:
            lines.append(_hop_line(hop, blocked))
        lines.extend(
            [
                "- 建议处置：暂缓发布该记录；将别名改指至已批准的公开目标，"
                "或取得保密依赖的书面披露许可后重跑预览。",
                f"- 可对外脱敏摘要（不含真实依赖名）：{entry.public_summary}",
                "",
            ]
        )

    lines.extend(
        [
            "## 公开包内容（供合作方复核）",
            "",
            "详见 public_package.zone 与 public_manifest.json；"
            "其中记录均已重绑定到目标区，相对名按新原点重定基，"
            "外部公开别名目标保持绝对名。",
            "",
            "## 复核步骤",
            "",
            "1. 内审逐条确认待审条目：批准披露、改指公开目标，或维持隔离。",
            "2. 处理完成后调整迁移计划并重跑本预览，直到 audit_list.json 为空。",
            "3. 核对 public_package.zone 可被 dnspython 解析且别名闭包完整。",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def render_console_summary(
    preview: migration.MigrationPreview, output_dir: Path
) -> str:
    lines = [
        "DNS 迁移预览已生成（dnspython name/zone）",
        f"  源区 {preview.source_origin.to_text()} -> "
        f"目标区 {preview.target_origin.to_text()}",
        "  保密区后缀: "
        + ", ".join(zone.to_text() for zone in preview.protected_zones),
        "",
        "记录分流:",
    ]
    for item in preview.items:
        if item.seed_rdtype is not None:
            rdtype_text = dns.rdatatype.to_text(item.seed_rdtype)
        else:
            rdtype_text = "ALL"
        if item.status is migration.Disposition.PUBLIC:
            verdict = "公开包  "
            extra = f"重绑定 -> {item.rebound_seed_owner.to_text()}"
        else:
            verdict = f"待审 {item.audit_id}"
            blocked = ", ".join(dep.name.to_text() for dep in item.blocked)
            extra = f"保密依赖: {blocked}"
        lines.append(
            f"  [{verdict:8s}] {item.seed_owner.to_text():34s} "
            f"{rdtype_text:5s} {extra}"
        )
    lines.extend(
        [
            "",
            f"公开包记录数: {len(preview.public_records)}；"
            f"待审条目数: {len(preview.audit_entries)}",
            "泄漏守卫: 通过（公开输出不含内审依赖名）",
            "产物目录:",
            f"  {output_dir / 'public_package.zone'}",
            f"  {output_dir / 'public_manifest.json'}",
            f"  {output_dir / 'audit_list.json'}",
            f"  {output_dir / 'audit_report.md'}",
        ]
    )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build a DNS migration preview with public/audit partitioning."
    )
    parser.add_argument(
        "--zone-file",
        type=str,
        default=None,
        help="source zone master file; defaults to the bundled scenario zone.",
    )
    parser.add_argument(
        "--plan-file",
        type=str,
        default=None,
        help="JSON migration plan (seeds, origins, protected zones).",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=DEFAULT_OUTPUT_DIR,
        help=(
            "directory for the four output artifacts "
            f"(default: {DEFAULT_OUTPUT_DIR})."
        ),
    )
    parser.add_argument(
        "--source-origin",
        type=str,
        default=SOURCE_ORIGIN,
        help="source zone origin (used with the bundled scenario or no plan).",
    )
    parser.add_argument(
        "--target-origin",
        type=str,
        default=TARGET_ORIGIN,
        help="destination/partner review zone origin.",
    )
    parser.add_argument(
        "--protected-zone",
        action="append",
        default=None,
        help="protected/confidential zone suffix; may be repeated.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    output_dir = Path(args.output_dir)
    try:
        preview = build_preview_from_args(args)
        preview.assert_public_clean()
        output_dir.mkdir(parents=True, exist_ok=True)
        artifacts = {
            "public_package.zone": preview.render_public_zone(),
            "public_manifest.json": preview.render_public_manifest(),
            "audit_list.json": preview.render_audit_manifest(),
            "audit_report.md": render_audit_report(preview),
        }
        for filename, content in artifacts.items():
            (output_dir / filename).write_text(content, encoding="utf-8")
    except (migration.MigrationError, dns.exception.DNSException) as exc:
        print(f"migration preview failed: {exc}", file=sys.stderr)
        return 1
    print(render_console_summary(preview, output_dir))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

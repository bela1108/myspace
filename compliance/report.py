"""CLI: render the compliance evidence summary for a config file."""

from __future__ import annotations

import argparse
import json
import sys

from . import evidence


def _fmt_bytes(value):
    return "n/a" if value is None else str(value)


def render_text(result):
    lines = []
    by_window = {}
    for report in result["direction_reports"]:
        by_window.setdefault(report["window"], []).append(report)
    verdicts = {v["window"]: v for v in result["window_verdicts"]}

    for window_name, reports in by_window.items():
        verdict = verdicts[window_name]
        lines.append("== 窗口 {} [{:.0f}, {:.0f}] ==".format(
            window_name, verdict["start"], verdict["end"]))
        for report in reports:
            head = "  {}/{} {}".format(
                report["point"], report["window"], report["direction"])
            if not report["responsible"]:
                lines.append(head + " 不负责该方向 -> " + report["zero_meaning"])
                continue
            lines.append(
                head
                + " 字节下界={} 包数={} 覆盖率={:.1%}".format(
                    report["bytes_lower_bound"],
                    report["packets"],
                    report["coverage_ratio"],
                )
            )
            if report["zero_kind"]:
                lines.append("    零值类型: " + report["zero_meaning"])
        lines.append("  窗口判定: " + verdict["verdict"])
        for reason in verdict["reasons"]:
            lines.append("    - " + reason)
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="registered windows / capture points JSON")
    parser.add_argument(
        "--json", action="store_true", help="emit machine-readable JSON only"
    )
    args = parser.parse_args(argv)
    result = evidence.run(args.config)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


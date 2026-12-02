"""Entry point for ``python -m audit_review``."""

from __future__ import annotations

from pathlib import Path

from .lifecycle import run_lifecycle_demos
from .report import write_reports
from .service import run_all_orders


def main() -> int:
    runs = run_all_orders()
    lifecycle = run_lifecycle_demos()
    out_dir = Path(__file__).resolve().parent
    json_path, md_path = write_reports(runs, lifecycle, out_dir)

    print("审计服务能力约束场景：三种本地插件 × 六种挂载顺序")
    all_ok = True
    for index, run in enumerate(runs, start=1):
        status = "OK " if run.consistent else "FAIL"
        called = [
            f"{row['plugin']}.{row['implementation']}({row['wrapper_kind']})"
            for row in run.checklist_rows
        ]
        print(f"[{status}] 顺序 {index}: {' -> '.join(run.order)}")
        print(f"       审查清单实际调用: {called}")
        for mismatch in run.mismatches:
            all_ok = False
            print(f"       MISMATCH: {mismatch}")
    for name, demo in (
        ("动态注册", lifecycle["dynamic_registration"]),
        ("注销", lifecycle["deregistration"]),
        ("递归钩子", lifecycle["recursive_hooks"]),
    ):
        status = "OK " if demo["consistent"] else "FAIL"
        print(f"[{status}] 生命周期演示: {name}")
        if not demo["consistent"]:
            all_ok = False

    all_ok = all_ok and lifecycle["all_consistent"]
    print(f"\n报告已写入: {json_path}")
    print(f"清单已写入: {md_path}")
    print("总体结论:", "全部一致 ✅" if all_ok else "存在不一致 ❌")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

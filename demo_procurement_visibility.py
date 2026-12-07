#!/usr/bin/env python3
"""端到端演示：两个部门、三张临时表的采购复核可见域查询。

运行：``.venv/bin/python demo_procurement_visibility.py``

脚本会打印可检查的 Peewee 查询构造（SQL + 参数渲染）、分页报告、
批量导出扁平行、另一部门视角、隐藏侧增量不变性核对与旧接口结果，
并在任何不变量被破坏时以非零状态退出。
"""

from __future__ import annotations


import json
import sys

import procurement_visibility as pv


def print_json(title: str, payload: object) -> None:
    print(f"\n=== {title} ===")
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def main() -> int:
    schema, reviewer, fixture = pv.make_standard_world()
    service = pv.ProjectReportService(schema, reviewer)

    plan = service.build_plan(page=1, page_size=3)
    print("=== 1. 可检查查询计划（page=1, page_size=3）===")
    print(plan.rendered())
    print("\n计划元数据:", json.dumps(plan.as_dict(), ensure_ascii=False)[:400], "...")

    print("\n=== 2. 分页报告（采购复核部视角，page_size=3）===")
    for page_no in (1, 2):
        page = service.fetch_page(page_no, 3)
        print_json(
            f"报告第 {page_no} 页 / total={page.total} / "
            f"total_pages={page.total_pages} / has_next={page.has_next}",
            page.to_report_dict(reviewer, service.ordering),
        )

    print("\n=== 3. 批量导出（同一查询构造，batch_size=2）===")
    rows = service.export_rows(batch_size=2)
    print_json(f"导出 {len(rows)} 条允许的主表条目（最小关联信息）", rows)

    other_reviewer = pv.Reviewer(department_code=pv.DEPARTMENT_OTHER)
    other_page = pv.ProjectReportService(schema, other_reviewer).fetch_page(1, 10)
    print_json(
        "4. 另一部门（供应商联络部）视角",
        {
            "total": other_page.total,
            "codes": [entry.code for entry in other_page.items],
            "p4_contacts": [
                {
                    "contact_id": contact.contact_id,
                    "name": contact.name,
                    "department_code": contact.department_code,
                    "role": contact.role,
                }
                for entry in other_page.items
                if entry.code == "P4"
                for contact in entry.contacts
            ],
        },
    )

    augmented_schema = pv.install_temp_schema()
    augmented_fixture = pv.seed_augmented_hidden(augmented_schema)
    augmented_service = pv.ProjectReportService(augmented_schema, reviewer)
    before = [
        (entry.code, entry.visible_contact_count,
         tuple(contact.contact_id for contact in entry.contacts))
        for entry in service.export_reports()
    ]
    after = [
        (entry.code, entry.visible_contact_count,
         tuple(contact.contact_id for contact in entry.contacts))
        for entry in augmented_service.export_reports()
    ]
    assert before == after, "hidden-side augmentation changed external view"
    assert service.count_projects() == augmented_service.count_projects() == 5
    print("\n=== 5. 隐藏侧增量不影响对外口径 ===")
    print("外部可见条目保持:", [code for code, _, _ in before],
          "total =", augmented_service.count_projects())
    print("内部审计（标准场景）:", pv.internal_department_audit(schema))
    print("内部审计（追加隐藏数据）:", pv.internal_department_audit(augmented_schema))
    print("追加后隐藏连接原始行数:", augmented_fixture.raw_link_rows)

    legacy = pv.legacy_project_page(
        schema, pv.DEPARTMENT_REVIEW, page=1, page_size=3
    )
    print_json("6. 旧查询接口 legacy_project_page（结构保持不变）", legacy)

    denied = False
    try:
        pv.get_contact_detail(schema, reviewer, fixture.contact_ids["C5"])
    except pv.ContactAccessError:
        denied = True
    assert denied, "cross-department contact detail must be denied"
    print("\n7. 跨部门联系人明细访问已被拒绝（ContactAccessError）")

    schema.db.close()
    augmented_schema.db.close()
    print("\nDEMO OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

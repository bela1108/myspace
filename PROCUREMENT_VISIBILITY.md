# 采购复核项目可见域查询（Peewee）

本目录新增的三个文件实现任务要求的“同一可见域”查询构造：

- `procurement_visibility.py`：可见域、查询构造、报告组装、批量导出、旧接口与两部门三表夹具。
- `test_procurement_visibility.py`：17 个 `unittest` 用例（pytest 亦可收集），覆盖全部不变量。
- `demo_procurement_visibility.py`：可直接运行的端到端自检演示，打印可检查 SQL 与报告。

## 业务规则与实现映射

| 任务要求 | 实现位置 | 保证方式 |
| --- | --- | --- |
| 采购复核员查共同参与的项目 | `Reviewer` + `VisibilityScope.visible_projects` | 主表项目必须存在至少一条本部门可见连接才进入域 |
| 联系人明细只允许自己部门访问 | `VisibilityScope.visibility_condition`、`get_contact_detail` | 所有关联查询带 `contact.department_code = reviewer.department_code`；跨部门明细抛 `ContactAccessError` |
| 隐藏后分页总数不得泄露隐藏部联系数量 | `ProjectReportService.build_count_query` | 总数是 `COUNT(DISTINCT project.id)`，与连接行/联系人数无关 |
| 批量导出提供可检查的查询构造 | `QueryPlan` / `Statement` / `build_plan`、`iter_export` | 每条语句保留 Peewee 编译的 `sql` 与 `params`，`rendered_sql()` 可人工检查 |
| 关联、聚合、分页使用同一可见域 | `VisibilityScope.visible_projects/visible_pairs/visible_counts` | 分页查询同时关联去重项目域与可见计数聚合；总数复用同一项目域 |
| 报告带允许的主表条目和最小关联信息 | `ProjectReportEntry` / `ContactInfo` / `PageResult.to_report_dict` | 关联信息仅 id/姓名/部门/角色，不含电话/邮箱 |
| 旧查询接口继续可用 | `legacy_project_page` / `list_projects_legacy` | 保留 `(schema, department, page, page_size)` 签名与 `page/page_size/total/items` 字典结构 |
| 两个部门三张临时表 | `install_temp_schema`（`Meta.temporary=True`）与 `seed_fixture` | `tmp_project`、`tmp_contact`、`tmp_project_contact`；部门取值 `review` 与 `supplier_liaison` |
| 覆盖公开项目、隐藏联系人、重复连接 | `FIXTURE_PROJECTS/CONTACTS/LINKS` | 6 项目、8 联系人（4 可见 + 4 隐藏）、13 组连接对、25 行含重复连接；P4 仅连隐藏联系人，P2 的本部门连接重复 5 次 |
| 同页公开数量与排序只由可见关系决定 | `ORDER_SORT` / `ORDER_VISIBLE_CONTACTS` | 默认按 `sort_no, id` 稳定排序；可见联系人数排序用 `COUNT(DISTINCT contact.id)`，隐藏与重复不影响排名 |

## 夹具数据的关键事实

采购复核部（`review`，复核员所属）可见项目为 `P1, P2, P3, P5, P6`，共 5 条主表条目；
`P4` 只连接供应商联络部（`supplier_liaison`）联系人，对复核员不可见。

标准场景的内部审计口径（不对外）：

- `review`：4 个联系人、关联 5 个项目、12 行连接记录（含重复）。
- `supplier_liaison`：4 个联系人、关联 6 个项目、13 行连接记录（含重复）。

`seed_augmented_hidden` 额外追加 2 个隐藏联系人、15 行隐藏重复连接和 1 个仅隐藏项目
`P7`（隐藏侧变为 6 联系人 / 28 行连接）。测试断言：复核员的分页总数、每页条目、
排序、联系人和导出结果与标准场景完全一致，而内部审计计数发生变化——
证明外部口径不会通过总数或排序泄露隐藏部门数量。

## 运行方式

```sh
# 定向测试（无需 pytest）
.venv/bin/python -m unittest test_procurement_visibility -v

# 端到端演示（打印 SQL 计划、报告、导出、不变量核对）
.venv/bin/python demo_procurement_visibility
```

## 设计要点

1. 不要对“项目 ⋈ 连接 ⋈ 联系人”的原始 JOIN 结果直接 `COUNT(*)` 或排序：
   重复连接行和一对多联系人会造成扇出，使总数与排名被隐藏部门和重复数据污染。
2. 可见域先收敛为“每个项目一行”的去重项目子查询；计数聚合使用
   `COUNT(DISTINCT contact.id)` 消除重复连接。
3. 分页使用 `LIMIT/OFFSET` 加 `(sort_no, id)` 稳定 tie-break；总数查询与
   分页查询共享同一个 `visible_projects` 派生表构造。
4. 完整联系人明细（电话/邮箱）只在 `get_contact_detail` 的部门校验通过后返回；
   报告与导出行永远只携带最小关联字段。
5. `internal_department_audit` / `internal_contact_directory` 是显式的内部
   审计口径，不带部门过滤，仅用于独立核对，不进入对外报告。

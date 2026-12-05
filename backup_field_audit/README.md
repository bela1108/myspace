# backup_field_audit

对“备份系统只保存两份 TinyDB 完整 JSON 字节串、没有操作日志”的场景做**保守取证分析**的自包含工具包。

它把两份完整 TinyDB 转储字节串当作唯一的一级证据，把独立审批登记当作另一系统的手据，
输出中文审计报告 `AUDIT_REPORT.md` 与机器可读结果 `analysis_result.json`。

## 它回答什么

审计员想知道受保护字段（本案例为 `id_card`，身份证件号）何时从库里消失。工具严格区分三类结论：

1. **原件中现存的证词**：字节串里可直接核验的字段存在事实（包括较晚材料中仍然存活的受保护字段）。
2. **整文件重写后无法推断的删除动作**：TinyDB 每次写入都是整张库 JSON 的截断重写；两份切片之间没有日志，
   只能把“由存在变缺席”夹逼在两个重写见证时间之间，不能给出具体动作、准确时刻或责任人。
3. **独立审批编号可证明的操作范围**：审批登记按 `表 + doc_id 集合 + 字段集合/动作` 做精确匹配；
   命中只能证明授权范围与观测差异一致，审批时间不等于执行时间；范围外或无观测的审批不能用来归属。

内置合成案例的结论：`id_card` 在材料 A 的 doc_id=1..5 现存，在材料 B 中仅存于 doc_id=1、4；
doc_id=2、3 的 `id_card` 在窗口 `[2026-11-20 02:14:37+08:00, 2026-12-02 03:07:12+08:00]` 内消失，
且没有任何审批覆盖该字段级删除，因此报告不给出责任人或准确时刻。doc_id=2、3 的 `display_note` 删除
与 `APPR-2026-1127-001` 精确吻合，doc_id=5 的整条记录移除与 `APPR-2026-1201-002` 吻合；
`APPR-2026-1128-003` 指向两份材料中均不存在的 doc_id=7，列为“审批存在但无观测落地”。

## 目录结构

- `core.py`：字节加载、SHA-256、TinyDB 结构解析、`(表, doc_id)` 记录级映射、
  字段分类、审批精确匹配、见证窗口夹逼、Markdown 报告渲染与可复用 API。
- `evidence_builder.py`：确定性证据工厂，使用本仓库内 TinyDB 4.9.0 写出真实序列化格式的两份完整 JSON
  字节串，并冻结文件 mtime 为两个见证时间；同时写出独立审批登记。
- `cli.py`：命令行入口 `build-evidence` 与 `analyze`。
- `evidence/`：生成的证据材料
  - `backup_A_20261120.json`：较早完整 TinyDB 字节串（mtime = 2026-11-20 02:14:37 +08:00）
  - `backup_B_20261202.json`：较晚完整 TinyDB 字节串（mtime = 2026-12-02 03:07:12 +08:00）
  - `approvals.json`：独立审批系统导出的手据登记（三个编号）
- `AUDIT_REPORT.md`：由 `analyze` 自动生成的中文审计报告（改规则后重新生成，勿手改）。
- `analysis_result.json`：同一结果的机器可读版本。
- `../tests/test_backup_field_audit.py`：9 个 pytest 用例，全部使用临时目录，不依赖网络。

## 快速开始

在仓库根目录执行：

```bash
# 1. （重新）生成合成证据到 backup_field_audit/evidence/
.venv/bin/python -m backup_field_audit.cli build-evidence

# 2. 分析默认证据目录，生成 AUDIT_REPORT.md 与 analysis_result.json
.venv/bin/python -m backup_field_audit.cli analyze

# 3. 运行测试（worker venv 未装 pytest-cov，覆盖仓库 pytest.ini 的 addopts）
.venv/bin/python -m pytest tests/test_backup_field_audit.py -o addopts="" -q
```

若环境已安装 pytest-cov，可直接运行 `.venv/bin/python -m pytest tests/test_backup_field_audit.py -q`。

## 分析真实材料

把真实的两份备份字节串与审批登记放到一个目录，使用默认文件名
`backup_A_20261120.json`、`backup_B_20261202.json`、`approvals.json`，或显式指定：

```bash
.venv/bin/python -m backup_field_audit.cli analyze +  --earlier /path/to/backup_a.json +  --later  /path/to/backup_b.json +  --approvals /path/to/approvals.json +  --out /path/to/AUDIT_REPORT.md +  --json-out /path/to/analysis_result.json
```

审批登记格式见 `evidence/approvals.json`：每个审批含 `approval_no`、`issued_at`、`approver`、
`status`、`scope`（`table`、`doc_ids`、`fields`、`record_action`）、
`purpose`、`execution_window`。只有 `status` 为 `approved` 且范围精确覆盖观测变更的编号才算独立手据。

## 时间语义（最重要的保守约束）

- 备份文件的 mtime 是**完整 JSON 字节串落盘/整文件重写**的时间，只作为内容见证点。
- 对“A 中存在、B 中缺席”的字段，可辩护的时间结论只有区间
  `[A 的 mtime, B 的 mtime]`；端点不是删除动作时间。
- 记录级映射使用 TinyDB 的稳定 doc_id（JSON 表对象的键），与记录在文件中的位置、缩进、键序无关；
  测试 `test_record_mapping_is_identity_based_and_survives_reordering` 覆盖重排/重格式化场景。
- 缺少覆盖该变更的独立手据时，结果结构上就不携带责任人与准确动作时刻
  （`FieldRow.responsible` 与 `FieldRow.action_time` 恒为 `None`）。

## 可复用 API

```python
from backup_field_audit.core import Material, load_approvals, analyze, render_markdown

earlier = Material.from_path("backup_A.json", role="earlier")
later = Material.from_bytes(raw_b_bytes, role="later",
                             rewrite_time="2026-12-02T03:07:12+08:00")
approvals = load_approvals("approvals.json")
result = analyze(earlier, later, approvals)
report = render_markdown(result)
```

## 边界

本工具不还原两份切片之间的操作序列，不猜测操作者，不把审批签发时间或文件重写时间当作删除时刻；
它只把“字节可证事实、审批精确范围、窗口夹逼”三件事分开陈述。证据中的身份证件号均为虚构数据。

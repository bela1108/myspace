# 地区发布资格闸门 · 情报条目撤回/恢复流水线

任务编号：`ds20261207-myspace-py140-040`

本目录在冻结的 `stix2` 3.0.2 源码之上，实现题目描述的“情报条目撤回 →
另一地区独立观察 → 公共源有限恢复”场景，并把**地区发布资格**做成版本检索
与汇聚之间的显式闸门。

## 题意 → 实现对照

| 题目要求 | 落地位置 |
| --- | --- |
| 准备一条撤回前版本（含本地机构身份） | `regional_intel_gate.py` 的 `build_fixture()` 中 `alpha_report_v1`（角色 `pre_withdrawal`，`created_by_ref` 指向甲区本地机构 Identity，正文含机构简称） |
| 一个仅改时间的后续版本 | `alpha_report_v2_time_only = stix2.new_version(v1, modified=TS_V2_TIME_ONLY)`；测试断言与 v1 相比仅 `modified` 不同 |
| 一个具备独立出处的版本 | `bravo_report`（新 ID、乙区 Identity、自有 `ObservedData`/SCO 证据、独立 `ExternalReference` 编号 `BVOBS-20261119-07`、`related-to` 关系） |
| 条目曾因本地机构身份被撤回，保留撤回痕迹 | 撤回版本 `alpha_report_revoked`（`revoked=True`）加撤回决定 `WD-20261110-ALPHA-01`（审计台账 + STIX `Note`，自定义属性 `x_decision_kind=withdrawal`） |
| 在版本检索与汇聚之间加入明确的地区发布资格 | `RegionPublicationPolicy.evaluate()`（阶段名 `region_publication_eligibility_gate`），资格表 `_region_table()` 显式登记各地区 `public_publication_eligible` |
| 区分原条目描述的继承与新证据独立提供 | 候选血缘 `LINEAGE_INHERITED`（同 ID 版本族，含仅改时间版本）对照 `LINEAGE_INDEPENDENT`（新 ID + 新发布方 + 自有证据/出处）；`_changed_fields()` 自动识别“仅时间变化” |
| 撤回版本之后消除旧的排序捷径 | 检索只用 `MemoryStore.all_versions()` 取全量历史并按时间升序用于审计；汇聚只认闸门决定，不按 `modified` 取最新（摘要字段 `time_sort_shortcut_used=False`，并有顺序无关性测试）。对照测试证明 `MemoryStore.get()` 与 `max(modified)` 旧捷径恰好选中 2026-12-01 的仅改时间版本 |
| 保持历史查询可审计 | `AuditService.locate_withdrawal()` 联合审计台账、STIX 撤回 Note、`revoked` 版本；`artifacts/audit-trail.json` 记录全部事件；Bundle 含全部 15 个对象 |
| 公开摘要只接纳第三个 | `aggregate_public_summary()` 要求恰好 1 个放行候选；`artifacts/public-summary.json` 的 `accepted_roles` 仅有 `independent_provenance`，`accepted_stix_ids` 仅有乙区报告 ID |
| 审计查询还能定位原撤回决定 | 测试 `test_audit_query_locates_original_withdrawal_decision`；产物 `audit-trail.json` 的 `withdrawal_location.found=true` |

## 流水线阶段

```text
STIX MemoryStore（全部版本 + 独立发布 + 撤回 Note）
        │
        ▼  ① 版本检索  retrieve_chain_versions / build_candidates
        │     - all_versions(ENTRY_REPORT_ID)：撤回前 / 撤回 / 仅改时间 共 3 版
        │     - query(report) + x_provenance_class：乙区独立报告
        ▼  ② 地区发布资格闸门  RegionPublicationPolicy.evaluate
        │     revoked? → 地区资格? → 受限本地身份? → 描述血缘? → 独立出处完备性?
        │     每个候选产出 EligibilityDecision(allowed, code, reason_zh, role, lineage)
        ▼  ③ 汇聚  aggregate_public_summary
        │     仅接纳 allowed 候选（本场景唯一：乙区独立版本）
        │     生成公开摘要 + 撤回痕迹指针（不含甲区机构名称/原描述）
        ▼  ④ 审计  AuditService.locate_withdrawal
              定位 WD-20261110-ALPHA-01、撤回 Note、revoked 版本与完整版本数
```

## 时间线（UTC，固定可复现）

| 时间 | 对象 | 说明 |
| --- | --- | --- |
| 2026-11-01 08:00 | `report--a1a1…0001` v1 | 撤回前版本，甲区本地机构发布，含本地机构身份 |
| 2026-11-10 10:00 | 同 ID 撤回版本加 `note--b2b2…0007` | 撤回决定 `WD-20261110-ALPHA-01`，原因码 `LOCAL_AGENCY_IDENTITY_EXPOSED` |
| 2026-11-20 12:00 | `report--b2b2…000c` | 乙区独立观察版本（自有证据 + 独立出处），闸门放行 |
| 2026-12-01 09:00 | 同原条目 ID 的仅改时间版本 | 只有 `modified` 变化；`max(modified)` 旧捷径会选中它，新流水线拒绝 |

## 运行与验证

```bash
# 构建场景、执行流水线并写出 artifacts/
./.venv/bin/python regional_intel_gate.py

# 验收测试（15 项，覆盖题目全部条件）
./.venv/bin/python -m pytest test_regional_intel_gate.py -v
```

受限 worker 沙箱中 pytest 的父目录扫描可能因 `Operation not permitted`
无法 `stat` 工作区父目录；这是执行沙箱限制，不影响产物与逻辑。验证方式：
把 `regional_intel_gate.py` 与 `test_regional_intel_gate.py` 复制到
`$TMPDIR/gatecheck/` 后用同一 venv 运行 pytest，结果为 `15 passed`；
另用直接运行器对工作区真实文件（加载仓库内 `stix2`）执行全部 15 个测试，
结果同样为 `15 passed, 0 failed`；`regional_intel_gate.py` 直接运行输出 `[OK]`。

## 产物（`artifacts/`）

- `stix-bundle.json`：全部 STIX 2.1 对象的 Bundle（3 个原条目版本、
  2 个地区 Identity 加治理 Identity、甲区指标/SCO、撤回 Note、乙区
  证据 ObservedData/SCO、乙区报告、`related-to` 关系，共 15 个对象）。
- `prepared-versions.json`：题目要求的三个版本加撤回版本的完整序列化，
  含角色与字段差异。
- `eligibility-decisions.json`：闸门对 4 个候选的逐条决定（1 允许 / 3 拒绝）。
- `public-summary.json`：公开摘要，仅接纳乙区独立版本，附撤回痕迹指针。
- `audit-trail.json`：只追加事件台账加撤回决定定位结果。
- `pipeline-report.txt`：人类可读流水线报告。

## 关键设计取舍

- 不用 `MemoryStore.get()` 做当前版本选择：该方法的 `_ObjectFamily.latest_version`
  就是“按 `modified` 取最新”的旧捷径；仅改时间版本时间戳最晚时会被误选为当前条目。
  检索走 `all_versions()`，选择走闸门。
- 撤回不删除数据：`revoked=true` 的版本与撤回 Note 永久保留，
  闸门首先拒绝 revoked 候选进入公开汇聚，审计查询不受影响。
- 恢复路径是“另一地区的独立出版”，不是原链改版：乙区版本拥有独立
  STIX ID、发布 Identity、证据引用与外部出处；公开摘要正文直接取自该版本，
  且不包含甲区本地机构名称，满足身份保护与“只接纳第三个”。
- 地区资格是显式策略数据：甲区在身份事件后 `public_publication_eligible=False`，
  乙区为 `True`；未知地区、缺独立出处等均有独立拒绝码，便于审计与复测。

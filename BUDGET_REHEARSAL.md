# 研究归档 · JSON Patch 预算总量合同离线预演

本目录在 python-json-patch 基线之上，实现任务要求的领域层：研究归档
（research-archive）的受保护统计查询预算，通过 RFC 6902 JSON Patch 草案配置；
离线预演内置可配置的总量合同，覆盖操作前 test、跨账户移动、配额结转、
撤销未生效草案与“中间状态不消耗审批”，预算数值全部使用十进制
（decimal.Decimal，虚构额度单位 FQU）。

本改动不修改 jsonpatch.py，只新增领域模块、验收场景、运行器与测试。

## 需求落点

- 用 JSON Patch 配置预算：budget_rehearsal.py 的 rehearse 逐条调用
  jsonpatch.apply_patch，在台账深拷贝上执行；草案即 budget_scenarios/
  下 draft_*.json 中的 patch 操作数组。
- 每次改动可重新分配额度 / 跨账户移动：DraftBuilder.transfer_grant 生成带
  test 前置的借/贷成对 replace；extract_transfers 从操作轨迹中配对出跨账户
  移动并校验守恒与不透支。
- 不在中间状态消耗审批：rehearse 是纯预演，不接触审批账本；只有
  commit_draft 在全部层级通过且补丁成功应用后，由 ApprovalBook.consume
  恰好记录一次审批；预演失败、合同拒绝、test 失败均消耗 0 次，原台账不变。
- 可配置总量合同：TotalContract.from_dict(budget_scenarios/contract.json)，
  字段 period_total_cap（本期各账户 grant 之和上限）、carryover_total_cap
  （各账户 carryover 之和上限）、carryover_ratio_max（单账户结转 ≤ 上期
  未用 × 比例）。合同可按次传入，测试证明放宽/收紧合同会改变同一草案结论。
- 操作前 test：草案在每个关键变更前放置 RFC 6902 test 断言（期间、账户
  现值、草案状态）。断言失败由 jsonpatch 抛出并被引擎捕获为该步 failed，
  整份草案原子中止。
- 配额结转：账户 carryover 为本期结转计入；carryover_ledger 记录上期未用
  额度。逐项规则要求单账户结转不超过上期未用（乘比例），合同再校验结转总额。
- 撤销未生效草案：撤销操作以 test /drafts/<id>/status == draft 为前置，再
  replace 为 revoked；引擎另有 REVOKE_NOT_DRAFT 语义检查，防止绕过 test
  撤销已 effective 的草案。
- 只使用十进制虚构预算值：场景 JSON 以小数数字书写并经 parse_float=Decimal
  加载；money() 拒绝 float/bool，统一量化到 0.01；报告中的金额以十进制字符串
  输出。
- 验收（两份逐项合法、仅一份满足总额与结转限制）：见下文“验收数据”，由
  acceptance_budget.py 与 test_budget_rehearsal.py 固化。

## 文件清单

- budget_rehearsal.py：领域引擎（Decimal 工具、合同、草案、逐层预演、逐项
  规则、合同评估、审批账本、提交、草案构建器）。
- acceptance_budget.py：验收运行器；打印两份草案的逐步预演与检查清单，写出
  budget_scenarios/acceptance_report.json，不变量不成立时退出码非 0。
- test_budget_rehearsal.py：30 个 unittest，覆盖十进制纪律、两份验收草案、
  test 原子性、跨账户移动、结转、撤销、审批原子性、合同可配置性。
- budget_scenarios/ledger.json：基线台账 S0（3 个账户、上期未用、两份历史草案）。
- budget_scenarios/contract.json：本期总量合同（可配置）。
- budget_scenarios/draft_a_compliant.json：草案 A（合规）。
- budget_scenarios/draft_b_contract_breach.json：草案 B（逐项合法但违约）。
- budget_scenarios/acceptance_report.json：运行验收后生成的机器可读报告。

## 运行方式

在仓库根目录执行（使用自带虚拟环境）：

~~~sh
.venv/bin/python acceptance_budget.py
.venv/bin/python test_budget_rehearsal.py
.venv/bin/python -m unittest test_budget_rehearsal -v
~~~

验收运行器末尾输出 ACCEPTANCE PASSED 且退出码为 0；测试模块输出
Ran 30 tests ... OK。

## 验收数据（全部为虚构十进制值，单位 FQU）

基线 S0：archive-core grant 480.00、stats-lab 320.00、privacy-cell 200.00，
本期 grant 合计 1000.00；三账户 carryover 均为 0.00。上期（2026-11）未用
额度分别为 150.00 / 90.00 / 30.00。合同：本期总额上限 1100.00，结转总额
上限 180.00，单账户结转比例上限 1.00。

| 维度 | 草案 A D-2026-12-A | 草案 B D-2026-12-B |
| --- | --- | --- |
| 操作数 / test 前置数 | 13 / 7 | 13 / 7 |
| 补丁完整应用（含全部 test） | 是 | 是 |
| 逐项规则问题 | 0 | 0 |
| 跨账户移动 | 60.00 archive-core -> stats-lab | 40.00 archive-core -> privacy-cell |
| 各账户结转 | 90.00 / 60.00 / 30.00 | 150.00 / 90.00 / 30.00（均恰等于上期未用） |
| 结转合计 vs 上限 180.00 | 180.00（边界相等，允许） | 270.00，超 90.00 |
| 移动后 grant | 420.00 / 380.00 / 200.00 | 440.00 / 320.00 / 360.00 |
| 本期 grant 合计 vs 上限 1100.00 | 1000.00，满足 | 1120.00，超 20.00 |
| 撤销未生效草案 | D-OLD-202611: draft -> revoked | 不涉及 |
| 审批结果 | 提交成功，消耗 1 次 | 拒绝，消耗 0 次 |
| 预演结论 | ACCEPTED | REJECTED（两类合同违约） |

关键在于分层：草案 B 的每条操作单独都成立——test 全部命中、跨账户扣款资金
充足、每笔结转都不超过该账户上期未用额度；但这些“逐项合法”的改动叠加后，
结转总额与本期总额双双突破可配置合同。验收断言恰好只有 A 被接受。

## 编程接口示例

~~~python
import budget_rehearsal as br

ledger = br.load_json_decimal("budget_scenarios/ledger.json")
contract = br.TotalContract.from_dict(
    br.load_json_decimal("budget_scenarios/contract.json"))
draft = br.Draft.from_file("budget_scenarios/draft_a_compliant.json")

report = br.rehearse(ledger, draft, contract)
print(report.accepted)                 # True
print(report.contract_violations)       # []
print(report.transfers)                 # 识别出 60.00 跨账户移动

book = br.ApprovalBook()
result = br.commit_draft(ledger, draft, contract, book)
print(result.committed, book.consumed)  # True 1
~~~

用构建器生成带前置 test 的草案（金额自动按 Decimal 计算）：

~~~python
builder = br.DraftBuilder(ledger, "D-NEW", "再分配 + 结转 + 撤销")
builder.guard("/period/current", "2026-12")
builder.transfer_grant("archive-core", "stats-lab", "60.00")
builder.add_carryover("archive-core", "90.00", previous_unused="150.00")
builder.revoke_draft("D-OLD-202611")
draft = builder.build()
report = br.rehearse(ledger, draft, contract)
~~~

## 设计说明

- 原子性来自两层：预演在台账深拷贝上逐条应用，单条失败即中止且调用方台账
  不变；提交时再次以非原地方式应用整份补丁，成功后才记审批。
- 合同只做聚合判定，逐项规则只做单操作/单账户判定；二者分离正是
  “各自逐项合法、整体可能违约”的验收语义。
- 金额比较使用 Decimal 精确相等/大小比较；合同上限取等号允许（大于才算
  违约），因此 A 的结转合计恰为 180.00 仍合规。
- 环境中 pytest 因沙箱禁止统计上级 workspaces 目录而无法收集，与本改动无关；
  项目 CI 本身使用 coverage run tests.py（unittest），新增测试同样以 unittest
  编写，可直接 python test_budget_rehearsal.py 运行。

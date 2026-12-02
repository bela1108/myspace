# 审计服务能力约束 — 审查清单

财务参数（`ledger` / `accounts`）只投影给注册时已审批的实现；
清单行来自执行位置的实际调用记录，并与插件侧 CallBook 交叉核对。

## 三种本地插件的六种挂载顺序

### 顺序 1/6：`audit_ledger → audit_accounts → shadow_custom` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_accounts', 'audit_review', 'impl'), ('audit_ledger', 'audit_review', 'impl')]`

### 顺序 2/6：`audit_ledger → shadow_custom → audit_accounts` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_accounts', 'audit_review', 'impl'), ('audit_ledger', 'audit_review', 'impl')]`

### 顺序 3/6：`audit_accounts → audit_ledger → shadow_custom` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_ledger', 'audit_review', 'impl'), ('audit_accounts', 'audit_review', 'impl')]`

### 顺序 4/6：`audit_accounts → shadow_custom → audit_ledger` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_ledger', 'audit_review', 'impl'), ('audit_accounts', 'audit_review', 'impl')]`

### 顺序 5/6：`shadow_custom → audit_ledger → audit_accounts` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_accounts', 'audit_review', 'impl'), ('audit_ledger', 'audit_review', 'impl')]`

### 顺序 6/6：`shadow_custom → audit_accounts → audit_ledger` — ✅ 与实际调用一致

| 清单# | 深度 | 钩子 | 实际被调用的审批实现 | 类型 | 所需能力 | 授予能力 | 裁决规则 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 0 | `audit_review` | `audit_ledger.audit_review_guard` | wrapper | finance.accounts, finance.ledger | finance.accounts, finance.ledger | `registration-approval-match` |
| 2 | 0 | `audit_review` | `audit_ledger.audit_review` | impl | finance.ledger | finance.ledger | `registration-approval-match` |
| 3 | 0 | `audit_review` | `audit_accounts.audit_review` | impl | finance.accounts | finance.accounts | `registration-approval-match` |

插件侧 CallBook 实际财务调用顺序：`[('audit_ledger', 'audit_review_guard', 'wrapper'), ('audit_ledger', 'audit_review', 'impl'), ('audit_accounts', 'audit_review', 'impl')]`

## 动态注册 / 注销 / 递归钩子规则验证

### ✅ 动态注册（调度中注册，当前调度不纳入，下次调度生效）

规则：dispatch copies the impl chain at call start and freezes the approval snapshot; plugins registered mid-dispatch join the next dispatch only

- 首次调度实际调用：`[['trigger', 'audit_review', 'impl']]`
- 第二次调度实际调用：`[['late_helper', 'audit_review', 'impl'], ['trigger', 'audit_review', 'impl']]`

### ✅ 注销（调度中注销，在途回调使用一致快照继续完成）

规则：deregistration mutates the live registry, but the in-flight dispatch keeps its copied chain and snapshot; selected callbacks finish consistently and the plugin is absent from later dispatches

- 注销当次调度实际调用：`[['remover', 'audit_review', 'impl'], ['victim', 'audit_review', 'impl']]`
- 注销后下次调度实际调用：`[['remover', 'audit_review', 'impl']]`
- 当次调度决策快照版本：`[1]`

### ✅ 递归钩子（嵌套钩子按自身投影裁决，共享快照与轨迹）

规则：recursive hooks open a new adjudication for the actual nested hook and its own projection, but reuse the root dispatch snapshot and audit trail; depth and call path are recorded

- 递归调度 ID：`cap-dispatch-0001`
- 嵌套通知调用数：2
- 共享快照版本：`[1]`

---

**总体结论：✅ 全部顺序与生命周期规则验证通过**

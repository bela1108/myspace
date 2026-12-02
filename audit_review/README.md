# 审计服务能力约束场景（audit_review）

这个包用一个审计服务场景演示 Pluggy 新增的**可选能力审批约束**
（`pluggy.CapabilityPolicy`）：

- 业务团队可以注册自定义插件（`shadow_custom` 仍能参与不携带财务参数的
  `audit_findings` / `audit_notify` 钩子）；
- 但财务投影参数 `ledger`、`accounts` 只会交给**注册时审批台账中登记过的
  实现**：`audit_ledger.audit_review`（仅 `finance.ledger`，旧窄签名）、
  `audit_ledger.audit_review_guard`（wrapper，双能力）、
  `audit_accounts.audit_review`（仅 `finance.accounts`，旧窄签名）；
- `shadow_custom.audit_review` 全签名声明两个财务参数却没有审批，裁决为
  `missing-registration-approval` 并被排除，其回调不会执行、也看不到财务数据。

## 运行

```bash
PYTHONPATH=src python -m audit_review
```

脚本会把三个本地插件按全部 6 种排列挂载，每次都：

1. 用策略审计日志生成审查清单（行来自执行位置的实际调用记录）；
2. 用插件内部 `CallBook` 的独立调用记录交叉核对清单的身份与顺序；
3. 验证参数投影暴露面（窄签名只收到自己声明的敏感参数）；
4. 运行动态注册、调度中注销、递归钩子三个生命周期演示；
5. 写出 `audit_checklist.json` 与 `AUDIT_CHECKLIST.md`，任何不一致都以
   非零退出码失败。

## 裁决规则

- `no-sensitive-projection`：该实现投影的参数没有任何敏感能力映射，直接放行
  （旧签名无需改动）。
- `registration-approval-match`：投影所需能力被该 `HookImpl` 注册时盖章的
  审批覆盖，放行。
- `missing-registration-approval`：缺少审批能力，从本次调度链中排除并记录原因。

一次顶层调度（含回调内产生的递归钩子）共享同一个不可变
`ApprovalSnapshot` 与审计轨迹；调度开始时复制实现链，因此调度中动态
注册的插件只影响下一次调度，调度中注销的插件不影响在途回调的一致裁决。

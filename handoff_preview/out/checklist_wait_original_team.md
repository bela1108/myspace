# 移交清单二：等待原团队（占位演示）

- 预览基准日：`2026-12-04`
- 责任团队：`team-original-placeholder`
- 条目数：4
- 全部路径、哈希、人员、工单、审批号均为占位值，不含真实密钥。

> 以下条目因权限边界、审批过期或归属未确认，接手人无法独立处置，保留为原团队待办；合并与版本问题同样在动作项中说明。

## 验收勾选

- [ ] **ITEM-08** — `legacy/placeholder_billing_legacy.py` 行 88 · Stripe Access Key · 人工标注
  - 位置：`legacy/placeholder_billing_legacy.py`，行 88；检测类型：Stripe Access Key
  - 占位哈希：`4732ff15ecb87bec53524ea152b18cb060ac9c1f`；有效条目版本：v3
  - 归属团队：team-original-placeholder；已委托团队：无
  - 人工处置：确认真实，待轮换（confirmed_real_needs_rotation，事由码 PLACEHOLDER-RSN-ORIGINAL-BILLING，标注版本 v2）
  - 处置事由（占位）：占位事由：原团队确认该 Stripe 占位密钥对应旧计费账户；处置记录在原团队工单 PLACEHOLDER-TICKET-08 中，接手人无该系统与仓库权限，不能随基线移交事由证据。
  - 标注人：reviewer-original-placeholder；标注时间：2026-11-16T11:00:00+08:00
  - 阻断原因：权限边界：条目归属原团队，接手人无仓库/工单/审批访问权限
  - 交接动作：保留为原团队待办：由 team-original-placeholder 依据权限边界核对原始处置事由与证据，决定授权移交、补充委托或轮换占位凭据。

- [ ] **ITEM-09** — `legacy/placeholder_iam_legacy.py` 行 12 · Azure Storage Account access key · 曾批准的例外
  - 位置：`legacy/placeholder_iam_legacy.py`，行 12；检测类型：Azure Storage Account access key
  - 占位哈希：`a120df7f01637e0c2864b39f93bf4a3e4c5b1a8f`；有效条目版本：v2
  - 归属团队：team-original-placeholder；已委托团队：无
  - 人工处置：批准风险例外（accepted_risk_exception，事由码 PLACEHOLDER-RSN-ORIGINAL-IAM-EXC，标注版本 v1）
  - 处置事由（占位）：占位事由：原团队批准的旧 IAM 存储密钥风险例外，审批范围仅限原团队；条目版本落后，合并后需原团队重新绑定。
  - 标注人：approver-original-placeholder；标注时间：2026-08-01T09:30:00+08:00
  - 例外审批：APR-PLACEHOLDER-OWN-09，批准人 approver-original-placeholder，有效期至 2027-03-01，范围 team-original-placeholder-only，移交委托=否
  - 阻断原因：权限边界：条目归属原团队，接手人无仓库/工单/审批访问权限
  - 标记：`版本落后` `批准例外当前不可移交`
  - 交接动作：保留为原团队待办：由 team-original-placeholder 依据权限边界核对原始处置事由与证据，决定授权移交、补充委托或轮换占位凭据。
  - 交接动作：条目版本 v2 落后于当前 v3，原团队处理时需按合并后基线重新绑定身份。

- [ ] **ITEM-10** — `ops/placeholder_deploy_script.sh` 行 25 · Basic Auth Credentials · 曾批准的例外
  - 位置：`ops/placeholder_deploy_script.sh`，行 25；检测类型：Basic Auth Credentials
  - 占位哈希：`4eebf87b9dec452c56958ff80b6f525636b1362e`；有效条目版本：v3
  - 归属团队：team-original-placeholder；已委托团队：无
  - 人工处置：批准风险例外（accepted_risk_exception，事由码 PLACEHOLDER-RSN-DEPLOY-EXPIRED，标注版本 v1）
  - 处置事由（占位）：占位事由：部署脚本中的占位 Basic Auth 为例外凭据，原团队批准有效期至 2026-11-30，基准日 2026-12-04 已过期，且未委托接手团队。
  - 标注人：approver-original-placeholder；标注时间：2025-12-01T10:00:00+08:00
  - 例外审批：APR-PLACEHOLDER-EXPIRED-10，批准人 approver-original-placeholder，有效期至 2026-11-30，范围 team-original-placeholder-only，移交委托=否
  - 阻断原因：权限边界：条目归属原团队，接手人无仓库/工单/审批访问权限；例外批准已过期，需原批准团队续批
  - 标记：`批准例外当前不可移交`
  - 交接动作：保留为原团队待办：由 team-original-placeholder 依据权限边界核对原始处置事由与证据，决定授权移交、补充委托或轮换占位凭据。
  - 交接动作：例外 APR-PLACEHOLDER-EXPIRED-10 已于 2026-11-30 到期，请原批准团队续批或轮换对应凭据。

- [ ] **ITEM-11** — `legacy/placeholder_legacy_cron.py` 行 54→57（漂移） · Hex High Entropy String · 扫描自动状态
  - 位置：`legacy/placeholder_legacy_cron.py`，行 54→57（漂移）；检测类型：Hex High Entropy String
  - 占位哈希：`0983a51aa037031be7248fc8ba8b5b968ef89ae3`；有效条目版本：v3
  - 归属团队：team-original-placeholder；已委托团队：无
  - 扫描状态：基线自动记录（is_verified=false），尚无人工处置事由。
  - 阻断原因：权限边界：条目归属原团队，接手人无仓库/工单/审批访问权限
  - 标记：`合并重复` `跨包重复提交` `行号漂移`
  - 交接动作：保留为原团队待办：由 team-original-placeholder 依据权限边界核对原始处置事由与证据，决定授权移交、补充委托或轮换占位凭据。

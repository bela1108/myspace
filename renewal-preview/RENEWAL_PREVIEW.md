# TUF 角色续期预览（离线预演）

本报告由 `tuf.repository.renewal_preview` 基于**固定时钟**与**合成签名夹具**生成，不触碰线上仓库；所有结论均可在 `renewal-preview-report.json` 中逐字段核对。

- 固定时钟：`2026-12-04T00:00:00Z`
- 预演值班身份：`oncall`
- 组织约定：值班可直接批准的最大续期跨度为 `30` 天
- 审批权限表（天）：`{"oncall": 30.0, "maintainer": 365.0}`

## 结论汇总

| 角色 | 父子链 | 当前版本/到期 | 提议版本/到期 | 跨度(天) | 结论 |
| --- | --- | --- | --- | --- | --- |
| `catalog` | root → targets → ops → catalog | v3/2026-12-14T00:00:00Z | v4/2026-12-25T00:00:00Z | 21 | ✅ 可续期 (READY) |
| `infra` | root → targets → ops → infra | v1/2026-12-12T00:00:00Z | v2/2027-06-02T00:00:00Z | 180 | 🟡 审批待办 (PENDING_APPROVAL) |
| `legacy` | root → targets → legacy | v1/2026-12-08T00:00:00Z | v2/2026-12-18T00:00:00Z | 14 | ❌ 对象无效 (INVALID) |

## 逐角色核对

### `catalog` — READY

**父子角色**

- 直接父角色：`ops`；委托链：`root → targets → ops → catalog`
- 父角色阈值：`1`；授权 keyids：`fix-catalog`
- 当前版本签名阈值满足：`True`

**已有签名覆盖的版本**

| keyid | 父角色授权 | 签名存在 | 校验通过 | 覆盖版本 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `fix-catalog` | True | True | True | v3 | valid signature covers catalog v3 |

**时间与回退约束（固定时钟）**

- 时钟：`2026-12-04T00:00:00Z`
- 当前到期：`2026-12-14T00:00:00Z`；提议到期：`2026-12-25T00:00:00Z`
- 请求跨度：`21.0` 天；相对当前到期延长：`11.0` 天
- 版本回退：`False`；到期回退：`False`；提议到期在时钟之后：`True`

**审批核对**

- 值班可直接批准上限：`30.0` 天；本次跨度：`21.0` 天
- 现有审批：`[{"approver": "oncall", "ticket": "ONCALL-20261204-CATALOG-01", "granted": true, "note": "21d extension inside the 30d on-call cap", "authority_days": 30.0}]`
- 权限覆盖完整：`True`；尚缺审批角色：`-`

**续期草稿**

- 已生成草稿：`True`；已用合成夹具签名：`True`；父角色复核：`True`

### `infra` — PENDING_APPROVAL

**父子角色**

- 直接父角色：`ops`；委托链：`root → targets → ops → infra`
- 父角色阈值：`1`；授权 keyids：`fix-infra`
- 当前版本签名阈值满足：`True`

**已有签名覆盖的版本**

| keyid | 父角色授权 | 签名存在 | 校验通过 | 覆盖版本 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `fix-infra` | True | True | True | v1 | valid signature covers infra v1 |

**时间与回退约束（固定时钟）**

- 时钟：`2026-12-04T00:00:00Z`
- 当前到期：`2026-12-12T00:00:00Z`；提议到期：`2027-06-02T00:00:00Z`
- 请求跨度：`180.0` 天；相对当前到期延长：`172.0` 天
- 版本回退：`False`；到期回退：`False`；提议到期在时钟之后：`True`

**审批核对**

- 值班可直接批准上限：`30.0` 天；本次跨度：`180.0` 天
- 现有审批：`[{"approver": "oncall", "ticket": "ONCALL-20261204-INFRA-02", "granted": true, "note": "on-call recorded it but lacks span authority", "authority_days": 30.0}]`
- 权限覆盖完整：`False`；尚缺审批角色：`maintainer`

**核对发现**

- `[warning/object]` `PARENT_EXPIRY_BEFORE_CHILD`：Proposed expiry 2027-06-02T00:00:00Z for 'infra' is later than direct parent 'ops' current expiry 2027-01-01T00:00:00Z; consider renewing the parent role first
- `[info/approval]` `ONCALL_SPAN_EXCEEDED`：Requested span 180d exceeds the on-call direct-approval limit 30d (organization agreement); escalated approval is required
- `[error/approval]` `APPROVAL_MISSING`：Approval authority covers 30d but the request spans 180d; approval chain is incomplete

**续期草稿**

- 已生成草稿：`True`；已用合成夹具签名：`False`；父角色复核：`None`

### `legacy` — INVALID

**父子角色**

- 直接父角色：`targets`；委托链：`root → targets → legacy`
- 父角色阈值：`1`；授权 keyids：`fix-legacy`
- 当前版本签名阈值满足：`False`

**已有签名覆盖的版本**

| keyid | 父角色授权 | 签名存在 | 校验通过 | 覆盖版本 | 说明 |
| --- | --- | --- | --- | --- | --- |
| `fix-legacy` | True | True | False | v1 | invalid signature over legacy v1 |

**时间与回退约束（固定时钟）**

- 时钟：`2026-12-04T00:00:00Z`
- 当前到期：`2026-12-08T00:00:00Z`；提议到期：`2026-12-18T00:00:00Z`
- 请求跨度：`14.0` 天；相对当前到期延长：`10.0` 天
- 版本回退：`False`；到期回退：`False`；提议到期在时钟之后：`True`

**审批核对**

- 值班可直接批准上限：`30.0` 天；本次跨度：`14.0` 天
- 现有审批：`[{"approver": "oncall", "ticket": "ONCALL-20261204-LEGACY-03", "granted": true, "note": "", "authority_days": 30.0}]`
- 权限覆盖完整：`True`；尚缺审批角色：`-`

**核对发现**

- `[error/object]` `SIGNATURE_VERIFICATION_FAILED`：Signature from authorized key 'fix-legacy' does not verify over legacy v1 signed bytes
- `[error/object]` `CURRENT_SIGNATURE_THRESHOLD_NOT_MET`：legacy v1 has 0/1 valid authorized signatures

**续期草稿**

- 已生成草稿：`False`；已用合成夹具签名：`False`；父角色复核：`None`

## 待办与处置

### 审批尚缺（对象本身有效，等待授权）

- `infra`：请求跨度 180 天超过值班权限 30 天；尚缺审批角色 `maintainer`。请在审批系统补齐对应工单后重新预演。

### 对象具体无效（需修复元数据/请求）

- `legacy`：硬性缺陷 `SIGNATURE_VERIFICATION_FAILED, CURRENT_SIGNATURE_THRESHOLD_NOT_MET`；不得进入续期签发。

### 已成功续期（含合成签名草稿）

- `catalog`：草稿 v4 到期 2026-12-25T00:00:00Z，由 fix-catalog 签名，父角色校验=True。

> 说明：`PENDING_APPROVAL` 表示元数据与时间约束全部通过、仅审批记录不完整；`INVALID` 表示对象或请求本身存在可定位的硬性缺陷。两类问题在报告中以 `category` 与 `code` 区分。

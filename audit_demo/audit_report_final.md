# COSE 审批包离线责任核验报告

**结论：✅ 本次批准成立**

- 审批包：`APPR-COSE-2026-001`
- 当前版本：修订 2（治理名册 `r4`）
- 当前载荷摘要：`sha256:fecec23a68fe2f4612f729292d55890d0aa539eb50cc8fc381e980f9c77639cb`
- 期望载荷摘要：`sha256:fecec23a68fe2f4612f729292d55890d0aa539eb50cc8fc381e980f9c77639cb`（一致：是）
- 报告生成时间：2026-12-02T10:30:00+0800
- 核验引擎：`pycose-approval-audit 0.1.0`（基于 pycose 现有验签之上的离线责任层）
- 历史账哈希链：完整（事件 9 条）

## 1. 本次重发回包：逐条签名核验

| # | 签署方 KID | 主体/团队 | 对当前载荷验签 | 绑定版本 | 角色状态 | 裁决 | 计入本次 |
|---|---|---|---|---|---|---|---|
| 0 | `team-alpha-lead` | u_alpha_chen/alpha | 是 | 当前 rev 2 | 唯一有效授权 | 计入本次批准 | **是** |
| 1 | `team-beta-primary` | u_beta_li/beta | 是 | 当前 rev 2 | 唯一有效授权 | 计入本次批准 | **是** |

### 签名裁决理由
- **signer-0** `sig:sha256:bf6116d0b338fa32276…` KID `7465616d2d616c7068612d6c656164` → `counted_current_approval`
  - pycose 已对当前载荷完成 COSE 验签且通过
  - 治理名册 r4 中 alpha/countersign_approver 槽位存在唯一活跃授权 ['G-ALPHA-1']
  - 该签名满足本次修订的批准角色要求，计入本次批准
- **signer-1** `sig:sha256:6f8ac97490ab71f4bde…` KID `7465616d2d626574612d7072696d617279` → `counted_current_approval`
  - pycose 已对当前载荷完成 COSE 验签且通过
  - 治理名册 r4 中 beta/countersign_approver 槽位存在唯一活跃授权 ['G-BETA-1']
  - 该签名满足本次修订的批准角色要求，计入本次批准

## 2. 本版批准角色槽裁决

| 团队 | 角色 | 法定人数 | 名册解析 | 满足 | 计入签名 |
|---|---|---|---|---|---|
| alpha | `countersign_approver` | 1 | single_assignee | ✅ | signer-0 |
| beta | `countersign_approver` | 1 | single_assignee | ✅ | signer-1 |

- **alpha/countersign_approver**：
  - 法定人数 1 由以下签名满足：sig:sha256:bf6116d0b338fa32276fa13649acbee2a75ffdd1bf7cc0c7d0b1a07882404fc8
- **beta/countersign_approver**：
  - 法定人数 1 由以下签名满足：sig:sha256:6f8ac97490ab71f4bdeeb8d327b16e08677d27d292af2057c4b9caac7b7df99e

## 3. 旧件回单核验（历史账）

| 回单 | 版本 | 回单 COSE 验签 | 声明一致 | 账链锚定 | 有效 |
|---|---|---|---|---|---|
| `RCPT-REV1-ALPHA-0001` | rev 1 | 是 | 是 | 是 | ✅ |
| `RCPT-REV1-BETA-OLD-0001` | rev 1 | 是 | 是 | 是 | ✅ |

## 4. 历史版本回放（保留的账）

### APPR-COSE-2026-001 / 修订 1
- 载荷摘要：`sha256:d297333709f6f990d69e99c2761398b8396fe250e4d2c1832d0661f88b34ca55`
- 归档件：`packages/package_rev1.cbor`；账事件 seq=2
- 回单：RCPT-REV1-ALPHA-0001, RCPT-REV1-BETA-OLD-0001
- 签署人 KID `team-alpha-lead` `sig:sha256:a5fc5b9e2434ed31e…` 归档载荷验签：**是**
- 签署人 KID `team-beta-old` `sig:sha256:26746921e62b68024…` 归档载荷验签：**是**

## 5. 最终责任结论

- 所有要求的团队/角色槽均由“对当前载荷验签通过且具备唯一当前授权”的签名满足，本次批准成立

- 满足角色槽：2/2
- 本次代表团队：alpha, beta
- 计入本次批准的签名：2 个
  - `sig:sha256:bf6116d0b338fa32276fa13649acbee2a75ffdd1bf7cc0c7d0b1a07882404fc8`
  - `sig:sha256:6f8ac97490ab71f4bdeeb8d327b16e08677d27d292af2057c4b9caac7b7df99e`

> 说明：密码学验签通过只证明“签名者持有对应私钥且签名未被篡改”；本次批准还要求签名绑定当前修订载荷、签署人具备该版唯一有效的团队角色授权，且历史账链完整。技术上可验签的签名（如重复角色密钥）仍可能无法凑齐本次批准。

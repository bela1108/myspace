# detect-secrets 基线本地移交预览（占位演示）

> 本地生成的休假交接预览：合并两份半重叠 detect-secrets 基线包，
> 区分人工标注、扫描自动状态与曾批准但当前不可移交的例外，
> 处理合并后重复提交与条目版本落后，输出两张验收清单。
> 所有团队、人员、路径、哈希、工单与审批号均为占位值。

## 1. 交接参数

- 预览基准日 as-of：`2026-12-04`
- 当前条目记录版本：v3（有效版本低于它即标记版本落后）
- 接手团队：`team-successor-placeholder`
- 权限原团队：`team-original-placeholder`
- 输入基线包：
  - `PKT-PLACEHOLDER-A-LEAVE`（baseline_packet_a_reviewer_on_leave.json）：提交人 reviewer_on_leave_placeholder，提交时间 2026-11-21T19:30:00+08:00，基线记录版本 v2，结果行 8，折叠重复行 0，交接记录 8 条
  - `PKT-PLACEHOLDER-B-MERGE`（baseline_packet_b_post_merge.json）：提交人 reviewer_merge_placeholder，提交时间 2026-12-02T16:20:00+08:00，基线记录版本 v3，结果行 9，折叠重复行 1，交接记录 8 条

## 2. 总览

| 指标 | 数值 |
| --- | ---: |
| 输入基线包 | 2 |
| 基线结果行（含包内完全重复行） | 17 |
| 折叠的包内完全重复行 | 1 |
| 合并后唯一条目（身份键：类型+文件+哈希） | 12 |
| 跨包重复提交组 | 4 |
| 合并审计条目（含包内重复） | 5 |
| 版本落后条目（合并后有效版本 < v3） | 2（ITEM-06, ITEM-09） |
| 行号漂移条目 | 2（ITEM-01, ITEM-11） |
| 标注冲突条目 | 1（ITEM-12） |
| 人工标注类 | 6 |
| 扫描自动状态类 | 3 |
| 曾批准的例外类 | 3（其中当前不可移交：ITEM-09, ITEM-10） |
| 清单一：可移给接手人 | 8 |
| 清单二：等待原团队 | 4 |

## 3. 分类与路由口径

- 人工标注：交接侧附带人工处置事由（误报、测试夹具、已轮换、真实待轮换、冲突重判）；同一身份有多条标注时，以 annotation_version 与标注时间最新者为有效结论，旧版留痕。
- 扫描自动状态：基线中仅有扫描结果且 is_verified=false、无人工事由；原样保留扫描状态，由对应责任团队首次分诊。
- 曾被批准但当前不能移交的例外：带审批记录的风险例外，若归属/权限在原团队且未委托接手人、审批已过期或归属未确认，则进入清单二；审批有效且明确委托接手团队的例外（演示 ITEM-07）随清单一移交。
- 身份合并沿用 detect-secrets 的 PotentialSecret 口径 (type, filename, hashed_secret)，不含行号；合并后行号不一致记为行号漂移，只作复核提示。
- 路由规则：存在 permission_boundary、approval_expired、ownership_unresolved 任一阻断原因即进入清单二；其余进入清单一，陈旧版本/冲突/重复以标记和动作保留。

## 4. 合并审计：重复提交与版本裁决

| 条目 | 位置 | 来源包 | 标注版本裁决 | 冲突 | 合并处理 |
| --- | --- | --- | --- | --- | --- |
| ITEM-01 | src/placeholder_shared_service.py:11/12 | PKT-PLACEHOLDER-A-LEAVE, PKT-PLACEHOLDER-B-MERGE | B-MERGE: ann v3 / confirmed_false_positive；A-LEAVE: ann v2 / confirmed_false_positive | 否 | 跨包重复提交：按最新 annotation_version/时间合并，旧版本留痕 |
| ITEM-04 | src/placeholder_shared_lib.py:7 | PKT-PLACEHOLDER-A-LEAVE, PKT-PLACEHOLDER-B-MERGE | B-MERGE: ann v3 / remediated_rotated；A-LEAVE: ann v3 / remediated_rotated | 否 | 跨包重复提交内容一致：去重并保留最新提交 |
| ITEM-05 | src/placeholder_new_module.py:18 | PKT-PLACEHOLDER-B-MERGE | 无人工标注（扫描行合并） | 否 | 包内完全重复行已折叠，按规范身份保留一条 |
| ITEM-11 | legacy/placeholder_legacy_cron.py:54/57 | PKT-PLACEHOLDER-A-LEAVE, PKT-PLACEHOLDER-B-MERGE | 无人工标注（扫描行合并） | 否 | 扫描行按 detect-secrets 身份键合并，行号漂移仅作提示 |
| ITEM-12 | src/placeholder_conflict.py:60 | PKT-PLACEHOLDER-A-LEAVE, PKT-PLACEHOLDER-B-MERGE | B-MERGE: ann v3 / suspected_real；A-LEAVE: ann v2 / confirmed_false_positive | 是：confirmed_false_positive / suspected_real | 冲突保留：全部提交留痕，最新标注为暂定结论，标记冲突待复验裁决 |

## 5. 版本落后与行号漂移

| 条目 | 位置 | 有效版本 | 类别 | 处置 |
| --- | --- | ---: | --- | --- |
| ITEM-06 | config/placeholder_config.example.yaml 行 5 | v2 → v3 | 扫描自动状态 | 已标记「版本落后」（stale_entry_version），要求按当前基线重新绑定后再签收/回传 |
| ITEM-09 | legacy/placeholder_iam_legacy.py 行 12 | v2 → v3 | 曾批准的例外 | 已标记「版本落后」（stale_entry_version），要求按当前基线重新绑定后再签收/回传 |

行号漂移（身份不变、行号变化）：
- ITEM-01：`src/placeholder_shared_service.py` 行 11→12（漂移）；合并后按哈希身份视为同一条目。
- ITEM-11：`legacy/placeholder_legacy_cron.py` 行 54→57（漂移）；合并后按哈希身份视为同一条目。

## 6. 清单一：可移给接手人（8 项）

机器可读文件：`checklist_transfer_to_successor.json`；勾选版：`checklist_transfer_to_successor.md`

- [ ] **ITEM-01** — `src/placeholder_shared_service.py` 行 11→12（漂移） · Secret Keyword · 人工标注
  - 位置：`src/placeholder_shared_service.py`，行 11→12（漂移）；检测类型：Secret Keyword
  - 占位哈希：`518e85a62d04a9f7480fb4965ea845af104632cd`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：人工确认误报（confirmed_false_positive，事由码 PLACEHOLDER-RSN-DOC-EXAMPLE，标注版本 v3）
  - 处置事由（占位）：占位事由（合并后重提）：合并导致行号由 11 移至 12，身份哈希不变，结论仍为文档示例误报。
  - 标注人：reviewer_merge_placeholder；标注时间：2026-12-02T16:10:00+08:00
  - 标记：`合并重复` `跨包重复提交` `行号漂移`
  - 交接动作：接手人签收人工处置结论「人工确认误报」（事由码 PLACEHOLDER-RSN-DOC-EXAMPLE，标注 ANN-PLACEHOLDER-01-B），按占位事由完成复核后归档。
  - 交接动作：重复提交间行号漂移（11、12）；已按 detect-secrets 身份键（类型+文件+哈希）合并，复核以哈希为准。
  - 交接动作：已合并 2 份基线包中的重复提交，两张清单均不重复计数。

- [ ] **ITEM-02** — `src/placeholder_payments.py` 行 22 · JSON Web Token · 人工标注
  - 位置：`src/placeholder_payments.py`，行 22；检测类型：JSON Web Token
  - 占位哈希：`3a272c99d781393a37f38e3827a5e69115c4ecf9`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：占位测试夹具（placeholder_test_fixture，事由码 PLACEHOLDER-RSN-TEST-FIXTURE，标注版本 v1）
  - 处置事由（占位）：占位事由：令牌来自占位测试夹具，签名密钥为占位值，非真实凭据。
  - 标注人：reviewer_on_leave_placeholder；标注时间：2026-11-17T14:20:00+08:00
  - 交接动作：接手人签收人工处置结论「占位测试夹具」（事由码 PLACEHOLDER-RSN-TEST-FIXTURE，标注 ANN-PLACEHOLDER-02-A），按占位事由完成复核后归档。

- [ ] **ITEM-03** — `tests/placeholder_test_fixtures.py` 行 40 · Secret Keyword · 人工标注
  - 位置：`tests/placeholder_test_fixtures.py`，行 40；检测类型：Secret Keyword
  - 占位哈希：`03316d109d70f065bb53a5404885c6abb1f80342`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：人工确认误报（confirmed_false_positive，事由码 PLACEHOLDER-RSN-UNIT-FIXTURE，标注版本 v1）
  - 处置事由（占位）：占位事由：单元测试中的占位关键字，已加入测试夹具与白名单（占位描述）。
  - 标注人：reviewer_merge_placeholder；标注时间：2026-12-01T10:15:00+08:00
  - 交接动作：接手人签收人工处置结论「人工确认误报」（事由码 PLACEHOLDER-RSN-UNIT-FIXTURE，标注 ANN-PLACEHOLDER-03-B），按占位事由完成复核后归档。

- [ ] **ITEM-04** — `src/placeholder_shared_lib.py` 行 7 · Private Key · 人工标注
  - 位置：`src/placeholder_shared_lib.py`，行 7；检测类型：Private Key
  - 占位哈希：`9367537061eccc6037fdf33f3e74427b26a4472d`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：已轮换/已修复留痕（remediated_rotated，事由码 PLACEHOLDER-RSN-ROTATED，标注版本 v3）
  - 处置事由（占位）：占位事由（合并后重复提交）：与 A 包结论一致，旧占位私钥已轮换，重复提交仅为合并同步。
  - 标注人：reviewer_merge_placeholder；标注时间：2026-12-02T16:12:00+08:00
  - 标记：`合并重复` `跨包重复提交`
  - 交接动作：接手人签收人工处置结论「已轮换/已修复留痕」（事由码 PLACEHOLDER-RSN-ROTATED，标注 ANN-PLACEHOLDER-04-B），按占位事由完成复核后归档。
  - 交接动作：已合并 2 份基线包中的重复提交，两张清单均不重复计数。

- [ ] **ITEM-05** — `src/placeholder_new_module.py` 行 18 · Base64 High Entropy String · 扫描自动状态
  - 位置：`src/placeholder_new_module.py`，行 18；检测类型：Base64 High Entropy String
  - 占位哈希：`73b8fc9a650954b672fbd5a7c9a5c83ad4918b84`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 扫描状态：基线自动记录（is_verified=false），尚无人工处置事由。
  - 标记：`合并重复` `包内重复行折叠`
  - 交接动作：接手人对扫描自动条目执行首次分诊，确认误报或真实风险并补录处置事由。
  - 交接动作：已折叠基线结果中完全重复的行，避免重复处置。

- [ ] **ITEM-06** — `config/placeholder_config.example.yaml` 行 5 · Secret Keyword · 扫描自动状态
  - 位置：`config/placeholder_config.example.yaml`，行 5；检测类型：Secret Keyword
  - 占位哈希：`2aabf2e5b026ce6940f1753e3b0a8a148f9b12f6`；有效条目版本：v2
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 扫描状态：基线自动记录（is_verified=false），尚无人工处置事由。
  - 标记：`版本落后`
  - 交接动作：接手人对扫描自动条目执行首次分诊，确认误报或真实风险并补录处置事由。
  - 交接动作：先按当前条目版本 v3 重新扫描，刷新行号/哈希绑定（合并后有效版本仍为 v2）。

- [ ] **ITEM-07** — `src/placeholder_gateway.py` 行 33 · AWS Access Key · 曾批准的例外
  - 位置：`src/placeholder_gateway.py`，行 33；检测类型：AWS Access Key
  - 占位哈希：`c2a124d3ed9d34dac64a747bf93e1ae9b99c07ef`；有效条目版本：v3
  - 归属团队：team-platform-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：批准风险例外（accepted_risk_exception，事由码 PLACEHOLDER-RSN-GATEWAY-DELEGATED，标注版本 v1）
  - 处置事由（占位）：占位事由：网关中的占位 AWS 密钥为历史集成例外，平台团队批准并明确委托接手团队继续监控与到期续批。
  - 标注人：approver-platform-placeholder；标注时间：2026-09-10T15:00:00+08:00
  - 例外审批：APR-PLACEHOLDER-DELEG-07，批准人 approver-platform-placeholder，有效期至 2027-09-10，范围 placeholder-gateway-risk-acceptance，移交委托=是
  - 标记：`批准例外已委托接手`
  - 交接动作：接手人按已明确委托的例外 APR-PLACEHOLDER-DELEG-07 继续监控（有效期至 2027-09-10），到期前发起续批。

- [ ] **ITEM-12** — `src/placeholder_conflict.py` 行 60 · Slack Token · 人工标注
  - 位置：`src/placeholder_conflict.py`，行 60；检测类型：Slack Token
  - 占位哈希：`5be69fcb38c5acbe095a708798a650f4216e1377`；有效条目版本：v3
  - 归属团队：team-successor-placeholder；已委托团队：team-successor-placeholder
  - 人工处置：疑似真实，待复验（suspected_real，事由码 PLACEHOLDER-RSN-CONFLICT-B，标注版本 v3）
  - 处置事由（占位）：占位事由（B 包合并后重提，与 A 包冲突）：合并重扫认为该 Slack 占位令牌可能对应真实 webhook，需重新验证后定稿。
  - 标注人：reviewer_merge_placeholder；标注时间：2026-12-02T16:15:00+08:00
  - 标记：`合并重复` `跨包重复提交` `标注冲突`
  - 交接动作：接手人签收人工处置结论「疑似真实，待复验」（事由码 PLACEHOLDER-RSN-CONFLICT-B，标注 ANN-PLACEHOLDER-12-B），按占位事由完成复核后归档。
  - 交接动作：合并后重复提交的处置不一致（confirmed_false_positive / suspected_real）：暂以最新标注 ANN-PLACEHOLDER-12-B（annotation v3）为暂定结论，需重新验证后定稿。
  - 交接动作：已合并 2 份基线包中的重复提交，两张清单均不重复计数。

## 7. 清单二：等待原团队（4 项）

机器可读文件：`checklist_wait_original_team.json`；勾选版：`checklist_wait_original_team.md`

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

## 8. 复现与验收

- 重新生成预览：python3 -m handoff_preview build
- 运行两张清单的验收断言：python3 -m handoff_preview accept
- 运行单元测试：python3 -m unittest discover -s handoff_preview/tests -v
- 完整机器结果：`handoff_preview/out/handoff_preview_result.json`
- 合并审计：`handoff_preview/out/merge_audit.json`

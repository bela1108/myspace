# 移交清单一：可移给接手人（占位演示）

- 预览基准日：`2026-12-04`
- 责任团队：`team-successor-placeholder`
- 条目数：8
- 全部路径、哈希、人员、工单、审批号均为占位值，不含真实密钥。

> 以下条目具备移交条件：人工处置事由或扫描状态可由接手团队签收；重复提交已合并，版本落后、标注冲突与行号漂移均在动作项中显式提示。

## 验收勾选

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

# 档案审批注释复核报告（Archive Approval Annotation Review）

- 生成时间 / Generated at: `2026-12-05T00:30:00+08:00`
- 演示地址 / Demo address: `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision`
- 收敛核对 / Convergence: ✅ 两条链最终指向同一地址
- 核对说明: Chain A 终点、Chain B 终点与原生 rfc3986 resolve_with 结果均为 https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision
- 汇总 / Summary: 链上裁决保留 9 项、撤销 2 项；显式撤销台账共 3 条；权限事件 2 条（允许 1 / 拒绝 1）。

## 决定一：沿用原审核过的路径（Chain A）

- 决定编码 / Decision: `adopt_original_audited_path`
- 起点 / Start: `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision`
- 终点 / Final: `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision`

### 步骤 / Steps

| # | 操作 | 说明 | 变更前 | 变更后 |
| --- | --- | --- | --- | --- |
| 1 | `copy_with` | 对原审核地址执行不带替换的 copy_with，沿用原审核路径与全部组件注释 | `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision` | `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision` |

### 组件注释裁决 / Annotation decisions

| 注释 ID | 组件 | 选择器 | 裁决 | 原因码 | 说明 | 来源审批 |
| --- | --- | --- | --- | --- | --- | --- |
| a-scheme--https | `scheme` | - | 保留 retained | `still_applicable` | bound value 'https' still matches the scheme target after transformation | `ARC-2026-1205-019` |
| a-authority-archive | `authority` | - | 保留 retained | `still_applicable` | bound value 'archive.example' still matches the authority target after transformation | `ARC-2026-1205-019` |
| a-host-archive | `host` | - | 保留 retained | `still_applicable` | bound value 'archive.example' still matches the host target after transformation | `ARC-2026-1205-019` |
| a-path-demo | `path` | - | 保留 retained | `still_applicable` | bound value '/archives/2026-12/py140-019/demo' still matches the path target after transformation | `ARC-2026-1205-019` |
| a-case-segment | `path` | 3 | 保留 retained | `still_applicable` | bound value 'py140-019' still matches the path target after transformation | `ARC-2026-1205-019` |
| a-query-review | `query` | review | 保留 retained | `still_applicable` | bound value 'approved' still matches the query target after transformation | `ARC-2026-1205-019` |
| a-fragment-decision | `fragment` | - | 保留 retained | `still_applicable` | bound value 'decision' still matches the fragment target after transformation | `ARC-2026-1205-019` |

## 决定二：替换组件后恰好收敛到同一演示地址（Chain B）

- 决定编码 / Decision: `replace_components_then_converge`
- 起点 / Start: `/archives/2026-12/py140-019/old-entry?draft=1#old-top`
- 终点 / Final: `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision`

### 步骤 / Steps

| # | 操作 | 说明 | 变更前 | 变更后 |
| --- | --- | --- | --- | --- |
| 1 | `copy_with` | 用 copy_with 将 path/query/fragment 替换为正式演示组件，组件语义引擎逐项裁决注释适用性 | `/archives/2026-12/py140-019/old-entry?draft=1#old-top` | `/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision` |
| 2 | `resolve_with` | 以审核过的档案基址解析绝对路径替换引用，补齐 scheme/authority，并用 resolve 语义复核 | `/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision` | `https://archive.example/archives/2026-12/py140-019/demo?case=py140-019&review=approved#decision` |

### 组件注释裁决 / Annotation decisions

| 注释 ID | 组件 | 选择器 | 裁决 | 原因码 | 说明 | 来源审批 |
| --- | --- | --- | --- | --- | --- | --- |
| b-path-old-entry | `path` | - | 撤销 revoked | `component_value_changed` | component 'path' changed from '/archives/2026-12/py140-019/old-entry' to '/archives/2026-12/py140-019/demo' | `ARC-2026-1120-077` |
| b-case-segment-stable | `path` | 3 | 保留 retained | `still_applicable` | bound value 'py140-019' still matches the path target after transformation | `ARC-2026-1120-077` |
| b-fragment-old-top | `fragment` | - | 撤销 revoked | `component_value_changed` | component 'fragment' changed from 'old-top' to 'decision' | `ARC-2026-1120-077` |
| b-case-segment-stable | `path` | 3 | 保留 retained | `still_applicable` | bound value 'py140-019' still matches the path target after transformation | `ARC-2026-1120-077` |

## 移除权限 / Removal authority

| 时间 | 操作人 | 角色 | 注释 | 结果 | 策略依据 |
| --- | --- | --- | --- | --- | --- |
| 2026-12-05T00:30:00+08:00 | qian.reviewer | `reviewer` | `b-fragment-old-top` | 拒绝 denied | actor 'qian.reviewer' with role 'reviewer' is neither an authorized removal role nor the annotation source owner |
| 2026-12-05T00:30:00+08:00 | zhou.archivist | `archivist` | `b-query-draft-flag` | 允许 allowed | 'zhou.archivist' is the source owner of annotation 'b-query-draft-flag' |

## 显式撤销台账 / Revocation ledger

| 注释 ID | 撤销者 | 角色 | 原因码 | 说明 | 审批来源 | 上下文 |
| --- | --- | --- | --- | --- | --- | --- |
| b-query-draft-flag | zhou.archivist | `archivist` | `manual_revocation` | 原审批人在发布前显式撤去草稿标记参数注释 | `ARC-2026-1205-019` | `manual` |
| b-path-old-entry | rfc3986-annotation-propagation | `system` | `component_value_changed` | component 'path' changed from '/archives/2026-12/py140-019/old-entry' to '/archives/2026-12/py140-019/demo' | `ARC-2026-1120-077` | `copy_with` |
| b-fragment-old-top | rfc3986-annotation-propagation | `system` | `component_value_changed` | component 'fragment' changed from 'old-top' to 'decision' | `ARC-2026-1120-077` | `copy_with` |

机器可读的完整裁决见同目录 `review_report.json`。

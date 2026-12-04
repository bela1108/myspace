# 材料分级规则切换 · 影子审阅报告

- 生成时间（UTC）：`2026-12-04T16:33:27+00:00`
- 审阅模式：**显式影子审阅（explicit shadow review）**，候选裁决仅作审阅
- 现行已采用策略：`material-grading-v1`（现行材料分级规则 v1（实际已采用））
- 候选策略：`material-grading-v2-candidate`（候选材料分级规则 v2（下周拟切换·仅影子审阅））
- 安全边界：候选不影响任务与业务结果；不记录原始参数，仅记录白名单脱敏特征与 SHA-256 指纹

## 1. 总体分歧

| 指标 | 数量 |
| --- | ---: |
| 审阅记录（执行次数） | 10 |
| 关联 Huey 任务 | 9 |
| 裁决一致 | 5 |
| 处置分歧 | **5** |
| 其中候选更严 | 4 |
| 其中候选更松 | 1 |

返回状态分布：`error_then_retry` 1（首次失败后重试），`failed` 1（失败终态），`succeeded` 8（成功返回）

## 2. 裁决迁移矩阵（现行 → 候选）

| 现行 \ 候选 | block（拦截） | manual_review（人工复核） | pass（放行） | restrict（限制处置） |
| --- | --- | --- | --- | --- |
| block（拦截） | 1 | 0 | 0 | 0 |
| manual_review（人工复核） | 1 | 2 | 1 | 2 |
| pass（放行） | 0 | 0 | 1 | 0 |
| restrict（限制处置） | 1 | 0 | 0 | 1 |

## 3. 处置分歧明细

| 任务 | task_id | 尝试 | 返回状态 | 现行裁决 | 候选裁决 | 方向 | 输入指纹 |
| --- | --- | ---: | --- | --- | --- | --- | --- |
| `grade_demo_material` | `30fe124e-365` | 2 | 成功返回 | manual_review（人工复核） | block（拦截） | 候选更严 | `6c6fa7981b87...` |
| `grade_material` | `9a4fa7a3-b2d` | 1 | 成功返回 | restrict（限制处置） | block（拦截） | 候选更严 | `4534b4628731...` |
| `grade_material` | `6dafd1bd-300` | 1 | 成功返回 | manual_review（人工复核） | restrict（限制处置） | 候选更严 | `0d8e112d62e1...` |
| `grade_material` | `ad1abdbb-5f1` | 1 | 成功返回 | manual_review（人工复核） | restrict（限制处置） | 候选更严 | `c60b4da2bb8a...` |
| `grade_material` | `ebab08e7-c9a` | 1 | 成功返回 | manual_review（人工复核） | pass（放行） | 候选更松 | `8f1031052816...` |

## 4. 重试任务分类变化归因

任务 `grade_demo_material`（`30fe124e`）第 2 次执行（重试索引 1）分类由「拦截」变为「人工复核」；两次消费输入指纹为 `b1004fda654c...` → `6c6fa7981b87...`；各次返回状态为 首次失败后重试 → 成功返回。
两次输入指纹不同而现行策略版本相同，且裁决随脱敏特征变化，因此本次重试后分类变化的差异属于 **输入变化（input_change）**：重试时实际消费的输入与首次执行不是同一份内容。
影子候选策略 `material-grading-v2-candidate` 在第 2 次（当前）输入上裁决为「拦截」，与现行裁决「人工复核」不一致——这是同一输入下的 **策略变化预览**，仅写入审阅台账，未参与任务执行或业务结果。

## 5. 任务-重试-返回状态关联台账

| 任务 | task_id | 执行次数 | 末次返回状态 | 末次现行裁决 | 末次候选裁决 | 一致 |
| --- | --- | ---: | --- | --- | --- | --- |
| `grade_demo_material` | `30fe124e-365` | 2 | 成功返回 | manual_review（人工复核） | block（拦截） | 分歧 |
| `grade_material` | `460e22c7-c63` | 1 | 成功返回 | pass（放行） | pass（放行） | 一致 |
| `grade_material` | `9a4fa7a3-b2d` | 1 | 成功返回 | restrict（限制处置） | block（拦截） | 分歧 |
| `grade_material` | `6dafd1bd-300` | 1 | 成功返回 | manual_review（人工复核） | restrict（限制处置） | 分歧 |
| `grade_material` | `ad1abdbb-5f1` | 1 | 成功返回 | manual_review（人工复核） | restrict（限制处置） | 分歧 |
| `grade_material` | `a990a0bd-245` | 1 | 成功返回 | manual_review（人工复核） | manual_review（人工复核） | 一致 |
| `grade_material` | `9df7e8e8-255` | 1 | 成功返回 | restrict（限制处置） | restrict（限制处置） | 一致 |
| `grade_material` | `ebab08e7-c9a` | 1 | 成功返回 | manual_review（人工复核） | pass（放行） | 分歧 |
| `grade_then_archive` | `5623ee51-7a3` | 1 | 失败终态 | manual_review（人工复核） | manual_review（人工复核） | 一致 |

## 6. 安全与使用说明

- 本报告由显式开启的影子审阅模式生成；关闭开关时不连接任何 Huey 信号、不写记录。
- 候选策略仅在影子层计算，其裁决不会回写任务结果、不会触发重试或改变返回状态。
- 记录中的 `redacted_features` 是分级规则的白名单输入；任务原始参数（如寄件人、运单号、备注、内部单号）不进入台账。
- `input_fingerprint` 为脱敏特征视图的 SHA-256，用于判断两次消费的输入是否同一内容。
- 完整逐次记录见 JSONL 台账；本 Markdown 由报告数据渲染，可直接交安全组评审。

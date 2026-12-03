# detect-secrets 基线交接本地预览（占位演示）

休假审阅人交接一份 detect-secrets 基线时，部分记录带有人工处置事由可以移交给接手人；
另一些记录因仓库/工单/审批权限属于原团队，必须保留为原团队待办。本目录提供一个
纯标准库的本地预览工具：合并两份半重叠基线包，区分三类记录，处理合并后重复提交与
条目版本落后，最终产出两张可勾选、可机读的验收清单。

重要声明：本演示全部使用占位值——团队名、人员名、路径、40 位哈希、工单与审批号均为
合成数据（哈希由占位标签的 SHA-1 生成），不包含任何真实密钥或真实审批信息。

## 快速运行

在仓库根目录执行（Python 3.10+，无需第三方依赖）：

    python3 -m handoff_preview build
    python3 -m handoff_preview accept
    python3 -m unittest discover -s handoff_preview/tests -t . -v

build 生成预览与清单到 handoff_preview/out/；accept 在生成后运行名册级验收断言，
成功时打印 ACCEPTANCE PASSED。也可以用仓库自带虚拟环境：

    .venv/bin/python -m handoff_preview accept

若用 pytest 运行本包测试，建议在包目录内执行（当前沙箱会拒绝探测仓库上级目录）：

    cd handoff_preview && ../.venv/bin/python -m pytest tests -q

## 输入数据

演示输入是两份半重叠的 detect-secrets 基线包，位于 handoff_preview/fixtures/：

- baseline_packet_a_reviewer_on_leave.json：休假审阅人 2026-11-21 最后导出，
  基线记录版本 v2，8 条结果、8 条交接记录。
- baseline_packet_b_post_merge.json：合并后 2026-12-02 重新导出，记录版本 v3，
  9 条结果（含 1 行完全重复）、8 条交接记录。

每个文件本身就是合法的 detect-secrets 基线 JSON（version、plugins_used、
filters_used、results、generated_at），额外增加一个 handoff 块承载交接信息：

- handoff.packet_id / submitted_by / submitted_at / entry_record_version：包元数据。
- handoff.items[]：逐条交接记录，字段包括：
  - item_id：交接条目号（ITEM-01…ITEM-12）。
  - match：与基线结果对齐的身份三元组 type / filename / hashed_secret。
  - owner_team：路径与证据的归属/权限团队。
  - delegated_teams：被明确授予接手处置权限的团队列表。
  - entry_version：该记录绑定的条目版本；当前策略版本为 v3。
  - annotation：人工标注（处置结论、事由码、占位事由文本、标注人、时间、
    annotation_version）；为 null 表示只有扫描自动状态。
  - approval：风险例外审批（审批号、批准人、有效期、范围、委托团队、
    handoff_delegation）；为 null 表示无例外审批。

## 合并与裁决规则

- 身份键沿用 detect-secrets 自身口径 (type, filename, hashed_secret)
  （见 detect_secrets/core/potential_secret.py 的 fields_to_compare），
  不含行号；行号在合并后不一致时标记 line_drift，仅作复核提示。
- 包内完全相同的结果行按 JSON 指纹折叠并计数（演示中 ITEM-05 有 1 行重复）。
- 跨包同一身份视为合并后的同一条目；各来源包、行号、标注版本全部留痕。
- 同一身份有多条人工标注时，按 annotation_version 与标注时间取最新为有效结论；
  若处置结论不一致，标记 annotation_conflict，保留全部提交并以最新结论为暂定项。
- entry_version 小于 3 时标记 stale_entry_version：版本落后不直接阻断移交，
  但会生成“按当前基线重新扫描/重新绑定”的动作；若同时属于原团队权限范围，
  则进入原团队待办并要求原团队重新绑定。
- 记录类别三选一：
  - manual_annotation：存在人工处置事由；
  - scan_auto：无人工标注，仅扫描自动状态；
  - approved_exception：携带审批记录（其下再区分可委托移交与当前不可移交）。
- 路由到两张清单的判定：
  - 命中 permission_boundary（归属 team-original-placeholder 且未委托接手团队）、
    approval_expired（审批有效期早于基准日 2026-12-04）或
    ownership_unresolved（无归属元数据，保守处理）任一阻断原因
    → 清单二「等待原团队」。
  - 其余 → 清单一「可移给接手人」；陈旧版本、冲突、重复合并以标签和动作保留。

## 演示名册与验收结论

| 条目 | 占位位置 | 类别 | 关键现象 | 去向 |
| --- | --- | --- | --- | --- |
| ITEM-01 | src/placeholder_shared_service.py:11→12 | 人工标注 | 跨包重复、v2→v3 标注合并、行号漂移 | 清单一 |
| ITEM-02 | src/placeholder_payments.py:22 | 人工标注 | 测试夹具事由，接手团队自有 | 清单一 |
| ITEM-03 | tests/placeholder_test_fixtures.py:40 | 人工标注 | 合并后新增的误报标注 | 清单一 |
| ITEM-04 | src/placeholder_shared_lib.py:7 | 人工标注 | 跨包重复且结论一致（已轮换） | 清单一 |
| ITEM-05 | src/placeholder_new_module.py:18 | 扫描自动 | 包内完全重复行折叠 | 清单一 |
| ITEM-06 | config/placeholder_config.example.yaml:5 | 扫描自动 | 条目版本 v2 落后，需重新绑定 | 清单一 |
| ITEM-07 | src/placeholder_gateway.py:33 | 批准例外 | 审批有效且明确委托接手团队 | 清单一 |
| ITEM-08 | legacy/placeholder_billing_legacy.py:88 | 人工标注 | 有事由但权限/工单在原团队 | 清单二 |
| ITEM-09 | legacy/placeholder_iam_legacy.py:12 | 批准例外 | 权限边界 + 版本落后，当前不可移交 | 清单二 |
| ITEM-10 | ops/placeholder_deploy_script.sh:25 | 批准例外 | 审批 2026-11-30 过期 + 原团队权限 | 清单二 |
| ITEM-11 | legacy/placeholder_legacy_cron.py:54→57 | 扫描自动 | 原团队路径、跨包漂移、无标注 | 清单二 |
| ITEM-12 | src/placeholder_conflict.py:60 | 人工标注 | 两包处置冲突，最新疑似真实为暂定 | 清单一 |

验收断言（handoff_preview/acceptance.py）固定校验：12 个唯一条目、17 行原始结果、
折叠 1 行重复、4 个跨包重复组（ITEM-01/04/11/12）、版本落后 ITEM-06/09、
行号漂移 ITEM-01/11、冲突 ITEM-12、类别计数 6/3/3、不可移交例外 ITEM-09/10，
以及两张清单的精确成员：

- 清单一（8 项，可移给接手人）：ITEM-01, ITEM-02, ITEM-03, ITEM-04, ITEM-05,
  ITEM-06, ITEM-07, ITEM-12。
- 清单二（4 项，等待原团队）：ITEM-08, ITEM-09, ITEM-10, ITEM-11。

## 产物清单（handoff_preview/out/）

- handoff_preview.md：完整本地移交预览（参数、总览、口径、合并审计表、
  版本/漂移表、两张勾选清单、复现命令）。
- checklist_transfer_to_successor.md 与 .json：清单一的勾选版与机读版。
- checklist_wait_original_team.md 与 .json：清单二的勾选版与机读版。
- merge_audit.json：包元数据、统计与每个重复组的裁决明细。
- handoff_preview_result.json：合并后全部条目与来源/标注/审批的完整结果。

重新生成可加参数，例如：

    python3 -m handoff_preview build --fixtures handoff_preview/fixtures --out handoff_preview/out --as-of 2026-12-04

## 接入真实交接数据

1. 用 detect-secrets scan 产出真实基线，或直接使用交接的 .secrets.baseline；
   results 保持标准格式即可被读取。
2. 把人工处置事由、归属团队、委托范围、审批记录整理为同一 JSON 的 handoff.items
   （或按本目录 fixtures 的结构新增包文件）；未提供交接元数据的扫描行会按
   ownership_unresolved 保守进入原团队待办，不会被误判为可移交。
3. 用 --as-of 指定交接基准日（影响审批过期判定），用 --out 指定输出目录。
4. 真实数据中的团队名/路径/哈希不再是占位值时，请注意产物包含敏感处置上下文，
   按内部权限流程分发；本工具默认只在本地写文件，不发起任何网络请求。

## 代码结构

- handoff_preview/pipeline.py：加载、身份合并、去重、版本判定、分类与路由。
- handoff_preview/report.py：Markdown/JSON 渲染与产物写入。
- handoff_preview/acceptance.py：演示名册与现象覆盖的验收断言。
- handoff_preview/cli.py 与 handoff_preview/__main__.py：build 与 accept 命令。
- handoff_preview/tests/test_pipeline.py：名册验收与合并规则单元测试。

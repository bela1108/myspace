# 来源溯源重审报告 · 案件 CASE-DEMO-096

- 案件标题：历史线索来源溯源演示案件
- 重审时间（UTC）：2026-12-03T01:06:24Z
- 案件根目录：`/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime`（存在：True）
- 调用方构建清单：`build_manifest.json`（BM-DEMO-20261203-001）
- 导入 baseline：`evidence/source.baseline.json`, `evidence/artifacts.baseline.json`
- 重审备注：run_demo.sh 收尾重审
- 发现项合计：3；等级分布 L4:0 / L3:2 / L2:1 / L1:0 / L0:0
- 缺口：3（未闭合 2）；补录材料 1（哈希核验通过 1）
- 重审可完成：True（源路径失效不影响案件记录加载与工件侧复验）

## 证据等级定义

| 等级 | 含义 |
| --- | --- |
| L4 | 全链复验·多源闭合 |
| L3 | 多源留痕·单端复验 |
| L2 | 链路可溯·留痕完整 |
| L1 | 生成链缺口 |
| L0 | 仅历史线索 |

说明：单个发现点的 detect-secrets 复现状态见下表“核验状态”；案件等级回答的是“同一摘要的证据来自源文件还是发布工件、生成链是否闭合”。

## 摘要级来源结论

| 发现项 | 检测器 | 密钥摘要(SHA-1) | 等级 | 同摘要多来源 | 现场复验 | 来源路径 |
| --- | --- | --- | --- | --- | --- | --- |
| SUM-3D6BA5681541554F | Slack Token | `49c1f0b4a0bcea4d62fd09d91878778544f57af6` | **L3** 多源留痕·单端复验 | 是 | 是 | `sources/notifier_template.py`<br>`artifacts/generated/runtime.config.json` |
| SUM-CA3C46B4C99AC5DB | AWS Access Key | `25910f981e85ca04baf359199dd0bd4a3ae738b6` | **L3** 多源留痕·单端复验 | 是 | 是 | `sources/payments_config.py`<br>`artifacts/gsb-service-1.0.0.bundle.js` |
| SUM-E23B9F46F2FF3F4C | GitHub Token | `e175c6f5f2a92e8623bd9a4820edb4e8c1b0fd10` | **L2** 链路可溯·留痕完整 | 否 | 是 | `artifacts/legacy_hotfix_2025q1.txt` |

## 发现点来源明细

### SUM-3D6BA5681541554F · Slack Token · L3

- 等级结论：**L3 多源留痕·单端复验**
- 同一摘要 Slack Token / 49c1f0b4a0bcea4d... 共 2 处发现：sources/notifier_template.py:10（源文件）、artifacts/generated/runtime.config.json:6（发布工件）。
- 路径失效：sources/notifier_template.py 当前不可读（路径当前不可读；建案留痕 SHA-256=992b45d134ea…）
- 现场复验一致：artifacts/generated/runtime.config.json:6 经 detect-secrets 重新扫描复现 Slack Token 摘要，文件哈希与留痕匹配。
- 同摘要多来源：该摘要同时存在于源文件与发布工件，可用于判定证据跨越构建链传播。
- 构建清单 ART-02 声明工件 artifacts/generated/runtime.config.json（generated_config/codegen）由输入 sources/notifier_template.py 生成。
- 历史线索 LEAD-HIST-2024-0719 已挂接：历史线索：通知服务中的 Slack 令牌形态字符串；当年 detect-secrets baseline 记录在源模板路径下，仓库重构后同摘要出现在生成目录的运行时配置中。 线索路径迁移：原记录 sources/notifier_template.py → 当前 artifacts/generated/runtime.config.json（生成目录）。
- 等级判定：同摘要多来源且清单链留痕完整，至少一个节点现场复验；部分节点当前不可读（如源路径失效），定为 L3。
- 关联历史线索：LEAD-HIST-2024-0719

| 发现点 | 路径:行 | 角色 | 清单工件 | 重审核验状态 | 说明 |
| --- | --- | --- | --- | --- | --- |
| OCC-CAFDE48E9DAE | `sources/notifier_template.py`:10 | source | - | 路径不可读 | 路径当前不可读；建案留痕 SHA-256=992b45d134ea… |
| OCC-C1B18B222AD6 | `artifacts/generated/runtime.config.json`:6 | artifact | ART-02 | 现场复验一致 | detect-secrets 重扫复现该摘要，且文件哈希与留痕一致 |

### SUM-CA3C46B4C99AC5DB · AWS Access Key · L3

- 等级结论：**L3 多源留痕·单端复验**
- 同一摘要 AWS Access Key / 25910f981e85ca04... 共 2 处发现：sources/payments_config.py:9（源文件）、artifacts/gsb-service-1.0.0.bundle.js:10（发布工件）。
- 路径失效：sources/payments_config.py 当前不可读（路径当前不可读；建案留痕 SHA-256=539624b5934a…）
- 现场复验一致：artifacts/gsb-service-1.0.0.bundle.js:10 经 detect-secrets 重新扫描复现 AWS Access Key 摘要，文件哈希与留痕匹配。
- 同摘要多来源：该摘要同时存在于源文件与发布工件，可用于判定证据跨越构建链传播。
- 构建清单 ART-01 声明工件 artifacts/gsb-service-1.0.0.bundle.js（release_bundle/bundle）由输入 sources/payments_config.py 生成。
- 等级判定：同摘要多来源且清单链留痕完整，至少一个节点现场复验；部分节点当前不可读（如源路径失效），定为 L3。

| 发现点 | 路径:行 | 角色 | 清单工件 | 重审核验状态 | 说明 |
| --- | --- | --- | --- | --- | --- |
| OCC-34C246FEFC71 | `sources/payments_config.py`:9 | source | - | 路径不可读 | 路径当前不可读；建案留痕 SHA-256=539624b5934a… |
| OCC-D060E8E9417A | `artifacts/gsb-service-1.0.0.bundle.js`:10 | artifact | ART-01 | 现场复验一致 | detect-secrets 重扫复现该摘要，且文件哈希与留痕一致 |

### SUM-E23B9F46F2FF3F4C · GitHub Token · L2

- 等级结论：**L2 补录佐证·链路可溯**
- 同一摘要 GitHub Token / e175c6f5f2a92e86... 共 1 处发现：artifacts/legacy_hotfix_2025q1.txt:8（发布工件）。
- 现场复验一致：artifacts/legacy_hotfix_2025q1.txt:8 经 detect-secrets 重新扫描复现 GitHub Token 摘要，文件哈希与留痕匹配。
- 构建清单 ART-03 声明工件 artifacts/legacy_hotfix_2025q1.txt（legacy_hotfix/unknown）由输入 （无登记输入） 生成。
- 补录材料 SUP-001-843220《历史热修复 ART-03 构建链补录单》哈希核验通过（a12d804b0487...），对生成链缺口提供可追溯佐证；最终归属仍需审查组人工确认。
- 等级判定：原生成链存在缺口，但经哈希核验的补录材料可佐证链路，定为 L2。
- 关联补录材料：SUP-001-843220

| 发现点 | 路径:行 | 角色 | 清单工件 | 重审核验状态 | 说明 |
| --- | --- | --- | --- | --- | --- |
| OCC-8F0B64EDFFE0 | `artifacts/legacy_hotfix_2025q1.txt`:8 | artifact | ART-03 | 现场复验一致 | detect-secrets 重扫复现该摘要，且文件哈希与留痕一致 |

## 生成链与路径哈希核验

| 路径 | 存在 | SHA-256（当前） | 留痕摘要 | 比对 |
| --- | --- | --- | --- | --- |
| `artifacts/generated/runtime.config.json` | 是 | `cb76017b82b67b39a4d78302...` | `cb76017b82b67b39a4d78302...` | 一致 |
| `artifacts/gsb-service-1.0.0.bundle.js` | 是 | `60f70c3dd80f1f35ee1459d3...` | `60f70c3dd80f1f35ee1459d3...` | 一致 |
| `artifacts/legacy_hotfix_2025q1.txt` | 是 | `bbd1950e5351478751654151...` | `bbd1950e5351478751654151...` | 一致 |
| `sources/notifier_template.py` | 否 | `-` | `992b45d134eae9bd85f41142...` | 无留痕可比 |
| `sources/payments_config.py` | 否 | `-` | `539624b5934aca525c29476b...` | 无留痕可比 |

## 缺口清单

| 缺口 ID | 代码 | 状态 | 关联发现 | 说明 |
| --- | --- | --- | --- | --- |
| GAP-9B94821B8F | chain_input_unmapped | supplemented | SUM-E23B9F46F2FF3F4C | 清单条目 ART-03（artifacts/legacy_hotfix_2025q1.txt）未登记构建输入，生成链缺少源端起点。 |
| GAP-4EED590761 | source_path_unavailable | open | SUM-3D6BA5681541554F | 来源路径当前不可读：sources/notifier_template.py；案件仍保留建案时的发现对象与哈希留痕。 |
| GAP-CFB3C05F9F | source_path_unavailable | open | SUM-CA3C46B4C99AC5DB | 来源路径当前不可读：sources/payments_config.py；案件仍保留建案时的发现对象与哈希留痕。 |

## 补录可追溯材料

| 材料 ID | 类型 | 标题 | 提供人 | 材料路径 | SHA-256 | 核验 |
| --- | --- | --- | --- | --- | --- | --- |
| SUP-001-843220 | build_chain_attestation | 历史热修复 ART-03 构建链补录单 | build-engineer（演示补录角色） | `materials/legacy_chain_attestation.json` | `a12d804b0487f372356f75fc...` | verified |

## 人工核实指引

1. 用报告中的 hashed_secret 与 detect-secrets baseline 的 results 条目比对，或对相关文件重新运行 detect-secrets scan 复现发现对象。
2. 用 SHA-256 比对报告“生成链与路径哈希核验”表与调用方构建清单、案件 case.json 中的 pins 留痕。
3. 沿构建清单 BuildLink 的 inputs → artifact 路径确认源文件到发布工件的生成关系；L1 缺口可通过 add-supplement 登记哈希钉住的追溯材料后重新审查。
4. 本报告与 case.json 不含密钥明文或工件内容；如需处置真实密钥，请在受控环境中按 detect-secrets 审计流程另行处理。


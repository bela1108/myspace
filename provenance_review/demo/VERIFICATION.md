# 来源溯源任务端到端验证记录

- 生成时间（UTC）：2026-12-03T01:06:24Z
- 包版本：provenance_review 1.0.0；detect-secrets 1.5.0
- 暂存目录：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime
- 案件目录：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime/case_store/CASE-DEMO-096
- 总体结论：全部检查通过 PASS

## 场景与夹具

历史线索 LEAD-HIST-2024-0719 的路径从源模板迁移到生成目录 artifacts/generated/runtime.config.json。调用方构建清单 build_manifest.json 登记 3 个虚拟工件：

- ART-01 artifacts/gsb-service-1.0.0.bundle.js（bundle，输入 sources/payments_config.py）：AWS 样例摘要同摘要双来源。
- ART-02 artifacts/generated/runtime.config.json（codegen，输入 sources/notifier_template.py）：Slack 样例摘要同摘要双来源，历史线索挂接此项。
- ART-03 artifacts/legacy_hotfix_2025q1.txt（legacy_hotfix，inputs 为空）：GitHub 样例，演示生成链缺口与补录。

## 检查步骤

| 步骤 | 结果 | 证据说明 |
| --- | --- | --- |
| baseline 读写闭环 | PASS | 源 baseline 重建发现 2 条，工件 baseline 3 条；两份 baseline 均可被 detect-secrets baseline.load 重新解析。 |
| 阶段A 同摘要多源闭合(L4) | PASS | AWS=L4（多源=True）；Slack=L4（线索挂接=['LEAD-HIST-2024-0719']） |
| 阶段A ART-03 生成链缺口(L1) | PASS | GitHub=L1，缺口=['chain_input_unmapped']；工件侧发现本身可现场复现，缺的是清单生成关系。 |
| 案件记录与报告落盘 | PASS | case.json、case-baseline.json、reports/latest.md／json、journal.jsonl 均已生成。 |
| 源路径失效模拟 | PASS | sources/ 已改名 sources_INVALIDATED/；原路径不存在，但失效前的哈希留痕与发现对象仍在案件记录中。 |
| 阶段B 源失效后案件仍可重审且等级如实降级(L3) | PASS | AWS L4->L3（源点=missing，工件点=rescan_confirmed）；Slack L4->L3（源点=missing，工件点=rescan_confirmed）；GitHub 保持 L1（工件点=rescan_confirmed）。 |
| 独立进程 CLI 重审 | PASS | 新 Python 进程执行 python -m provenance_review.cli review 退出码 0，并打印 L3 等级摘要；stderr 末尾：无 |
| 补录材料核验与等级升级(L1->L2) | PASS | 材料 SUP-001-843220 核验=verified，GitHub 等级 L1->L2；AWS/Slack 不受补录影响仍为 L3；缺口标记 supplemented（最终归属仍需人工确认）。 |
| 案件记录无明文密钥 | PASS | case_store 明文命中文件数=0（应为 0）；保密扫描阳性对照命中 1 个、阴性对照 0 个。记录中仅有 hashed_secret 与 SHA-256 摘要。 |

## 证据等级时间线

| 摘要组 | 阶段A 路径在位 | 阶段B 源路径失效 | 阶段C 补录后 |
| --- | --- | --- | --- |
| AWS Access Key（ART-01） | L4 | L3 | L3 |
| Slack Token（ART-02 + 历史线索） | L4 | L3 | L3 |
| GitHub Token（ART-03 链缺口） | L1 | L1 | L2 |

等级含义：L4 全链复验·多源闭合；L3 多源留痕·单端复验（源失效后的典型等级）；L2 链路可溯/补录佐证；L1 生成链缺口；L0 仅历史线索。

## 复现方式

在仓库根目录执行：bash provenance_review/run_demo.sh
或：.venv/bin/python -m provenance_review.demo

运行后可人工查看：
- 案件记录：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime/case_store/CASE-DEMO-096/case.json
- 最新报告：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime/case_store/CASE-DEMO-096/reports/latest.md
- 标准 baseline：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime/case_store/CASE-DEMO-096/baselines/case-baseline.json
- 追加日志：/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-096/provenance_review/demo/runtime/case_store/CASE-DEMO-096/journal.jsonl

本验证记录与案件数据只含摘要/哈希/元数据，不含密钥明文或工件内容；保密扫描命中数：0。

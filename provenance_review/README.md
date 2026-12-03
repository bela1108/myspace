# provenance_review：detect-secrets 发现来源关系与案件重审

本目录是一个独立的小型工具包，回答审查组的核心问题：
**一条历史密钥线索的证据，究竟来自源文件（source）还是发布工件（artifact）？**

它在 detect-secrets 既有能力之上做来源编排：

- 使用 detect-secrets 的发现对象 `PotentialSecret`（扫描得到，或经
  `detect_secrets.core.baseline.load` 从 baseline 重建）；
- 使用 detect-secrets 的 baseline 读写（`baseline.save_to_file` /
  `load_from_file` / `load`，以及案件级 `case-baseline.json`）；
- 搭配**调用方提供的构建清单**（build manifest，声明工件 ← 源输入、
  构建步骤与 SHA-256）；
- 把历史线索、同摘要的多个发现点、构建链、缺口与补录材料组织成一个
  可人工核实、可在源路径失效后重复重审的案件目录。

安全约束：案件记录（`case.json`、报告、journal、案件 baseline）只保存
detect-secrets 的 `hashed_secret` 摘要（密钥明文的 SHA-1，与官方 baseline
字段一致）、文件 SHA-256、路径与行号等元数据；**不保存密钥明文，也不嵌入
工件内容**。夹具中的密钥形态字符串均为 detect-secrets 测试/文档使用的公开
虚构样例（如 `AKIAIOSFODNN7EXAMPLE`），不是真实凭据。

## 演示场景（随包可复现）

安全同事交接历史线索 `LEAD-HIST-2024-0719`：Slack 令牌形态摘要当年记录在
源模板 `sources/notifier_template.py`，仓库重构后同摘要出现在生成目录
`artifacts/generated/runtime.config.json`。调用方提供的小型清单
`fixtures/build_manifest.json` 登记了三个虚拟工件：

| 工件 | 路径 | 构建关系 | 摘要组 | 初始结论 |
| --- | --- | --- | --- | --- |
| ART-01 | `artifacts/gsb-service-1.0.0.bundle.js` | bundle ← `sources/payments_config.py` | AWS Access Key（源+工件同摘要） | L4 → 源失效后 L3 |
| ART-02 | `artifacts/generated/runtime.config.json` | codegen ← `sources/notifier_template.py` | Slack Token（源+生成工件同摘要，挂接历史线索） | L4 → 源失效后 L3 |
| ART-03 | `artifacts/legacy_hotfix_2025q1.txt` | 清单 `inputs: []`（生成链缺口） | GitHub Token（仅工件侧） | L1 → 补录核验后 L2 |

端到端验证会真实执行：扫描夹具生成两份 baseline → 建案并首次重审（阶段 A，
全部路径在位，多源闭合 L4）→ 把 `sources/` 改名模拟源路径失效 → 第二次
重审（阶段 B，案件仍可加载、工件侧仍可被 detect-secrets 复现，等级如实
降为 L3 并标记 `source_path_unavailable`）→ 登记哈希钉住的补录材料
`legacy_chain_attestation.json` → 第三次重审（阶段 C，ART-03 缺口经核验
补录佐证，L1 升 L2）→ 对案件目录做明文泄漏扫描（命中 0）。

## 证据等级

等级针对“同一 (检测器类型, 密钥摘要)”的来源归属结论，由确定性规则计算，
每条结论都附带中文理由与缺口代码，可在报告中逐条人工核对。

| 等级 | 名称 | 判定要点 |
| --- | --- | --- |
| L4 | 全链复验·多源闭合 | 同摘要在源与工件均有发现；清单构建链闭合且节点哈希留痕；本次重审所有节点存在、哈希一致且 detect-secrets 复现 |
| L3 | 多源留痕·单端复验 | 同摘要多来源、链上留痕完整；至少一个节点现场复验一致；其他节点可能当前不可读（典型：源路径已失效/迁到生成目录） |
| L2 | 链路可溯·留痕完整 / 补录佐证 | 清单与哈希留痕可指认生成关系；或原链缺口被“材料存在且 SHA-256 核验通过、声明佐证链”的补录材料修复（仍需人工确认） |
| L1 | 生成链缺口 | 有 detect-secrets 发现，但清单缺条目、未登记输入、节点无哈希留痕或哈希不符/摘要未复现 |
| L0 | 仅历史线索 | 只有文字线索，未匹配到任何 baseline 发现对象或清单路径 |

每个发现点另有独立的重审核验状态：`rescan_confirmed`（现场复验一致）、
`not_reproduced`（摘要未复现）、`hash_changed`（哈希变化）、`missing`
（路径不可读）。因此“检测是否成立”与“来源链是否闭合”两个问题分开表达。

## 目录结构

    provenance_review/
      __init__.py            包与 schema 版本
      models.py              CaseRecord/Occurrence/BuildLink/Gap/Supplement/等级常量
      fingerprints.py        SHA-256/SHA-1 摘要与稳定 ID
      manifest.py            调用方构建清单加载与校验
      ingest.py              detect-secrets 发现对象扫描、baseline 读写适配
      grading.py             证据等级与缺口的确定性判定
      review.py              重审：路径哈希核验 + detect-secrets 复扫 + 报告落盘
      report.py              Markdown / 控制台报告渲染
      store.py               建案、case.json 持久化、journal、补录登记
      hygiene.py             记录明文泄漏扫描
      cli.py                 build-case / review / add-supplement / show / check-hygiene
      demo.py                三阶段端到端验证与 VERIFICATION.md 生成
      run_demo.sh            一键入口
      tests/                 unittest 测试（10 个用例，兼容 pytest）
      fixtures/              三个虚拟工件、两个源文件、构建清单、历史线索、补录材料
      demo/runtime/          运行时暂存与案件目录（运行 demo 后生成/刷新）
      demo/VERIFICATION.md   最近一次端到端验证的逐条 PASS/FAIL 记录

## 快速复现

在仓库根目录（本 workspace 已含可用的 `.venv`）执行：

    bash provenance_review/run_demo.sh

或直接运行 Python 模块：

    .venv/bin/python -m provenance_review.demo

运行结束后查看：

- `provenance_review/demo/VERIFICATION.md`：9 项检查与等级时间线；
- `provenance_review/demo/runtime/case_store/CASE-DEMO-096/reports/latest.md`：
  人工核实报告；
- `provenance_review/demo/runtime/case_store/CASE-DEMO-096/case.json`：
  自包含案件记录（源路径失效后仍可被 review 重新加载）。

## CLI 用法

建案（清单与 baseline 路径相对 `--root` 解析，可传多个
`--baseline` / `--lead`）：

    .venv/bin/python -m provenance_review.cli build-case +      --case-id CASE-DEMO-096 +      --root provenance_review/demo/runtime +      --manifest build_manifest.json +      --baseline evidence/source.baseline.json +      --baseline evidence/artifacts.baseline.json +      --lead historical_lead.json

对已有案件重审（可 `--root` 覆盖根目录，便于材料迁移后复审）：

    .venv/bin/python -m provenance_review.cli review +      --case-store provenance_review/demo/runtime/case_store/CASE-DEMO-096

补录可追溯材料（材料文件存在时自动计算 SHA-256 钉住；外部材料可用
`--sha256` 显式提供摘要）：

    .venv/bin/python -m provenance_review.cli add-supplement +      --case-store provenance_review/demo/runtime/case_store/CASE-DEMO-096 +      --target-type finding --target-id SUM-XXXX +      --kind build_chain_attestation --title "构建链补录单" +      --material materials/legacy_chain_attestation.json +      --provided-by build-engineer --attests-chain

其他命令：`show` 打印当前等级摘要；`check-hygiene --forbidden-value ...`
扫描案件记录是否混入明文片段。

## 构建清单 schema（v1，调用方提供）

    {
      "schema": "provenance-build-manifest/v1",
      "manifest_id": "BM-...",
      "provided_by": "调用方",
      "artifacts": [
        {
          "artifact_id": "ART-01",
          "path": "artifacts/xxx.js",
          "kind": "release_bundle",
          "build_step": "bundle",
          "build_command": "...",
          "sha256": "<工件 SHA-256>",
          "size": 123,
          "inputs": [
            {"path": "sources/xxx.py", "role": "source",
             "sha256": "<源 SHA-256>", "size": 456}
          ]
        }
      ]
    }

清单路径相对于清单文件所在目录；案件中统一保存相对案件根的 POSIX 路径。
加载时校验必填字段与 artifact_id 唯一性；重审时用实际文件哈希比对清单与
案件 pins，不一致或缺失都会产生明确缺口。

## 测试

    .venv/bin/python -m unittest discover -s provenance_review/tests -t . -v

测试覆盖：等级判定全部分支（L4/L3/L2/L1/L0、补录修复与核验失败）、
真实 detect-secrets 扫描 + baseline 往返 + 源失效重审 + 补录 + 保密检查 +
CLI 子命令、随包三件夹具与清单哈希一致性，以及在临时目录中完整跑一遍
三阶段演示弧线。当前 10 个用例全部通过。

说明：测试基于 `unittest.TestCase`，同样可被 pytest 收集；本工作区的
沙箱策略禁止 pytest 9 收集时 stat 上级 `workspaces` 目录（仓库自带测试
在同一沙箱下也会在收集阶段报 PermissionError），因此本环境以 unittest
入口作为验证手段；在无该限制的环境中 `pytest provenance_review/tests` 亦可。

## 环境备注

- Python 3.12（`.venv`），detect-secrets 1.5.0（本仓库 editable 源码）。
- 本 worker 的 `.venv` 中 `idna` 曾只剩 dist-info 与指向沙箱外候选目录的
  `idna.pth`，导致 requests/detect-secrets 导入链断裂；已从本机 uv 缓存
  恢复 idna 3.20 包到 `.venv/lib/python3.12/site-packages/idna`，
  不影响仓库源码与 git 跟踪内容。若重建环境，正常安装 detect-secrets
  （其依赖 requests/idna）即可。

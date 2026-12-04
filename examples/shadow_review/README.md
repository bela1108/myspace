# Huey 材料分级规则切换 · 显式影子审阅模式示例

安全组要在下周切换材料分级规则之前，提前知道**在 Huey 实际消费的输入上**会产生哪些处置分歧。本示例在 Huey 队列上提供一套**显式影子审阅模式**：任务仍只使用当前已采用的分级策略产出业务结果，候选新策略在同一批脱敏输入上并行裁决，对照结果与 Huey 任务、重试次数、返回状态关联落账。候选裁决只作审阅，不影响任务本身、重试与业务结果，台账也不带出任务原始参数。

## 运行演示

在仓库根目录执行（仅依赖 Python 标准库与本仓库 Huey）：

```bash
.venv/bin/python examples/shadow_review/demo.py
# 或指定产物目录
.venv/bin/python examples/shadow_review/demo.py --out /path/to/output
```

演示使用 `MemoryHuey(immediate=True)`，因此走的是 Huey 真实的任务执行、信号与重试重入链路（与 consumer + Redis/SQLite 的执行路径相同，只是队列在进程内）。脚本末尾有 18 项自检，任一不满足会以非零码退出。

## 演示场景

- **重试后分类变化（核心）**：任务 `grade_demo_material` 配置 `retries=1`。第 1 次执行消费的是“待更正”的上游记录（化学品、危害等级 3、易燃/有毒/腐蚀 → 现行 v1 裁决 `block/拦截`）；任务抛出脚本化瞬时错误后，Huey 发出 `retrying` 信号，演示在该重试边界把 intake 记录更正为“带内置电池的电子产品”（危害 1、电池、高货值）。第 2 次执行同一 Huey task_id、attempt=2，读到更正后的输入，现行 v1 裁决变为 `manual_review/人工复核`，任务成功返回。
- **分歧批次**：7 个普通材料任务覆盖一致、候选更严（如易燃危害 2：v1 限制处置 → v2 拦截；温控食品中货值：人工复核 → 限制处置）与候选更松（低货值温控食品：v1 人工复核 → v2 放行）。
- **返回状态关联**：`grade_then_archive` 在分级与影子记录完成后于下游归档步骤失败，台账中该记录状态定稿为 `failed` 并记录异常类型。

## 复核结论如何区分“输入变化”与“策略变化”

台账对同一 task_id 的相邻尝试做归因（`attribute_retry_transitions`）：

- 比较两次尝试的 `input_fingerprint`（白名单脱敏特征视图的 SHA-256）：指纹不同说明**实际消费的输入变了**。
- 比较 `adopted_policy_version`：版本不同说明**现行策略本身在重试间被更换**。
- 若重试后现行裁决变化且指纹变化、策略版本不变 → `cause=input_change`（本演示头条即此情形，复核备忘第 4 节有完整中文说明）。
- 若指纹相同而现行策略版本变化 → `cause=policy_change`；两者同时变化 → `input_and_policy_change`。
- 同一次尝试内“现行裁决 vs 候选裁决”的不一致是另一条独立轴：**同一输入下的策略变化预览**（本演示头条第 2 次：现行 `manual_review` vs 候选 `block`），只进审阅台账。

## 产物

运行后在 `examples/shadow_review/output/` 生成：

- `shadow_review_records.jsonl`：每行一条 `ReviewRecord`，随信号把返回状态从 `running` 定稿为 `succeeded` / `failed` / `error_then_retry` 等（会重写落盘）。
- `shadow_review_report.json`：结构化汇总（总数、迁移矩阵、任务台账、重试归因、分歧明细）。
- `shadow_review_report.md`：可直接发给安全组的中文复核备忘。

每条记录关联字段包括：`record_id`、`task_id`（Huey 任务 ID，重试不变）、`task_name`、`attempt`/`retry_index`、`return_status`、`error_type`、`adopted_policy_version` 与 `adopted_verdict`、`candidate_policy_version` 与 `candidate_verdict`、`agreement`/`shift`/`severity_delta`、`input_fingerprint` 与 `redacted_features`。

也可以在拿到 JSONL 后单独重新渲染报告：

```bash
.venv/bin/python -m huey.contrib.shadow_review --records examples/shadow_review/output/shadow_review_records.jsonl --out-dir examples/shadow_review/output
```

## 安全边界

- **显式开启**：`ShadowReview(..., enabled=True)` 才会 `attach(huey)` 连接信号；`enabled=False` 或未设置 `HUEY_SHADOW_REVIEW=1` / `MATERIAL_GRADING_SHADOW=1` 时不连接任何接收器、不写记录。
- **只读影子**：候选策略在任务内本地计算，异常被兜底吞掉；候选结果不回写任务返回值、不参与重试判定、不进入 Huey 结果存储。演示自检断言所有业务返回均来自 `material-grading-v1`。
- **不带出实际参数**：`features_from_payload` 只保留 8 个白名单分级信号（类别、危害等级、易燃/有毒/腐蚀/电池/温控标志、货值档位）；寄件人、运单号、备注、内部单号等原始字段在进入影子层前即被丢弃，台账仅保存脱敏特征与指纹。自检会扫描 JSONL 确认敏感字符串不存在。
- **故障隔离**：台账写盘失败、候选规则异常都只记日志或 `candidate_error`，任务照常执行。

## 接入真实 Huey（Redis / consumer）

核心实现位于 `huey/contrib/shadow_review.py`，不依赖任何第三方库。生产接入方式与演示一致：

```python
from huey import RedisHuey
from huey.contrib.shadow_review import (
    ShadowReview, ADOPTED_POLICY_V1, CANDIDATE_POLICY_V2,
    features_from_payload,
)

huey = RedisHuey("material-grading", host="redis", port=6379)
shadow = ShadowReview(
    ADOPTED_POLICY_V1, CANDIDATE_POLICY_V2,
    sink_path="/var/log/huey/shadow_review_records.jsonl",
    enabled=True,  # 或 ShadowReview.from_env() 读 HUEY_SHADOW_REVIEW
)
shadow.attach(huey)

@huey.task(retries=2, context=True)
def grade_material(material_id, task=None):
    raw = intake.fetch(material_id)          # 实际消费的输入
    features = features_from_payload(raw)    # 白名单脱敏投影
    adopted = ADOPTED_POLICY_V1.classify(features)
    shadow.review(features=features, adopted=adopted, task=task)  # 仅审阅
    return adopted.code                       # 业务结果永远用现行策略
```

信号接收器负责把每次执行的 attempt 以及 `retrying`、`complete`、`error` 等信号回填到对应记录；演示与测试均在 immediate 单进程链路内完成，记录器进程内带锁，JSONL 会在返回状态定稿时重写为最新状态。若以多进程 consumer 跑影子审阅，建议让每个 worker 使用独立 JSONL 路径（或把记录送到集中日志/表格），事后用 `python -m huey.contrib.shadow_review --records <台账>` 渲染报告；影子逻辑本身不改变任何任务分发、重试与业务结果。

## 测试

```bash
.venv/bin/python runtests.py shadow_review -v
```

覆盖策略裁决与分歧方向、指纹稳定性与白名单投影、JSONL 不落原始参数、重试归因（input_change / policy_change / both / unchanged）、Huey 信号状态关联、关闭模式零记录、影子故障不影响任务等。

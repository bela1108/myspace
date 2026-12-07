# 采集选择器历史范围复算

本目录用三份离线过程材料模拟一次现场取证后的范围复查。核心实现位于
dissect/eventlog/scope_review.py，测试位于 tests/test_scope_review.py。

## 证据分层

- materials/<case>/events.json：独立保留的事件记录，坐标维度为
  provider、channel、category，并保留来源和原始字段。
- materials/<case>/selectors.json：不可变的选择器修订；原选择器是判断
  前次授权的唯一谓词锚点，修订选择器只用于表达重叠和增量。
- materials/<case>/seals.json：每个选择器修订实际封存的事件集合，包含
  封存 ID、选择器修订引用和事件 ID。
- materials/<case>/aliases.json：改名映射及证据索引；只有
  verified=true 的映射会参与归一化。
- materials/<case>/category_catalog.json：类别目录的已知值和完整性声明；
  未声明完整时，不把缺失类别推定为已覆盖。

## 三份材料

| 目录 | 模拟变化 | 复算结果 |
| --- | --- | --- |
| 01-scope-extension | 原选择器只含 credential-validation，V2 增加 account-lifecycle | EXT-E04 至 EXT-E06 被修订新增命中，但不满足 V1，判定为 expanded_beyond_original；EXT-E09 类别缺失，保持未决。 |
| 02-rename | 提供者、通道、类别显示名整体改名，并有映射证据 | REN-E01 至 REN-E05 经已验证别名仍由 V1 覆盖，前后集合相同；REN-E10 只有未验证草稿映射，保持未决。 |
| 03-explicit-narrowing | V2 从三类明确缩小到 logon | NAR-E03 至 NAR-E05 被 V2 移除，但仍在 V1 范围和 SEAL-NAR-V1 中；后续补充的 NAR-E09 符合 V1 谓词却不在原封存集合，不能替原采集背书。 |

## 运行

在仓库根目录执行：

    PYTHONPATH=. .venv/bin/python -m dissect.eventlog.scope_review \
      --parser-fixture \
      --output examples/collection_scope/results/reconciliation.json

也可以运行演示入口：

    .venv/bin/python examples/scope_review_demo.py

只复算一个案例 ID：

    PYTHONPATH=. .venv/bin/python -m dissect.eventlog.scope_review --case rename

输出 JSON 中每个事件都包含原选择器匹配、修订选择器匹配、原/修订封存标记、
授权判定和中文理由；seal_audits 会交叉检查封存事件是否存在、是否命中对应
选择器以及可选摘要是否一致。

## 与现有解析器的连接

scope_review.events_from_evtx_path() 和 scope_review.events_from_evt_path()
直接调用仓库现有 Evtx / Evt 解析结果：EVTX 使用 Provider_Name、Channel 和
Task（测试中对应 EventCategory），EVT 使用 SourceName 和 EventCategory。
CLI 的 --parser-fixture 会复算 tests/_data/TestLogX.evtx 与
tests/_data/TestLog.evt，两者类别为 1 的 4 条记录均被选择器命中，类别 99
的审计记录不命中。

## 验证边界

- 原选择器和原封存集合独立保存；修订选择器、新增日志和后续导出不能回溯证明
  原采集覆盖了新范围。
- 坐标缺失、别名无证据或映射未验证时返回 unresolved，不做字符串猜测。
- 选择器谓词覆盖与实际封存集合分开表达：符合原谓词但不在原封存中的事件会
  明确标记，不能把“理论上属于范围”当成“原采集已封存”。
- 本目录材料是无害的合成过程材料，不包含真实案件数据。

# 双点会话证据合并服务（session_merge）

基于 `dpkt` 的离线证据服务：网关升级更换地址映射后，把两个采集点
（网关内侧 `cp-lan` 与外侧 `cp-wan`）的合法会话按**明确映射事件**与
**会话窗口约束**合并为一段证据；同时严格区分重传、重复采集与同五元组
接续，端点缺失一律留作未证。

## 判定原则

- 跨点合并的唯一充分依据是显式映射事件：映射端点完整（IP+端口）、
  事件有效窗口覆盖整个 TCP incarnation、且满足窗口策略。
- TCP 序列号/载荷对齐只作为佐证（corroboration）；序列相似本身**不能**
  证明同一映射。负对照场景中两段序列完全一致但无映射事件，必须保持两个
  独立会话并给出 `no_mapping_proof` 拒绝裁决。
- 映射存在但对端采集缺失（`missing_endpoint_capture`），或映射记录缺少
  端口（`mapping_endpoint_incomplete`），结论为 `unproven`，不得写成已证合并。
- 同一报文被两个采集点原样采集（同五元组、同 seq/flags/payload 哈希、
  时间差在 `capture_skew` 内）按 `duplicate_capture` 去重合并，依据是报文
  同一性而非地址映射。

## 三类关系的区分

| 现象 | 检测依据 | 台账类型 | 处置 |
| --- | --- | --- | --- |
| 重传 retransmission | 同一方向已覆盖的 TCP 序列区间被再次发送 | `retransmission`（含 `retransmit_of` 原始报文） | 标记报文角色，字节只计一次 |
| 重复采集 duplicate_capture | 跨点相同观测五元组 + 相同 seq/ack/flags/载荷哈希 + 时间差不超过偏斜 | `duplicate_capture`（成对报文与 `delta_ts`） | 合并为 `packet_identity` 已证证据 |
| 同五元组接续 continuation | 同一 canonical 五元组出现新 SYN/新 ISN，或相邻报文间隔超过 `incarnation_idle_gap` | `same_five_tuple_continuation`（含前后 incarnation、ISN、间隔、拆分原因） | 拆成多个 incarnation，分别按各自映射窗口配对，不拼成一条连接 |

## 模块结构

- `session_merge/models.py`：`PointPacket`、`Endpoint`、`MappingEvent`、`WindowPolicy`、`EvidenceSession`、`CorrelationDecision`、`RelationRecord` 与 JSON 序列化。
- `session_merge/pcap_io.py`：用 `dpkt.pcap.Reader` 解析双点 pcap（支持 EN10MB/RAW/DLT_IPV4/LINUX_SLL），用 `dpkt.pcap.Writer` 与 `dpkt.ethernet/ip/tcp` 构造合成报文。
- `session_merge/mappings.py`：加载 JSONL/JSON 映射事件，建立端点索引与窗口解析（`MappingIndex.resolve_translation`）。
- `session_merge/tcpview.py`：五元组分组、initiator 学习、incarnation 切分、32 位序列号区间重传判定、跨腿序列对齐与相似度评分。
- `session_merge/correlator.py`：重复采集匹配、映射驱动配对、窗口约束、未证/拒绝裁决、独立会话兜底与报告装配。
- `session_merge/report.py`：JSON 证据报告与中文 Markdown 报告。
- `session_merge/synthetic.py`：确定性双点合成 pcap + 映射事件 + 场景清单生成器。
- `session_merge/cli.py`：`generate` / `analyze` 命令行。
- `tests/`：22 个 pytest 用例，覆盖端到端场景、分类单元规则、窗口策略、CLI 与随仓 fixture 守卫。

## 快速运行

```bash
# 1) 生成双点合成 pcap 与映射事件（输出到 fixtures/dual_point）
.venv/bin/python -m session_merge.cli generate --out fixtures/dual_point

# 2) 离线分析并产出证据报告
.venv/bin/python -m session_merge.cli analyze \
  --point cp-lan=fixtures/dual_point/cp_lan.pcap \
  --point cp-wan=fixtures/dual_point/cp_wan.pcap \
  --mappings fixtures/dual_point/mapping_events.jsonl \
  --json output/evidence_report.json \
  --markdown output/evidence_report.md

# 3) 测试与一键演示
.venv/bin/python -m pytest -q
bash scripts/run_demo.sh
```

在仓库根目录也可直接运行 `.venv/bin/python -m session_merge.cli analyze`（不带参数）：默认读取 `fixtures/dual_point/` 的两个 pcap 与 `mapping_events.jsonl`，报告写入 `output/`。

在受限沙箱中若 pytest 收集阶段对父目录 `workspaces` 做 `stat` 被拒绝，
`pytest.ini` 已通过 `addopts` 固定 `--confcutdir=tests`；也可显式传
`--confcutdir=tests`。

## 映射事件格式（JSONL，每行一个事件）

```json
{"event_id":"map-main-new","gateway_id":"gw-edge-01","kind":"change",
 "timestamp":1764600120.0,"valid_from":1764600120.0,"valid_to":1764601000.0,
 "inside":{"ip":"10.0.0.20","port":50000},
 "outside":{"ip":"198.51.100.20","port":49152},
 "replaces":"map-main-old","note":"gateway upgrade replaced the address mapping"}
```

- `kind` 为 `create` / `change` / `delete`；`valid_to=null` 表示开放窗口。
- `inside` 为网关内侧观测端点，`outside` 为映射后外侧端点；任一端点 `port=null` 即视为端点不完整，相关合并只能判 `unproven`。
- 时间戳必须与 pcap 使用同一时钟（dpkt 读出的秒级浮点时间）。

## 合成场景与预期（fixtures/dual_point）

| 场景 | 内点 cp-lan | 外点 cp-wan | 映射事件 | 预期裁决 |
| --- | --- | --- | --- | --- |
| `main` 主会话（含 1 次重传） | `10.0.0.20:50000→203.0.113.10:80` | `198.51.100.20:49152→203.0.113.10:80` | `map-main-new`（替代 `map-main-old`） | proven / mapping_event，对齐 1.0，2 条重传关系（每点各一） |
| `continuation_old` 升级前接续 incarn.1 | `10.0.0.30:41000→203.0.113.20:80` | `198.51.100.30:55000→...` | `map-cont-old` | proven |
| `continuation_new` 升级后同五元组 incarn.2（新 ISN） | 同上内五元组 | `198.51.100.30:41000→...` | `map-cont-new`（替代旧映射） | proven；与 incarn.1 构成 1 条 same-tuple continuation，绝不合并为一条连接 |
| `negative_sequence_lookalike` 负对照 | `10.0.0.40:44000→203.0.113.30:80` | `198.51.100.40:44000→...`，序列/载荷完全相同 | 无（另有 `map-decoy-adjacent-port` 指向 44001，不得匹配） | rejected `no_mapping_proof`，两个 standalone 会话 |
| `unproven_missing_leg` | `10.0.0.50:52000→203.0.113.50:80` | 外点无对应报文 | `map-unproven-52000` | unproven `missing_endpoint_capture` |
| `unproven_incomplete_mapping` | `10.0.0.60:60000→203.0.113.60:80` | `198.51.100.60:60000→...` | `map-incomplete-60000`（端口为 null） | unproven `mapping_endpoint_incomplete` |
| `duplicate_collection` | `172.16.0.10:51000↔172.16.0.20:80` | 同一五元组同一报文 | 无 | proven / packet_identity，9 对重复报文 |

生成结果计数：`cp-lan` 67 个 TCP 帧、`cp-wan` 58 个；报告汇总为
4 个 proven 证据段、2 个 unproven 候选、2 个 standalone（负对照），
裁决 4 proven / 2 unproven / 1 rejected，关系台账 2 重传 + 9 重复采集 +
1 同五元组接续。

## 窗口策略参数（`WindowPolicy` / CLI）

| 参数 | 默认 | CLI | 含义 |
| --- | --- | --- | --- |
| `capture_skew` | 0.5 s | `--capture-skew` | 跨点同一报文的最大时间差 |
| `incarnation_idle_gap` | 5.0 s | `--incarnation-idle-gap` | 同五元组切分新 incarnation 的空闲阈值 |
| `session_max_span` | 600 s | `--session-max-span` | 一个合并证据段允许的最大时间跨度 |
| `leg_time_gap` | 2.0 s | `--leg-time-gap` | 两条相关腿时间区间允许的最大间隔 |
| `min_similarity_for_review` | 0.6 | `--min-similarity` | 触发相似性扫描记录的阈值（仅用于拒绝台账） |

映射窗口（`valid_from/valid_to`）是事件自带约束，优先级高于策略默认值。

## 接入真实采集

1. 用 `tcpdump` / 采集代理导出两个点的 libpcap（Ethernet 或 Linux SLL）。
2. 从网关升级前后的映射表/变更日志导出 `mapping_events.jsonl`，确保时间基准与 pcap 一致、端口完整。
3. 运行 `analyze --point 点名=路径 ...`；读取 `output/evidence_report.md` 审阅 proven/unproven/rejected，JSON 可直接入证据库。
4. 对 `unproven` 项补充缺失端点或映射后重跑；对 `rejected/no_mapping_proof` 项不得仅凭序列相似合并。

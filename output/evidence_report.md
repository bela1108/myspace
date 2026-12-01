# 双点会话合并证据报告

- 生成时间(UTC): `2026-12-01T17:46:13Z`
- 服务: `session_merge.evidence_service` v1.0.0 (dpkt 离线解析)
- 采集点 `cp-lan`: `fixtures/dual_point/cp_lan.pcap`
- 采集点 `cp-wan`: `fixtures/dual_point/cp_wan.pcap`

## 1. 结论概览

| 指标 | 数值 |
| --- | --- |
| 各点报文数 | cp-lan=67, cp-wan=58 |
| 观测五元组流 | 12 |
| 证据会话(已证/未证/单点) | 4 / 2 / 2 |
| 合并依据 | mapping_event=5, none=2, packet_identity=1 |
| 关联裁决(已证/未证/拒绝) | 4 / 2 / 1 |
| 重传关系 | 2 |
| 重复采集关系 | 9 |
| 同五元组接续 | 1 |

## 2. 映射事件(明确证据)

| 事件 | 类型 | 网关 | 映射前(内点) | 映射后(外点) | 有效窗口 | 替代 |
| --- | --- | --- | --- | --- | --- | --- |
| map-cont-old | create | gw-edge-01 | 10.0.0.30:41000 | 198.51.100.30:55000 | 1764600000.000..1764600120.0 | - |
| map-decoy-adjacent-port | create | gw-edge-01 | 10.0.0.40:44001 | 198.51.100.40:44001 | 1764600000.000..1764601000.0 | - |
| map-main-old | create | gw-edge-01 | 10.0.0.20:50000 | 198.51.100.20:33000 | 1764600000.000..1764600120.0 | - |
| map-cont-new | change | gw-edge-01 | 10.0.0.30:41000 | 198.51.100.30:41000 | 1764600120.000..1764601000.0 | map-cont-old |
| map-incomplete-60000 | create | gw-edge-01 | 10.0.0.60 | 198.51.100.60 | 1764600120.000..1764601000.0 | - |
| map-main-new | change | gw-edge-01 | 10.0.0.20:50000 | 198.51.100.20:49152 | 1764600120.000..1764601000.0 | map-main-old |
| map-unproven-52000 | create | gw-edge-01 | 10.0.0.50:52000 | 198.51.100.50:52000 | 1764600120.000..1764601000.0 | - |

## 3. 已合并证据段(proven)

### `ev-001` Mapping-proven session 10.0.0.30:41000 -> 203.0.113.20:80 (cp-lan + cp-wan)

- 合并依据: `mapping_event`; 映射事件: map-cont-old
- 依据: explicit mapping event map-cont-old (create) proves 10.0.0.30:41000 -> 198.51.100.30:55000
- 依据: mapping window [1764600000.0, 1764600120.0] covers both legs
- 依据: session window constraints (leg gap / max span) satisfied
- 依据: TCP sequence alignment score 1.0 is corroboration
- 序列对齐: 匹配 6 段 (A 6 / B 6), 得分 1.0, 序列空间一致=True

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 10.0.0.30:41000 | 203.0.113.20:80 | 9 | 1764600090.000..1764600090.041 | map-cont-old |
| cp-wan | 198.51.100.30:55000 | 203.0.113.20:80 | 9 | 1764600090.001..1764600090.042 | map-cont-old |

### `ev-002` Mapping-proven session 10.0.0.20:50000 -> 203.0.113.10:80 (cp-lan + cp-wan)

- 合并依据: `mapping_event`; 映射事件: map-main-new
- 依据: explicit mapping event map-main-new (change) proves 10.0.0.20:50000 -> 198.51.100.20:49152
- 依据: mapping window [1764600120.0, 1764601000.0] covers both legs
- 依据: session window constraints (leg gap / max span) satisfied
- 依据: TCP sequence alignment score 1.0 is corroboration
- 序列对齐: 匹配 8 段 (A 8 / B 8), 得分 1.0, 序列空间一致=True

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 10.0.0.20:50000 | 203.0.113.10:80 | 12 | 1764600150.000..1764600150.101 | map-main-new |
| cp-wan | 198.51.100.20:49152 | 203.0.113.10:80 | 12 | 1764600150.001..1764600150.102 | map-main-new |

### `ev-003` Mapping-proven session 10.0.0.30:41000 -> 203.0.113.20:80 (cp-lan + cp-wan)

- 合并依据: `mapping_event`; 映射事件: map-cont-new
- 依据: explicit mapping event map-cont-new (change) proves 10.0.0.30:41000 -> 198.51.100.30:41000
- 依据: mapping window [1764600120.0, 1764601000.0] covers both legs
- 依据: session window constraints (leg gap / max span) satisfied
- 依据: TCP sequence alignment score 1.0 is corroboration
- 序列对齐: 匹配 6 段 (A 6 / B 6), 得分 1.0, 序列空间一致=True

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 10.0.0.30:41000 | 203.0.113.20:80 | 9 | 1764600160.000..1764600160.041 | map-cont-new |
| cp-wan | 198.51.100.30:41000 | 203.0.113.20:80 | 9 | 1764600160.001..1764600160.042 | map-cont-new |

### `ev-008` Duplicate collection merged by identical packet identity

- 合并依据: `packet_identity`; 映射事件: -
- 依据: 9 packet(s) byte-identical across points within capture skew
- 依据: same observed five-tuple on both legs (no address translation)
- 重复报文对: 9 (逐字节一致)

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 172.16.0.10:51000 | 172.16.0.20:80 | 9 | 1764600320.000..1764600320.041 | - |
| cp-wan | 172.16.0.10:51000 | 172.16.0.20:80 | 9 | 1764600320.000..1764600320.041 | - |

## 4. 未证候选(unproven, 端点缺失留作未证)

### `ev-006` Unproven mapping candidate 10.0.0.50:52000 -> 203.0.113.50:80 (missing peer capture)

- mapping event map-unproven-52000 proves 10.0.0.50:52000 -> 198.51.100.50:52000
- no captured incarnation at the other point for 198.51.100.50:52000 -> 203.0.113.50:80
- endpoint/capture missing: merge left as UNPROVEN, not asserted
- 备注: expected peer endpoint 198.51.100.50:52000 on points ['cp-wan']

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 10.0.0.50:52000 | 203.0.113.50:80 | 9 | 1764600250.000..1764600250.041 | map-unproven-52000 |

### `ev-007` Unproven merge: mapping event lacks complete endpoint ports

- explicit mapping event exists but omits at least one endpoint port
- five-tuple-level translation cannot be proven from an IP-only mapping
- matching sequence behaviour is corroboration, not mapping proof

| 采集点 | 观测端点 | 对端 | 报文数 | 时间窗口 | 映射事件 |
| --- | --- | --- | --- | --- | --- |
| cp-lan | 10.0.0.60:60000 | 203.0.113.60:80 | 9 | 1764600280.000..1764600280.041 | - |
| cp-wan | 198.51.100.60:60000 | 203.0.113.60:80 | 9 | 1764600280.001..1764600280.042 | - |

## 5. 拒绝合并与负对照(rejected)

- `dec-0007` **no_mapping_proof**: cp-lan/10.0.0.40:44000 (`flow-cp-lan-10.0.0.40-44000-203.0.113.30-80#inc1`) vs cp-wan/198.51.100.40:44000 (`flow-cp-wan-198.51.100.40-44000-203.0.113.30-80#inc1`)
  - 序列相似性: ISN 相等=True, 精确序列/载荷匹配=3/3 vs 3, similarity=1.0
  - sequence similarity is corroboration only; it cannot prove a mapping

## 6. 关系台账

### 6.1 重传(retransmission)
| 关系 | 采集点 | 报文 | 序号 | 重传自 | 时间 |
| --- | --- | --- | --- | --- | --- |
| rel-retx-0001 | cp-lan | cp-lan:000013 | 100001 | cp-lan:000012 | 1764600150.05 |
| rel-retx-0002 | cp-wan | cp-wan:000013 | 100001 | cp-wan:000012 | 1764600150.0506 |

### 6.2 重复采集(duplicate_capture)
| 关系 | 点A报文 | 点B报文 | 时间差(s) | 五元组 |
| --- | --- | --- | --- | --- |
| rel-dup-0001 | cp-lan:000060 | cp-wan:000051 | 0.0004 | 172.16.0.10:51000 <-> 172.16.0.20:80 |
| rel-dup-0002 | cp-lan:000058 | cp-wan:000049 | 0.0004 | 172.16.0.10:51000 <-> 172.16.0.20:80 |
| rel-dup-0003 | cp-lan:000059 | cp-wan:000050 | 0.0004 | 172.16.0.20:80 <-> 172.16.0.10:51000 |
| rel-dup-0004 | cp-lan:000061 | cp-wan:000052 | 0.0004 | 172.16.0.10:51000 <-> 172.16.0.20:80 |
| rel-dup-0005 | cp-lan:000062 | cp-wan:000053 | 0.0004 | 172.16.0.20:80 <-> 172.16.0.10:51000 |
| rel-dup-0006 | cp-lan:000063 | cp-wan:000054 | 0.0004 | 172.16.0.10:51000 <-> 172.16.0.20:80 |
| rel-dup-0007 | cp-lan:000064 | cp-wan:000055 | 0.0004 | 172.16.0.20:80 <-> 172.16.0.10:51000 |
| rel-dup-0008 | cp-lan:000065 | cp-wan:000056 | 0.0004 | 172.16.0.20:80 <-> 172.16.0.10:51000 |
| rel-dup-0009 | cp-lan:000066 | cp-wan:000057 | 0.0004 | 172.16.0.10:51000 <-> 172.16.0.20:80 |

### 6.3 同五元组接续(same_five_tuple_continuation)
| 关系 | 采集点 | 观测五元组 | 前一 incarn. | 后一 incarn. | 间隔(s) | 拆分原因 | ISN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| rel-cont-0001 | cp-lan | TCP 10.0.0.30:41000 <-> 203.0.113.20:80 | flow-cp-lan-10.0.0.30-41000-203.0.113.20-80#inc1 | flow-cp-lan-10.0.0.30-41000-203.0.113.20-80#inc2 | 69.959 | new_syn | 300100 -> 700100 |

## 7. 单点独立会话(standalone)

| 证据ID | 采集点 | 端点 | 时间窗口 | 说明 |
| --- | --- | --- | --- | --- |
| ev-004 | cp-lan | 10.0.0.40:44000 -> 203.0.113.30:80 | 1764600200.000..1764600200.051 | no cross-point mapping proof or packet-identity duplicate |
| ev-005 | cp-wan | 198.51.100.40:44000 -> 203.0.113.30:80 | 1764600200.001..1764600200.052 | no cross-point mapping proof or packet-identity duplicate |

# compliance — 本地合规证据汇总

用 dpkt 对本地 pcap 做证据汇总：按采集点的职责声明与已登记时间窗，
给出上行/下行**可证明的字节下界**（捕获长度求和，永不超过线上字节数），
并为每个零值附上类型化说明，避免把覆盖缺口误读为双向静默。

## 概念

- **采集职责**：每个采集点声明负责的方向。只负责下行的点（如 edge-b）
  对上行只输出 `not_responsible`，绝不作证。
- **已登记时间窗**：窗口为半开区间 `[start, end)`，边界包只归属一个窗口。
- **覆盖段**：由报文时间戳按 `gap_tolerance_sec` 归并；缺口时段不属于
  本地证据覆盖范围。不涉用户网段的心跳包只证明探针存活，不计方向字节。

## 零值分型

| 类型 | 含义 |
| --- | --- |
| `not_responsible` | 采集点不承担该方向职责，零值无证据意义 |
| `no_coverage` | 窗口内无任何采集覆盖，零值不可解释为静默 |
| `partial_coverage` | 已覆盖段内静默，缺口时段状态未知 |
| `observed_silence` | 窗口全程覆盖且零字节，可证静默 |

## 窗口判定

- `activity_observed`：至少一个方向有字节下界 > 0。
- `bidirectional_silence_proven`：两个方向均被负责采集点全程覆盖且为零。
- `silence_not_provable`：其余情况——只有单向覆盖或覆盖有缺口的时段，
  永远不会被判定为双向静默。

## 用法

```sh
.venv/bin/python -m compliance.make_fixtures          # 生成演示 pcap + config
.venv/bin/python -m compliance.report compliance/fixtures/config.json
.venv/bin/python -m compliance.report compliance/fixtures/config.json --json
```

## 演示数据

两份正常 pcap，各自窗口缺一段：

- `edge-a.pcap`（上行+下行）：W1 缺 (T+18, T+40)；W2 仅心跳、缺 (T+78, T+100)；
  W3 全程心跳、无用户流量。
- `edge-b.pcap`（仅下行）：W1 缺 (T+25, T+45)；W2 整窗无数据；W3 全程心跳。

对应判定：W1 `activity_observed`，W2 `silence_not_provable`，
W3 `bidirectional_silence_proven`。

## 测试

```sh
.venv/bin/python -m pytest compliance/test_evidence.py -q
```


# 缺失证据判定：EVT/EVTX 空白导出件的定性框架

## 问题

同一通道两次导出均为空：一次确实没发生事件，另一次采集身份没权限看已发生
记录。**仅凭文件内零条目无法定性**——零条目是"无事件"、"无权限"、"通道不可
用"、"文件缺块"四种情形的共同表象，必须结合文件侧读取范围与离线采集回执
双侧证据才能判定。

## 证据来源

### 文件侧：EVT/EVTX 读取范围（`missing_evidence.py`）

- **记录数**：完整解析后实际可读记录条数。
- **EVTX 块完整性**：头部 `num_chunks` 声明块数 vs 文件实际完整块数
  （`(文件大小 - header_block_size) / 0x10000`），缺块即文件不完整。
- **EVT dirty 标志与记录号跨度**：`Flags & ELF_LOGFILE_HEADER_DIRTY` 及
  `CurrentRecordNumber - OldestRecordNumber` 与可读记录数是否相符。

### 回执侧：离线采集回执（`receipts/*.json`）

- `collector_identity` 与 `access`：采集身份是否持有读取权限、是否出现
  `ERROR_ACCESS_DENIED` 等拒绝错误。
- `channel_available`：采集时通道是否可用（如
  `ERROR_EVT_CHANNEL_NOT_FOUND`）。
- `window_coverage`：采集时间窗是否完整覆盖目标区间。
- `source_record_index`：原始采集记录索引，保留备查。

## 判定规则（顺序生效，仅用目标通道自身证据）

1. 通道不可用 → `CHANNEL_UNAVAILABLE`：空导出属采集失败。
2. 权限不全 → `INSUFFICIENT_PERMISSION`：已发生记录对采集身份不可见。
3. 时间窗覆盖不全 → `INCOMPLETE_COVERAGE`：窗口外事件无法排除。
4. 文件缺块 → `FILE_MISSING_CHUNKS`：零可读条目是缺块假象。
5. 以上均否且记录数为零 → `NO_EVENT_WITNESS`：可出具无事件见证。

**反背书原则**：判定只使用目标通道自身的回执与文件证据。相邻通道即使覆盖
完整，也不为目标通道的"无事件"结论背书——每个通道的见证资格独立成立。

## 四份空白材料的判定结果

四份材料均为同一 Security 通道的空白导出件，由不同采集回执驱动
（`results/determinations.json`）：

| 案例 | 回执要点 | 判定状态 | 无事件见证 |
| --- | --- | --- | --- |
| case-a | 权限完整、通道可用、窗口全覆盖、文件完整 | `NO_EVENT_WITNESS` | **可出具** |
| case-b | `svc-collector-std` 遭 `ERROR_ACCESS_DENIED(5)` | `INSUFFICIENT_PERMISSION` | 否，保留差异原因与索引 `B0207` |
| case-c | 通道 `ERROR_EVT_CHANNEL_NOT_FOUND(15007)` | `CHANNEL_UNAVAILABLE` | 否，保留差异原因与索引 `C0311` |
| case-d | 头部声明 1 块、实际 0 块（残块 1000 字节） | `FILE_MISSING_CHUNKS` | 否，保留差异原因与索引 `D0456` |

仅 case-a 能出具无事件见证；其余三份保留差异原因与原始采集记录索引，不得
以"文件为空"或"相邻通道完整"为由升级为无事件结论。

## 复现

    PYTHONPATH=. .venv/bin/python missing_evidence/missing_evidence.py

目录结构：

- `missing_evidence.py`：判定脚本（文件侧评估 + 回执侧判定）。
- `receipts/`：四份离线采集回执。
- `exports/`：四份空白导出件（case-d 为缺块 EVTX）。
- `results/determinations.json`：判定输出。

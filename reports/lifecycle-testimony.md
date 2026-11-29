# 离线生命周期证词核验：Sequence A：生命周期横跨暂停

## 输入（调用方确认）

- ETL 文件：`sequence-a-pause.etl`
- 时区：调用方输入必须带时区；报告统一换算为 UTC 显示。
- 会话：[2026-11-30T09:50:00.000Z, 2026-11-30T10:50:00.000Z)
- 提供者启用区间：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` [2026-11-30T10:00:00.000Z, 2026-11-30T10:50:00.000Z)（provider enabled）
- 会话暂停：[2026-11-30T10:20:00.000Z, 2026-11-30T10:30:00.000Z)（scheduled ETW pause）
- 记录间隙：无
- 正常生命周期配对：`A0-control`: start=4101, stop=4102；`A1-provider-off`: start=4101, stop=4102；`A2-spans-pause`: start=4101, stop=4102；`A3-control`: start=4101, stop=4102

## dissect.etl 读出的记录

| # | 时间 (UTC) | Provider | Event ID | Opcode | ActivityId | Buffer/Record |
|---|---|---|---|---|---|---|
| 1 | 2026-11-30T10:02:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4101 | 1 | `aaaaaaaa-0000-0000-0000-000000000001` | B0.R1 |
| 2 | 2026-11-30T10:08:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `aaaaaaaa-0000-0000-0000-000000000001` | B0.R2 |
| 3 | 2026-11-30T10:15:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `aaaaaaaa-0000-0000-0000-000000000002` | B0.R3 |
| 4 | 2026-11-30T10:38:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `aaaaaaaa-0000-0000-0000-000000000003` | B0.R4 |
| 5 | 2026-11-30T10:42:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4101 | 1 | `aaaaaaaa-0000-0000-0000-000000000004` | B0.R5 |
| 6 | 2026-11-30T10:48:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `aaaaaaaa-0000-0000-0000-000000000004` | B0.R6 |

说明：buffer 0 的首条 `SystemHeader` 是 logfile header，不参与生命周期配对；它只用于提供文件时间基准。

### Buffer loss / 记录间隙来源

- 未发现带 `EVENTS_LOST` / `BUFFER_LOST` 标志的 buffer。
- logfile header 计数器：EventsLost=0, BufferLost=0

> 单纯的记录时间间隔不被当作记录间隙；只有调用方声明或 ETW buffer loss 标志才能缩小可见覆盖。

## 覆盖判定

- `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` 可见区间：[2026-11-30T10:00:00.000Z, 2026-11-30T10:20:00.000Z), [2026-11-30T10:30:00.000Z, 2026-11-30T10:50:00.000Z)
- `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` 未启用盲区：[2026-11-30T09:50:00.000Z, 2026-11-30T10:00:00.000Z)
- 暂停盲区：[2026-11-30T10:20:00.000Z, 2026-11-30T10:30:00.000Z)（scheduled ETW pause）

判定规则：只有候选时间**全部**落在“会话内 + provider 已启用 + 非暂停 + 非记录间隙”时，缺失才记为 `missing_confirmed`；否则按盲区独立说明，不把不可见当作漏采。

## 生命周期对比

| 生命周期 | start/stop 编号 | 观测 start | 观测 stop | 判定 | 责任 |
|---|---|---|---|---|---|
| `A0-control` | 4101/4102 | B0.R1 @ 2026-11-30T10:02:00.000Z | B0.R2 @ 2026-11-30T10:08:00.000Z | `paired` | - |
| `A1-provider-off` | 4101/4102 | **未观测到** | B0.R3 @ 2026-11-30T10:15:00.000Z | `blind_provider_off` | service |
| `A2-spans-pause` | 4101/4102 | **未观测到** | B0.R4 @ 2026-11-30T10:38:00.000Z | `blind_paused` | service |
| `A3-control` | 4101/4102 | B0.R5 @ 2026-11-30T10:42:00.000Z | B0.R6 @ 2026-11-30T10:48:00.000Z | `paired` | - |

### `A0-control`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`aaaaaaaa-0000-0000-0000-000000000001`
- 服务方口述时间：start=2026-11-30T10:02:00.000Z, stop=2026-11-30T10:08:00.000Z
- ETL 观测：start=B0.R1 @ 2026-11-30T10:02:00.000Z；stop=B0.R2 @ 2026-11-30T10:08:00.000Z
- 判定：`paired`，start/stop 均出现，无需补录。

### `A1-provider-off`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`aaaaaaaa-0000-0000-0000-000000000002`
- 服务方口述时间：start=2026-11-30T09:55:00.000Z, stop=2026-11-30T10:15:00.000Z
- ETL 观测：start=**未观测到**；stop=B0.R3 @ 2026-11-30T10:15:00.000Z
- 未观测到（盲区，不判缺失）：start event id=4101，判定 `blind_provider_off`
- 候选区间：@2026-11-30T09:55:00.000Z
- 盲区：provider_disabled @2026-11-30T09:55:00.000Z（provider 6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11 was not enabled in a caller-confirmed window）
- 责任：service
- 动作：provider 在该时刻未启用，ETW 不应产生该事件，请服务方从自身日志补录；目标：start event id=4101（ActivityId=aaaaaaaa-0000-0000-0000-000000000002）。

### `A2-spans-pause`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`aaaaaaaa-0000-0000-0000-000000000003`
- 服务方口述时间：start=2026-11-30T10:25:00.000Z, stop=2026-11-30T10:38:00.000Z
- ETL 观测：start=**未观测到**；stop=B0.R4 @ 2026-11-30T10:38:00.000Z
- 未观测到（盲区，不判缺失）：start event id=4101，判定 `blind_paused`
- 候选区间：@2026-11-30T10:25:00.000Z
- 盲区：session_paused @2026-11-30T10:25:00.000Z（scheduled ETW pause）
- 责任：service
- 动作：会话暂停期间 ETW 不应有记录，请服务方从自身日志补录，采集方无源可补；目标：start event id=4101（ActivityId=aaaaaaaa-0000-0000-0000-000000000003）。

### `A3-control`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`aaaaaaaa-0000-0000-0000-000000000004`
- 服务方口述时间：start=2026-11-30T10:42:00.000Z, stop=2026-11-30T10:48:00.000Z
- ETL 观测：start=B0.R5 @ 2026-11-30T10:42:00.000Z；stop=B0.R6 @ 2026-11-30T10:48:00.000Z
- 判定：`paired`，start/stop 均出现，无需补录。

## 应找谁补哪条记录

### 服务方补录

- `A1-provider-off` 的 **start** event id=4101，ActivityId=`aaaaaaaa-0000-0000-0000-000000000002`，期望时间=2026-11-30T09:55:00.000Z；原因：blind_provider_off。
- `A2-spans-pause` 的 **start** event id=4101，ActivityId=`aaaaaaaa-0000-0000-0000-000000000003`，期望时间=2026-11-30T10:25:00.000Z；原因：blind_paused。

### 采集方补录/解释

- 无。

## 结论

- 覆盖可证的缺失：0 条；只能找采集方。
- 落在盲区的未观测记录：2 条；按暂停/间隙/provider 未启用分别找服务方或采集方，不能合并归因。


---

# 离线生命周期证词核验：Sequence B：完整落在启用期

## 输入（调用方确认）

- ETL 文件：`sequence-b-covered.etl`
- 时区：调用方输入必须带时区；报告统一换算为 UTC 显示。
- 会话：[2026-11-30T10:50:00.000Z, 2026-11-30T12:00:00.000Z)
- 提供者启用区间：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` [2026-11-30T10:50:00.000Z, 2026-11-30T12:00:00.000Z)（provider enabled）
- 会话暂停：无
- 记录间隙：[2026-11-30T11:10:00.000Z, 2026-11-30T11:22:00.000Z)（ETW buffer 1 declares EVENTS_LOST; buffer-loss）
- 正常生命周期配对：`B0-control`: start=4101, stop=4102；`B1-fully-covered`: start=4101, stop=4102；`B2-buffer-loss`: start=4101, stop=4102；`B3-control`: start=4101, stop=4102

## dissect.etl 读出的记录

| # | 时间 (UTC) | Provider | Event ID | Opcode | ActivityId | Buffer/Record |
|---|---|---|---|---|---|---|
| 1 | 2026-11-30T10:54:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4101 | 1 | `bbbbbbbb-0000-0000-0000-000000000001` | B0.R1 |
| 2 | 2026-11-30T11:00:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `bbbbbbbb-0000-0000-0000-000000000001` | B0.R2 |
| 3 | 2026-11-30T11:10:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `bbbbbbbb-0000-0000-0000-000000000002` | B0.R3 |
| 4 | 2026-11-30T11:22:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `bbbbbbbb-0000-0000-0000-000000000003` | B1.R0 |
| 5 | 2026-11-30T11:30:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4101 | 1 | `bbbbbbbb-0000-0000-0000-000000000004` | B1.R1 |
| 6 | 2026-11-30T11:36:00.000Z | `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` | 4102 | 2 | `bbbbbbbb-0000-0000-0000-000000000004` | B1.R2 |

说明：buffer 0 的首条 `SystemHeader` 是 logfile header，不参与生命周期配对；它只用于提供文件时间基准。

### Buffer loss / 记录间隙来源

- buffer 1: EVENTS_LOST，推导间隙 [2026-11-30T11:10:00.000Z, 2026-11-30T11:22:00.000Z)
- logfile header 计数器：EventsLost=0, BufferLost=0

> 单纯的记录时间间隔不被当作记录间隙；只有调用方声明或 ETW buffer loss 标志才能缩小可见覆盖。

## 覆盖判定

- `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` 可见区间：[2026-11-30T10:50:00.000Z, 2026-11-30T11:10:00.000Z), [2026-11-30T11:22:00.000Z, 2026-11-30T12:00:00.000Z)
- `6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11` 未启用盲区：-（空）
- 记录间隙盲区：[2026-11-30T11:10:00.000Z, 2026-11-30T11:22:00.000Z)（ETW buffer 1 declares EVENTS_LOST; buffer-loss）

判定规则：只有候选时间**全部**落在“会话内 + provider 已启用 + 非暂停 + 非记录间隙”时，缺失才记为 `missing_confirmed`；否则按盲区独立说明，不把不可见当作漏采。

## 生命周期对比

| 生命周期 | start/stop 编号 | 观测 start | 观测 stop | 判定 | 责任 |
|---|---|---|---|---|---|
| `B0-control` | 4101/4102 | B0.R1 @ 2026-11-30T10:54:00.000Z | B0.R2 @ 2026-11-30T11:00:00.000Z | `paired` | - |
| `B1-fully-covered` | 4101/4102 | **未观测到** | B0.R3 @ 2026-11-30T11:10:00.000Z | `missing_confirmed` | collection |
| `B2-buffer-loss` | 4101/4102 | **未观测到** | B1.R0 @ 2026-11-30T11:22:00.000Z | `blind_record_gap` | collection |
| `B3-control` | 4101/4102 | B1.R1 @ 2026-11-30T11:30:00.000Z | B1.R2 @ 2026-11-30T11:36:00.000Z | `paired` | - |

### `B0-control`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`bbbbbbbb-0000-0000-0000-000000000001`
- 服务方口述时间：start=2026-11-30T10:54:00.000Z, stop=2026-11-30T11:00:00.000Z
- ETL 观测：start=B0.R1 @ 2026-11-30T10:54:00.000Z；stop=B0.R2 @ 2026-11-30T11:00:00.000Z
- 判定：`paired`，start/stop 均出现，无需补录。

### `B1-fully-covered`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`bbbbbbbb-0000-0000-0000-000000000002`
- 服务方口述时间：start=2026-11-30T11:02:00.000Z, stop=2026-11-30T11:10:00.000Z
- ETL 观测：start=**未观测到**；stop=B0.R3 @ 2026-11-30T11:10:00.000Z
- 缺失（覆盖可证）：start event id=4101
- 候选区间：@2026-11-30T11:02:00.000Z
- 责任：collection
- 动作：候选区间全部可见：请采集方从 buffer/上游 ETW 会话找回 start 记录 event id=4101（ActivityId=bbbbbbbb-0000-0000-0000-000000000002）。这是覆盖可证的漏采结论。

### `B2-buffer-loss`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`bbbbbbbb-0000-0000-0000-000000000003`
- 服务方口述时间：start=2026-11-30T11:14:00.000Z, stop=2026-11-30T11:22:00.000Z
- ETL 观测：start=**未观测到**；stop=B1.R0 @ 2026-11-30T11:22:00.000Z
- 未观测到（盲区，不判缺失）：start event id=4101，判定 `blind_record_gap`
- 候选区间：@2026-11-30T11:14:00.000Z
- 盲区：record_gap @2026-11-30T11:14:00.000Z（ETW buffer 1 declares EVENTS_LOST (source: buffer-loss)）
- 责任：collection
- 动作：记录间隙只能由采集方解释/找回，补齐前不能把未观测记录归因于服务方；目标：start event id=4101（ActivityId=bbbbbbbb-0000-0000-0000-000000000003）。

### `B3-control`

- Provider：`6f1c6f5e-2f4e-4f7a-9b2e-0f3a8c5d7e11`；ActivityId：`bbbbbbbb-0000-0000-0000-000000000004`
- 服务方口述时间：start=2026-11-30T11:30:00.000Z, stop=2026-11-30T11:36:00.000Z
- ETL 观测：start=B1.R1 @ 2026-11-30T11:30:00.000Z；stop=B1.R2 @ 2026-11-30T11:36:00.000Z
- 判定：`paired`，start/stop 均出现，无需补录。

## 应找谁补哪条记录

### 服务方补录

- 无。

### 采集方补录/解释

- `B1-fully-covered` 的 **start** event id=4101，ActivityId=`bbbbbbbb-0000-0000-0000-000000000002`，期望时间=2026-11-30T11:02:00.000Z；覆盖可证，只能找采集方找回。
- `B2-buffer-loss` 的 **start** event id=4101，ActivityId=`bbbbbbbb-0000-0000-0000-000000000003`，期望时间=2026-11-30T11:14:00.000Z；记录间隙，只能找采集方解释/找回。

## 结论

- 覆盖可证的缺失：1 条；只能找采集方。
- 落在盲区的未观测记录：1 条；按暂停/间隙/provider 未启用分别找服务方或采集方，不能合并归因。


---

# 两序列对比

> 证据来源：`sequence-a-pause.etl` / `sequence-b-covered.etl` 均由 `dissect.etl` 解析；它们是按题目条件构造的可复现 fixture，不包含真实客户数据。
> 重新生成：`python -m tools.lifecycle_testimony_demo`（默认写入 `reports/`）。

| 序列 | 生命周期 | 症状 | 覆盖证据 | 判定 | 责任 |
|---|---|---|---|---|---|
| Sequence A | `A1-provider-off` | start 未观测到 | 盲区：provider_disabled | `blind_provider_off` | service |
| Sequence A | `A2-spans-pause` | start 未观测到 | 盲区：session_paused | `blind_paused` | service |
| Sequence B | `B1-fully-covered` | start 未观测到 | 候选时间全部可见（会话内 + provider 启用 + 无暂停/间隙） | `missing_confirmed` | collection |
| Sequence B | `B2-buffer-loss` | start 未观测到 | 盲区：record_gap | `blind_record_gap` | collection |

## 对比结论

- **A2-spans-pause** 与 **B1-fully-covered** 表面症状相同：都只有 stop 记录、start 未观测到。
- 对照生命周期 A0/A3/B0/B3 都成对出现，说明正常路径下 start/stop 都能被采集；因此 B1 不是“该类事件天然只有 stop”的问题。
- A2 的 start 落在确认的会话暂停内，ETW 本来就不应有该记录；这不能作为采集方漏采证据，只能找服务方从自身日志补 start。
- B1 的 start 候选时间完全落在会话内、provider 启用期内，且不在暂停/记录间隙中；这是覆盖可证的缺失，只能找采集方从 buffer/上游 ETW 会话找回。
- B2 的 start 落在 `EVENTS_LOST` 推导出的 buffer 间隙内；只能找采集方解释/找回 ETL 记录，在间隙补齐前不能把未观测记录归因于服务方。
- A1 的 start 落在 provider 未启用区间；只能找服务方补录，采集方当时不可见。

## 对双方声明的核验

- 运维“服务正常”与 B1 不矛盾：如果服务确实产生了 start，那么覆盖可证时它本应出现在 ETL 中；缺失指向采集侧，而不是服务未启动。
- 采集组“采集正常”被 B1 反驳：同一条会话、同一个 provider、完整启用期内，stop 在而 start 不在，且没有暂停/间隙可解释。
- A1/A2 不构成对采集组的反驳：它们分别落在 provider 未启用和会话暂停的盲区；服务方自己的生命周期日志才是可补来源。


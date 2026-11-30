# LNK 证物血缘分析报告

## 1. 范围与方法

本报告仅解析工作区内的 LNK 字节和已生成的 JSON，不打开、探测或访问任何 LNK 中显示的本地路径、UNC 网络路径或映射盘符。

判定时把以下字段分开使用：

- 路径字段只说明 LNK 记录过的解析位置，不能单独证明同一对象迁移。
- 卷字段使用采集人可核对的 `drive_serial_number`、`volume_label` 和 `drive_type`，用于排除不同卷上的重名对象。
- Tracker 字段使用 `birth_droid_file_identifier`、`droid_file_identifier`、`birth_droid_volume_identifier`、`droid_volume_identifier` 和 `machine_identifier`。
- 观察时段使用 LNK 头中的目标 `creation_time`、`modified_time`、`accessed_time`；这些时间不替代采集时间，只用于检验候选是否落在同一观察时间关系内。
- 同一 LNK 同时设置 LinkInfo flags `0x1` 和 `0x2` 时，原始字节中可同时存在本地块和 CommonNetworkRelativeLink 块；当前项目的 `InfoFactory` 优先实例化 `Local`，所以报告中的网络块字段按原始偏移另行读取。

## 2. 采集约束下的候选

### 2.1 同时含本地块和网络块的 LNK

| 证物 | 采集人确认的卷 | 本地基础路径 | 网络共享 | 观察时段（UTC） | Tracker 关系 |
|---|---|---|---|---|---|
| `decoding_error3` | `DRIVE_FIXED`；序列号 `0xe60d92cf`；卷标 `Windows` | `C:\Users\` | `\\DESKTOP-9AI08QD\Users` | 创建 `2020-09-02T16:27:18Z`；修改 `2020-09-02T16:27:24Z`；访问 `2020-09-03T14:59:20Z` | birth/current 的 volume ID 与 file ID 均相同；机器 `desktop-9ai08qd` |
| `decoding_error4` | `DRIVE_FIXED`；序列号 `0x30bc8771`；卷标为空 | `C:\Users\` | `\\WORK\Users` | 创建、修改、访问均为 `2021-01-20T23:53:23Z` | birth/current 的 volume ID 与 file ID 均相同；机器 `work` |
| `sample16` | `DRIVE_FIXED`；序列号 `0x92bda1da`；卷标 `OS` | `C:\Users\` | `\\ASUS\Users` | 创建 `2014-10-27T04:05:06Z`；修改/访问 `2021-04-23T15:09:08Z` | birth/current 的 volume ID 与 file ID 均相同；机器 `asus` |
| `sample17` | `DRIVE_FIXED`；序列号 `0x92bda1da`；卷标 `OS` | `C:\Users\` | `\\ASUS\Users` | 创建 `2014-10-27T04:05:06Z`；访问 `2021-02-05T23:26:03Z`；修改 `2021-04-17T08:21:08Z` | birth/current 的 volume ID 与 file ID 均相同；机器 `asus` |

这四个证物都满足“先可解析本地路径，同时保留网络相对路径”的结构，但它们的双路径是同一 LinkInfo 内的两种解析位置，不等于已经证明发生了跨卷移动。

### 2.2 可追到同一次迁移

| 候选 | 证物 | 可证事实 | 结论 |
|---|---|---|---|
| N-1 | `network_info` | 仅含网络 LinkInfo；`net_name=\\10.0.0.150\LMmetal`、`device_name=Z:`；file ID 在 birth/current 中均为 `00000024-0000-0000-6A6D-060000000000`；volume ID 从 `4D67303E-2DA7-16FB-F8AC-285508486733` 变为 `4D67303F-2DA7-16FB-F8AC-285508486733` | 可在该 LNK 内追到同一文件对象的一次卷位置迁移；观察时段为创建 `2018-11-23T11:31:09Z`、修改 `2017-10-05T10:29:28Z`、访问 `2020-08-24T07:45:46Z` |

该候选的最小迁移字段集合是：`birth_droid_file_identifier = droid_file_identifier`，且 `birth_droid_volume_identifier != droid_volume_identifier`。网络路径用于描述迁移后位置，不能替代 Tracker 身份匹配。

### 2.3 只有重名或同路径前缀，不能合并为同一血缘

| 候选组 | 证物 | 重合点 | 排除合并的关键字段 | 分类 |
|---|---|---|---|---|
| L-1 | `sample`、`extra_data` | LNK 字节、路径、卷、Tracker、时间完全一致 | 无冲突；这是重复采集/重复解析的同一 LNK，不是两个迁移节点 | 同一证物副本 |
| L-2 | `sample2`、`sample4`、`sample`/`extra_data` | 目标名均为 `.minecraft`，本地路径形态相似 | 卷序列号分别为 `0x26a45a57`、`0xe68b5f22`、`0x9e31fc72`；birth/current file ID 三组均不同；机器分别为 `desktop-1dic5tp`、`desktop-d6sjcfs`、`desktop-eie2fiq` | 只有重名 |
| L-3 | `sample8`、`sample9`、`sample11`、`sample12`、`sample14`、`sample15` | 目标名均为 `AnonymusBrowser.exe`，路径均为 `C:\AnonymusBrowser-v2.0\AnonymusBrowser.exe` | 六个证物的 birth/current file ID 同为 `06CC9568-BF32-11EA-ABA1-008CFAAD700E`、卷 ID 同为 `2EBF7902-EDAA-43D6-A855-1512E2BABFF2`、卷序列号同为 `0xd215cbdb`，但 LNK 字节哈希不同且时间字段一致；没有不同卷 ID 或不同位置阶段 | 同一对象的多个 LNK 副本，不构成迁移链 |
| L-4 | `sample16`、`sample17` | 卷序列号 `0x92bda1da`、卷标 `OS`、网络共享 `\\ASUS\Users`、birth/current volume ID `84E595E4-E5B8-42F0-8024-0141D9095AD1` 相同 | file ID 分别为 `6235E142-8347-11EA-8477-54A05039FE79` 与 `40FB763A-5D8E-11E4-8262-54271EA34E74`；路径后缀分别为 `...\Windows\Recent` 与 `Asus-PC\Downloads` | 同卷同共享中的不同对象，只有共同容器/前缀 |
| L-5 | `decoding_error3`、`decoding_error4` | 本地基础路径均为 `C:\Users\`，均含网络块 | 卷序列号 `0xe60d92cf` 与 `0x30bc8771` 不同；网络共享 `\\DESKTOP-9AI08QD\Users` 与 `\\WORK\Users` 不同；file ID、volume ID、机器 ID 全不同；观察日期分别在 2020-09 与 2021-01 | 只有路径前缀重名 |
| L-6 | `decoding_error2`、`sample13`、`console_properties_block` 等 `cmd.exe`/`powershell.exe` 样本 | 系统程序名或 `System32` 名称相似 | 卷序列号、Tracker file ID、机器 ID 均不同 | 只有程序重名 |

### 2.4 尚不能连接

| 候选 | 证物 | 不能连接的原因 |
|---|---|---|
| U-1 | `network_info` 对全部本地 LNK | `network_info` 的 file ID 为 `00000024-0000-0000-6A6D-060000000000`，本地 LNK 中没有相同 file ID；其 birth/current volume ID 前缀为 `4D67303E/4D67303F`，也没有本地卷记录相同 Tracker volume ID |
| U-2 | `sample16` 与 `sample17` 之间 | 卷和共享相同，但 file ID 不同；缺少能够把两个不同文件对象连接为同一迁移前后节点的 Tracker 证据 |
| U-3 | 四个双 LinkInfo LNK 与其他同名 LNK 之间 | 双 LinkInfo LNK 的 birth/current Tracker 均未发生 volume ID 变化；其他同名 LNK 又具有不同卷序列号或不同 file ID，无法建立前后节点关系 |
| U-4 | 缺失 Tracker 或 Tracker volume ID 为全零的样本 | 无法用对象身份字段连接；路径名、扩展名或目录名不能单独作为迁移依据 |

## 3. 使两个候选互斥的最少字段

下表给出足以排除血缘合并的最少字段。若第一字段已经不同，即不必再引用后续字段；列出多个字段是为了适应某一字段缺失的证物。

| 候选对/组 | 最少互斥字段 | 取值冲突 |
|---|---|---|
| `sample16` vs `sample17` | `birth_droid_file_identifier`（等价于当前 `droid_file_identifier`） | `6235E142-8347-11EA-8477-54A05039FE79` ≠ `40FB763A-5D8E-11E4-8262-54271EA34E74` |
| `decoding_error3` vs `decoding_error4` | `drive_serial_number` | `0xe60d92cf` ≠ `0x30bc8771` |
| `.minecraft` 三个血缘之间 | `drive_serial_number` | `0x9e31fc72` ≠ `0x26a45a57` ≠ `0xe68b5f22` |
| `network_info` vs 任一本地 LNK | `birth_droid_file_identifier` 或 `droid_file_identifier` | `00000024-0000-0000-6A6D-060000000000` 与所有本地候选 file ID 均不同 |
| 同卷但跨机器候选 | `machine_identifier` | 如 `desktop-9ai08qd` ≠ `work` ≠ `asus`；该字段可在卷序列号缺失时作为辅助排除，但优先级低于 file ID |
| 疑似同一对象但需判断是否迁移 | `birth_droid_volume_identifier` + `droid_volume_identifier`，并配合相同 file ID | file ID 相同而两个 volume ID 不同才支持迁移；两个 volume ID 相同只支持同一卷内位置记录，不支持跨卷迁移 |
| 路径名相同但 Tracker 完整的候选 | `birth_droid_file_identifier` | file ID 不同即可排除同一文件对象；无需再比较文件名 |
| Tracker 缺失或全零的候选 | `drive_serial_number` + 完整路径后缀/目标名 + 观察时段 | 这些字段只能做弱排除或并列展示，不能断言同一血缘；应归入“尚不能连接” |

## 4. 结论

- 能明确追到同一次迁移的现有证物只有 `network_info`：同一 file ID 对应两个不同的 Tracker volume ID。
- 四个同时含本地和网络 LinkInfo 的 LNK 没有在 Tracker 中显示 volume ID 变化；它们证明同一证物保存了本地与网络解析信息，不单独证明跨卷迁移。
- `sample16` 与 `sample17` 共享确认卷和网络共享，但 file ID 不同，是同卷中的不同对象，不能连接成一条迁移链。
- `.minecraft`、`AnonymusBrowser.exe`、`cmd.exe` 等名称相似的候选，多数可由卷序列号或 Tracker file ID 直接排除；同名不是血缘同一性的充分证据。
- 当前库在双 LinkInfo flags 下只输出 `Local` 分支；报告中的网络共享字段来自原始 LinkInfo 偏移解码，未依赖访问网络目标。

# LNK 线索级分析报告

## 结论摘要

本报告只使用 LNK 的 **头部、目标解析信息和终端/控制台元数据** 做线索级判断，不把“文件存在”或“字段相同”误写成“目标被使用”。

| 目标 | 夹具 | 目标指向 | 证据性质 | 线索级结论 |
|---|---|---|---|---|
| A | `analysis/fixtures/colleague_reference.lnk` | `\\10.0.0.150\LMmetal` 共享盘上的 `ETN-lift programme 2017.pdf` | 目标字符串 + 网络位置 + 目标时间快照 | **同事共享资料被引用的候选**；能证明链接指向该资料，不能单独证明该资料由此链接打开过 |
| B | `analysis/fixtures/display_preset.lnk` | `C:\Windows\System32\GettingStarted.exe`，参数为 `control.exe /name Microsoft.Display` | 系统路径 + OOBE 资源串 + 系统镜像时间/机器名 | **随系统带来的显示预设**；能证明其系统来源，不能证明用户点击过或未点击过 |

两个夹具都带有**逐字节相同**的 `CONSOLE_PROPERTIES_BLOCK`（204 字节，SHA-256 `12bac784be52ee5675a724b30b989df9f84402f4b1540cb6aee8a54ee35a5866`）。

> **明确回答“哪一个信息只是客观字段、无法推断使用”：** 是 `CONSOLE_PROPERTIES_BLOCK`。它记录的是控制台窗口的显示/编辑配置（窗口大小、缓冲区、字体、颜色、历史缓冲等），不是使用计数、访问日志或用户身份。两个目标上的该块完全相同，因此它对“同事资料 vs 系统显示预设”的区分力为 **0**。

另外，头部的 `file_size` 也是纯客观字段；头部的 `accessed_time` 是**目标文件**的访问时间快照，不是该 LNK 被打开的次数。它们都不能单独推断“使用”。

## 样本与夹具来源

仓库中没有单独的两份 LNK 文件，因此用现有语料构造了一个**受控小夹具**：

| 项目 | 来源 | 处理 |
|---|---|---|
| A：同事资料 | `tests/samples/network_info`（base64 解码后 2,539 字节） | 在 4 字节 terminal block 前插入 204 字节控制台块 |
| B：显示预设 | `tests/raw/5afe4de1b92fc382.customDestinations-ms` 中第 9 个 LNK（索引 8，原始 1,897 字节） | 在 4 字节 terminal block 前插入同一控制台块 |
| 控制台块 | `tests/samples/console_properties_block` 偏移 1,731 处 | 原样复制，未改任何字段 |

插入只改变“终端元数据”这一项；除控制台块外，两个夹具的其余字节与各自来源一致。这个夹具的目的，是**把终端设置固定为同一个正常配置**，观察头部和目标证据还能否区分两个目标。它不代表原始语料真的带有这段控制台配置。

### 夹具清单

| 夹具 | 大小 | SHA-256 | 控制台块偏移 | terminal block 偏移 |
|---|---:|---|---:|---:|
| `colleague_reference.lnk` | 2,743 B | `ccc6dc31dea609ee044e0c0eb31cb4852ab1f5b01b56c976028335ba12c7d8a8` | 2,535 | 2,739 |
| `display_preset.lnk` | 2,101 B | `d94c675b90b49f2e864383cb75ec91b29260eb49f7b42d04955bb12112e64d3c` | 1,893 | 2,097 |

来源哈希：

- A 来源 `network_info`：`7a3db8e134f5fd8a9a06e57ed7cd0f2e9f0bd7c2cd14f5b8054297ea1a9e4c08`
- B 来源第 9 个 LNK：`23c5ad19380e1536017152ba690ad7505d1d7b0bef7716e5fdc0e25a2fa1124b`

可复核产物：

- 二进制夹具：`analysis/fixtures/`
- 解析 JSON：`analysis/out/colleague_reference.json`、`analysis/out/display_preset.json`
- 人类可读输出：`analysis/out/colleague_reference.txt`、`analysis/out/display_preset.txt`
- 机器可读证据摘要：`analysis/evidence.json`

## 逐目标证据

### A：同事共享资料（`colleague_reference.lnk`）

#### 目标字段

- `link_info.location`：`Network`
- `net_name`：`\\10.0.0.150\LMmetal`
- `device_name`：`Z:`
- `common_path_suffix`：
  `A - LM METAL LIFT\01.OBCHOD - BROŽURY - Prodejní a technické informace o produktech\ETN\ETN-Katalog-ENG\Katalog ETN 10_2017\Lift-programme\ETN-lift programme 2017.pdf`
- `working_directory`：
  `Z:\A - LM METAL LIFT\01.OBCHOD - BROŽURY - Prodejní a technické informace o produktech\ETN\ETN-Katalog-ENG\Katalog ETN 10_2017\Lift-programme`
- TargetIDList 中的文件项：`EWYM7F~E.PDF`，大小 `21,895,266`，修改时间 `2017-10-05 10:29:28`
- `METADATA_PROPERTIES_BLOCK` 中的可读文件名：`ETN-lift programme 2017.pdf`；类型：`Adobe Acrobat Document`

#### 头部字段

| 字段 | 值 |
|---|---|
| `creation_time` | `2018-11-23 11:31:09.534439+00:00` |
| `accessed_time` | `2020-08-24 07:45:46.320528+00:00` |
| `modified_time` | `2017-10-05 10:29:28+00:00` |
| `file_size` | `21,895,266` |
| `file_flags` | `FILE_ATTRIBUTE_ARCHIVE` |
| `icon_index` | `0` |

#### 时间关系

目标文件修改时间 `2017-10-05` 早于链接头部的创建时间 `2018-11-23`；头部访问时间 `2020-08-24` 又晚于创建时间。这个顺序与“先有资料、后建链接、之后再访问目标”相容，是一条**弱时间线索**。

#### 证据性质

| 证据 | 读数 | 性质 | 能说明 | 不能说明 |
|---|---|---|---|---|
| 目标字符串/LinkInfo | 网络共享盘上的具体 PDF 路径 | 引用/指向 | 链接被创建为指向这份共享资料 | 资料由此链接被打开、由谁打开 |
| TargetIDList | 卷 `Z:`、PDF 文件项、大小 21,895,266 | 目标身份快照 | 目标身份与大小 | 使用行为 |
| `creation_time` | 2018-11-23 | 目标创建时间快照 | 链接创建时的目标状态 | LNK 被使用 |
| `modified_time` | 2017-10-05 | 目标写时间快照 | 资料最后修改时间 | 读取/访问 |
| `accessed_time` | 2020-08-24 | 目标访问时间快照 | 目标可能在此后访问过 | 由本链接访问、访问次数 |
| `file_size` | 21,895,266 | 客观属性 | 目标大小 | 使用行为 |
| `CONSOLE_PROPERTIES_BLOCK` | 与 B 完全相同 | 客观配置 | 保存时的终端外观设置 | 使用、用户、目标 |
| Tracker `machine_identifier` | 空字符串 | 环境线索 | 该块未提供机器名 | 归属机器或用户 |

#### A 的结论

A 是这组夹具中**唯一符合“同事共享资料被引用”的候选**：目标字段直接落到一个具体的共享 PDF，而不是系统程序或资源串；头部访问时间也提供了弱的时间相关性。

但“被引用”与“被执行/被打开”必须分开：现有字段只能证明链接**指向**这份资料，并给出目标时间快照，不能证明该 PDF 是通过这个 LNK 打开的，也不能给出打开次数。

### B：系统显示预设（`display_preset.lnk`）

#### 目标字段

- `link_info.location`：`Local`
- `local_base_path`：`C:\Windows\System32\GettingStarted.exe`
- 卷信息：固定磁盘，序列号 `0xd4675185`，卷标为空
- TargetIDList：`My Computer` → `C:\` → `Windows` → `System32` → `GettingStarted.exe`，文件大小 `10,240`，修改时间 `2009-07-14 01:14:22`
- `command_line_arguments`：
  `{DE3895CB-077B-4C38-B6E3-F3DE1E0D84FC} %systemroot%\system32\control.exe /name Microsoft.Display`
- `description`：`@%systemroot%\system32\oobefldr.dll,-1262`
- `icon_location`：`%systemroot%\system32\display.dll`
- `ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK`：`%SystemRoot%\system32\GettingStarted.exe`

#### 头部字段

| 字段 | 值 |
|---|---|
| `creation_time` | `2009-07-13 23:40:18.770082+00:00` |
| `accessed_time` | `2009-07-13 23:40:18.770082+00:00` |
| `modified_time` | `2009-07-14 01:14:20.941000+00:00` |
| `file_size` | `10,240` |
| `icon_index` | `-1` |
| `link_flags` | `HasTargetIDList`, `HasLinkInfo`, `HasName`, `HasArguments`, `HasIconLocation`, `IsUnicode`, `HasExpString`, `DisableKnownFolderTracking` |

#### 系统来源线索

1. 目标位于 `C:\Windows\System32\GettingStarted.exe`，是系统 OOBE（首次开机体验）程序，不是用户资料目录。
2. 参数中包含 OOBE 任务 GUID `{DE3895CB-077B-4C38-B6E3-F3DE1E0D84FC}`，并调用 `control.exe /name Microsoft.Display`；这是“显示”设置页的任务。
3. 描述和图标都使用系统 DLL 资源：`oobefldr.dll,-1262`、`display.dll`。
4. 头部时间是 2009-07-13/14，Tracker 机器名为 `w7x86`，且该 LNK 是同一 `customDestinations` 文件中 9 个 OOBE 任务之一，9 个任务共享同一组 droid ID。
5. `HasExpString` 与 `DisableKnownFolderTracking` 也符合 OOBE/系统镜像生成的快捷方式特征。

这些线索合在一起，足以把 B 归类为**随系统镜像带来的“显示”预设**；但它仍不能证明用户从未点击过该预设。

#### 证据性质

| 证据 | 读数 | 性质 | 能说明 | 不能说明 |
|---|---|---|---|---|
| 目标路径 | `C:\Windows\System32\GettingStarted.exe` | 系统来源 | 预置任务的目标程序 | 用户使用 |
| 命令行参数 | OOBE GUID + `control.exe /name Microsoft.Display` | 系统任务身份 | 这是“显示”设置任务 | 用户主动执行 |
| 描述/图标 | `oobefldr.dll,-1262`、`display.dll` | 系统资源身份 | 系统镜像/本地化资源来源 | 使用行为 |
| `creation_time`/`accessed_time` | 2009-07-13 23:40 | 目标时间快照 | 镜像/目标时间背景 | 链接使用次数 |
| `modified_time` | 2009-07-14 01:14 | 目标写时间快照 | 目标版本时间 | 用户访问 |
| `file_size` | 10,240 | 客观属性 | 目标大小 | 使用行为 |
| Tracker `machine_identifier` | `w7x86` | 生成环境 | OOBE 镜像机器名 | 当前用户或使用次数 |
| `CONSOLE_PROPERTIES_BLOCK` | 与 A 完全相同 | 客观配置 | 保存时的终端外观设置 | 使用、用户、目标 |

#### B 的结论

B 的目标、参数、资源串和时间/机器名共同指向 **Windows 7 OOBE 的“显示”设置预设**，不是同事资料。其证据强度在“系统来源”上较高，在“是否被使用”上仍然为零：目标字段只描述预设会启动什么，控制台块只描述终端配置。

## 同一终端设置下的对照

两个夹具的 `CONSOLE_PROPERTIES_BLOCK` 逐字节相同，解析值也相同：

| 字段 | 值 | 字段 | 值 |
|---|---:|---|---:|
| `fill_attributes` | 86 (`0x56`) | `popup_fill_attributes` | 243 (`0xF3`) |
| `screen_buffer_size_x` | 120 | `screen_buffer_size_y` | 3000 |
| `window_size_x` | 120 | `window_size_y` | 50 |
| `window_origin_x` | 0 | `window_origin_y` | 0 |
| `font_family` | 54 (`0x36`) | `font_weight` | 400 |
| `face_name` | `Lucida Console` | `font_size` | 0 |
| `cursor_size` | 25 | `full_screen` | 0 |
| `quick_edit` | 1 | `insert_mode` | 1 |
| `auto_position` | 0 | `history_buffer_size` | 50 |
| `number_of_history_buffers` | 4 | `history_no_dup` | 0 |
| `color_table` | 0 | `size` | 204 |

这组值可以描述“一个正常的 120×50、3000 行回滚、Lucida Console、开启 QuickEdit/Insert 的控制台”，但它描述的是**配置**，不是**动作**。

如果只看这一块，A 和 B 无法区分；甚至可以把 A 误判为“同一台机器、同一用户、同一会话”。这正是本夹具要排除的错误推理：相同终端设置只能说明配置相同，不能说明两个目标都被使用，也不能说明使用顺序。

还要注意：A 的目标是 PDF，B 的目标是 GUI 的“显示”控制面板任务，二者都不是控制台宿主，却都带着同一个控制台块。这进一步说明该块是创建/维护时写入的默认配置，而不是“某个控制台会话真的运行过”的痕迹。

## 证据分级（按目标分别列示）

### A：同事资料

| 级别 | 证据 | 说明 |
|---|---|---|
| 中 | 目标字符串/LinkInfo 指向具体共享 PDF | 直接证明“引用关系”，是本报告中最强的“同事资料”线索 |
| 弱 | `accessed_time` 晚于创建/修改 | 支持“之后访问过目标”，但可能因最后访问时间策略、复制或快照而失真 |
| 弱 | TargetIDList 的文件项与头部 `file_size` 一致 | 支持目标身份一致，不证明使用 |
| 无 | `CONSOLE_PROPERTIES_BLOCK` | 客观配置，不能推断使用 |
| 缺口 | Tracker 机器名为空 | 不能把 A 归到具体机器/用户；需其他证据补足 |

### B：系统显示预设

| 级别 | 证据 | 说明 |
|---|---|---|
| 强 | 系统路径 + OOBE GUID + `Microsoft.Display` 参数 | 直接指向系统 OOBE 的“显示”任务 |
| 强 | `oobefldr.dll,-1262`、`display.dll` 资源串 | 系统资源身份明确 |
| 中 | 2009 年时间 + `w7x86` + 9 个同源 OOBE 任务 | 支持系统镜像/批量生成背景 |
| 无 | `CONSOLE_PROPERTIES_BLOCK` | 客观配置，不能推断使用 |
| 无 | 目标路径本身 | 只描述预设会启动什么，不描述用户是否启动 |

## 关键边界：头部时间不是 LNK 使用时间

按 MS-SHLLINK 的字段定义，`CreationTime`、`AccessTime`、`WriteTime` 分别是**链接目标**的创建、访问、写时间（UTC），不是 LNK 文件被打开的次数或时间。仓库代码中的字段注释也明确写的是 “time of the link target” 或 “time of the link target file”（见 `LnkParse3/lnk_header.py` 中 `creation_time`、`access_time`、`write_time` 的说明）。

因此：

- A 的 `accessed_time=2020-08-24` 只能作为目标访问的弱线索；
- B 的 `accessed_time=creation_time=2009-07-13` 只说明目标时间快照，不说明预设被点击；
- 头部时间与 TargetIDList 时间可能不一致（B 的头部访问时间早于其 TargetIDList 中的目标修改时间），这进一步说明它们是不同来源的元数据快照，不能拼成一条“使用时间线”。

## 可复核命令

```sh
# 重新生成夹具与解析产物
.venv/bin/python analysis/build_fixture.py

# 重新解析并断言报告中的关键事实
.venv/bin/python analysis/verify_fixture.py

# 回归现有解析器测试
.venv/bin/python -m unittest discover tests -q
```

预期验证输出：

```text
fixture verification: OK
shared console block: 204 bytes sha256=12bac784be52ee5675a724b30b989df9f84402f4b1540cb6aee8a54ee35a5866
colleague_reference.lnk: 2743 bytes, target=...ETN-lift programme 2017.pdf
display_preset.lnk: 2101 bytes, target=C:\Windows\System32\GettingStarted.exe, args=...Microsoft.Display
```

## 限制与下一步

1. **本报告只能回答“引用/指向”层面。** 若要证明“实际打开/执行”，需要外部证据：`RecentDocs`、`AutomaticDestinations`、`CustomDestinations`、Shellbags、ShimCache/Amcache、事件日志，以及 `\\10.0.0.150\LMmetal` 的 SMB/文件服务器访问日志。
2. **控制台块是构造夹具时注入的。** 它只用于固定终端变量；原始 A、B 样本并不带该块。报告中所有关于控制台块的结论都只适用于这个受控夹具。
3. **A 的 Tracker 机器名为空。** 这限制了把 A 归因到具体机器的能力；目标路径和访问时间仍可作为线索，但不能补成完整的使用链。
4. **B 的“系统预设”是来源判断，不是使用否定判断。** 系统预设也可能被用户点击；要证明“未使用”，需要额外的执行/访问痕迹，而不能仅凭系统路径下结论。
5. **`file_size`、`icon_index`、`file_attributes`、`window_style` 等字段是客观属性。** 它们可用于目标身份核对，但不应被写成使用证据。

## 一句话结论

A 的目标字段指向同事共享盘上的具体 PDF，且有较晚的目标访问时间快照，是“同事资料被引用”的候选；B 的目标、OOBE GUID、系统资源串和 2009 年机器背景共同表明它是系统显示预设。两者共有的 `CONSOLE_PROPERTIES_BLOCK` 只是客观的终端外观配置，**不能推断任何一方被使用**。

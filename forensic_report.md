# 调度服务 minidump 可证读取路线报告

- 案件编号：`ds20261206-myspace-py140-070`
- 工具：`minidump.read_route schema 1.0`
- 生成时间：2026-12-07T04:09:07+08:00
- 采集同源标识：`<未提供>`
- 证物板状态：板上没有可解析的本次采集证据
- 案件说明：案件：调度服务 minidump 崩溃复盘；题面载明转储只保存几个关键线程，一个线程的异常指令可见，相关栈段位于另一块证物。
- 案件说明：板上核查：工作区仅含 minidump 库源码与本次新增的 read_route 只读分析能力及回归测试；未发现本次采集的 minidump、栈段落证物或保全许可文件。
- 案件说明：交付规则：没有来自本次采集的栈段时不输出完整调用路径；本报告只登记已知异常位置槽位与需要补齐的范围。

## 1. 结论摘要

- 已知异常位置：**板上无本次采集 minidump，异常线程 ID / 异常码 / 异常指令地址均无证据可填，登记为待补槽位**。题面仅定性说明“有一个线程的异常指令可见”，不得据此填写数值。
- 读取路线步骤状态：`missing×1`。
- 地址重叠组：0（冲突 0）。
- 调用路径：`not_established`——板上没有来自本次采集的栈段，也没有可核验的同源补强栈内容；不得输出完整调用路径。
- 缺口/待补范围：7 项。

## 2. 已知异常位置

无异常流可解析。取得 minidump 后，本节将按“ExceptionStream.ThreadId → ExceptionRecord.ExceptionAddress → 流内/线程上下文 RIP/RSP → 内存段回读”的顺序填列。

## 3. 可证读取路线（异常流 → 线程上下文 → 内存读取）

### 步骤 1 · board_inventory — `missing`

**证物板清点：没有可解析的本次采集 minidump**

当前工作板只提供分析工具（minidump 库源码），没有本次采集的转储、栈段落证物或保全许可；按取证纪律只交付已知异常位置的登记槽位与需要补齐的范围。

| 事实 | 值 |
| --- | --- |
| minidump_loaded | false |
| external_evidence_count | 0 |
| grant_present | false |
| collection_id | null |

## 4. 地址重叠与同址独立证物

本次路线窗口内没有发现被两个及以上来源覆盖的地址区间。

## 5. 保全许可与来源核验

本次未提供保全许可文件；外部证物的字节不会被读取，仅登记其来源与待授权状态。

| 来源 | 类型 | 采集同源 | 权限 | 保全哈希 |
| --- | --- | --- | --- | --- |

## 6. 缺口与需要补齐的范围


| 优先级 | 用途 | 地址/大小 | 原因 | 补齐动作 |
| --- | --- | --- | --- | --- |
| required | 本次采集 minidump 容器 | - | board_empty | 挂载本次调度服务采集的 minidump 文件，使异常流/线程流/内存流可被解析 |
| required | ExceptionStream | - | missing_exception_stream | 提供含 ExceptionStream 的转储：异常线程 ID、ExceptionCode、ExceptionAddress 及流内 ThreadContext |
| required | ThreadListStream 与上下文 | - | missing_thread_context | 提供异常线程的 Thread 记录、Stack 内存描述符与 AMD64 CONTEXT（RIP/RSP/RBP） |
| required | 异常指令内存 | - | missing_instruction_bytes | 提供覆盖 ExceptionAddress 的 MemoryList/Memory64 段字节，用于回读异常指令 |
| required | 栈段落另一块证物 | - | missing_separate_stack_evidence | 提供另一块证物中的栈段原始字节、基址/长度、source_id 与采集时间/进程/线程标识 |
| required | 保全许可 | - | missing_custody_grant | 提供保全/移交许可：授权来源、批准地址范围、授权人与编号、证物哈希保全记录 |
| required | 同源关系 | - | same_source_unverified | 证明栈段与 minidump 属同一采集（collection_id 一致，或带保全哈希的同源 attestation 且线程/时间吻合） |

## 7. 栈片段引用与调用路径策略

调用路径状态：`not_established`。
板上没有来自本次采集的栈段，也没有可核验的同源补强栈内容；不得输出完整调用路径。

策略：仅在本次采集栈段或通过同源闸门的补强片段存在时引用确切字节片段；本工具不做符号化展开。

没有可引用的同源栈片段；**本报告不输出任何完整调用路径或帧序列**。

## 8. 证据来源清单

| source_id | 类型 | 归属 | collection_id | sha256 |
| --- | --- | --- | --- | --- |

---

取证纪律：所有字节均来自登记来源的实际读取；未采集或未授权的区间记为缺口，不补零、不推测；同址多证物分别列示；无本次采集栈段（或同源补强未成立）时不输出完整调用路径。

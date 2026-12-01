# 临时审计缓冲清理回调 — 限定过程 C 静态审查

本目录是一次**限定过程的 C 静态审查**的完整交付：用仓库内冻结的
pycparser AST 做过程内分析，核对“临时审计缓冲”在每个函数出口处的
清理次数（零次 / 恰一次 / 多次），并在回调目标绑定不可证明时给出
**缺证**诊断。输入只有普通 C 源码，不需要任何标注、测试桩或编译运行
目标程序。

## 任务场景

应用在处理审计任务时申请一块临时缓冲（如 `malloc(256)`），
并把它的清理责任登记到结构体回调字段
（`struct audit_sink.release`）。一次临时改造引入了委托回调，
但没有删除旧的手工 `free`，于是同一缓冲在部分出口可能被释放
两次；另有出口遗漏清理；还有样例的回调字段由调用方/未知提供方绑定，
静态无法证明目标。审查器对三个小样分别给出各自出口的诊断。

## 交付物

- `audit_review.py`：审查器（预处理 → pycparser AST →
  过程内路径行走 → 证据绑定 → 逐出口判定 → 文本/JSON/Markdown 输出）。
- `samples/delegate.c`：小样一，**委托**。合同明示且字段绑定
  可证明，三个成功出口均为恰一次委托清理。
- `samples/manual.c`：小样二，**人工释放**（含临时改造保留的
  手工收尾）。覆盖多次清理、纯人工恰一次、零次遗漏三类出口。
- `samples/unknown_binding.c`：小样三，**未知绑定**。调用方
  提供结构体、不透明 provider 赋值、已知/未知分支合并歧义，对应出口全部
  判缺证；保留一个可证明的人工 `free` 出口作对照。
- `selftest.py`：样本契约自检，锁定 15 个出口的判定顺序、
  行号、次数与关键证据链。
- `run_review.sh`：一键运行三个小样并生成报告。
- `review_report.md`：最近一次运行生成的逐出口诊断报告（含证据链）。
- `review_result.json`：同一结果的结构化数据。

## 判定口径

| 判定码 | 含义 | 级别 |
| --- | --- | --- |
| `EXACTLY_ONE` | 该出口路径上恰有一次可证明清理 | ok |
| `ZERO_CLEANUP` | 路径上没有针对该缓冲的清理（疑似泄漏） | error |
| `MULTIPLE_CLEANUP` | 路径上有两次及以上清理（疑似重复释放） | error |
| `INSUFFICIENT_EVIDENCE` | 间接目标不可解析/绑定歧义/控制流不建模，证据不足 | unknown |
| `NOT_OWNED` | 分配失败守卫出口（`buf == NULL`），缓冲未取得所有权 | info |

## 证据规则（明示合同 + 可证明绑定）

一次“委托清理”被计为一次可证明清理，必须同时具备：

1. **明示回调合同**：源码注释中出现标记
   `AUDIT_CLEANUP_CONTRACT`，并说明
   `audit_sink.release` 负责把绑定到 `audit_sink.buf`
   的缓冲恰好释放一次（普通注释即可，审查器直接扫描原始源码）；或被
   绑定函数体内存在对其参数的直接 `free`（函数体证据）。
2. **可证明字段绑定**：在被审过程内存在形如
   `sink.release = audit_buf_release;` 的显式赋值，右值是本
   翻译单元可见的具名函数；上下文字段
   `sink.buf = audit_buffer;` 把回调参数绑定到被跟踪的缓冲变量。
3. **参数对象一致**：调用实参能解析到同一个缓冲（直接变量
   `audit_buffer` 或已绑定的 `sink.buf` /
   `sink->buf`）。

任一环节缺失，该出口不猜测次数，改判
`INSUFFICIENT_EVIDENCE` 并给出缺证原因：字段在本过程无绑定
（实例由调用方传入）、右值来自调用表达式（如
`audit_cleanup_provider(7)`）、分支合并后绑定歧义、绑定到无
释放证据的函数、或遇到循环/switch/goto 等未建模控制流。

分析是**限定过程**的：以包含缓冲分配的函数为单位做过程内行走，按
`if` 分支 fork 状态并在分支汇合时保守合并（两分支绑定同一
具名函数才保留，否则标记歧义）；不做跨过程别名分析、不做指针指向分析、
不模拟堆状态。这与“依据合同和可证明字段绑定”的审查定位一致：只在证据
闭合时下计数结论，其余显式显示缺证。

## 逐出口诊断矩阵（本次运行）

共 15 个出口：`EXACTLY_ONE=5`、`MULTIPLE_CLEANUP=2`、
`ZERO_CLEANUP=1`、`INSUFFICIENT_EVIDENCE=4`、
`NOT_OWNED=3`。诊断位置均为出口 `return` 的源码坐标
（`文件:行:列`）。

### `samples/delegate.c` — 委托

| 出口 | 判定 | 次数 | 依据 |
| --- | --- | --- | --- |
| `delegate.c:32:9` | `NOT_OWNED` | 0 | `malloc` 后 NULL 守卫返回 |
| `delegate.c:41:9` | `EXACTLY_ONE` | 1 | `delegate.c:40` 经 `sink.release(sink.buf)` 委托；绑定@36、`free` 证据@25、合同@11 |
| `delegate.c:46:9` | `EXACTLY_ONE` | 1 | `delegate.c:45` 回调实参直接为 `audit_buffer` |
| `delegate.c:50:5` | `EXACTLY_ONE` | 1 | `delegate.c:49` 公共出口委托一次 |

### `samples/manual.c` — 人工释放与保留的手工收尾

| 出口 | 判定 | 次数 | 依据 |
| --- | --- | --- | --- |
| `manual.c:31:9` | `NOT_OWNED` | 0 | 分配失败守卫 |
| `manual.c:41:9` | `MULTIPLE_CLEANUP` | 2 | `manual.c:39` 手工 `free` + `manual.c:40` 委托回调，同一缓冲两次释放 |
| `manual.c:46:9` | `EXACTLY_ONE` | 1 | `manual.c:45` 仅人工 `free(audit_buffer)` |
| `manual.c:50:9` | `ZERO_CLEANUP` | 0 | `mode==3` 分支直接返回，无任何清理（泄漏） |
| `manual.c:55:5` | `MULTIPLE_CLEANUP` | 2 | `manual.c:53` 委托 + `manual.c:54` 保留的手工 `free` |

### `samples/unknown_binding.c` — 未知绑定

| 出口 | 判定 | 次数 | 依据 |
| --- | --- | --- | --- |
| `unknown_binding.c:38:9` | `NOT_OWNED` | 0 | 分配失败守卫 |
| `unknown_binding.c:45:9` | `INSUFFICIENT_EVIDENCE` | 缺证 | `sink` 为调用方传入的指针参数，`sink->release` 在本过程无绑定（调用@44） |
| `unknown_binding.c:50:9` | `EXACTLY_ONE` | 1 | `unknown_binding.c:49` 可证明的人工 `free` 对照 |
| `unknown_binding.c:56:9` | `INSUFFICIENT_EVIDENCE` | 缺证 | `unknown_binding.c:54` 字段由 `audit_cleanup_provider(7)` 调用赋值，目标不可证明（调用@55） |
| `unknown_binding.c:66:9` | `INSUFFICIENT_EVIDENCE` | 缺证 | `unknown_binding.c:60-64` 分支把字段分别绑到已知 `audit_buf_release` 与未知 provider，汇合后绑定歧义（调用@65） |
| `unknown_binding.c:70:5` | `INSUFFICIENT_EVIDENCE` | 缺证 | 末尾出口仍经调用方提供的未知 `sink->release`（调用@69） |

完整证据链（每条绑定位置、回调定义、`free` 位置、合同行号）见
`review_report.md` 与 `review_result.json`。

## 运行方式

```sh
# 一键：使用仓库 .venv 的 Python（或系统 python3），生成两份报告
./run_review.sh

# 只跑自检
../.venv/bin/python selftest.py

# 直接审查任意普通 C 源文件
../.venv/bin/python audit_review.py path/to/a.c path/to/b.c \
    --md review_report.md --json review_result.json

# 严格模式：存在 ZERO/MULTIPLE/INSUFFICIENT 诊断时退出码为 1
../.venv/bin/python audit_review.py samples/manual.c --strict
```

退出码约定：`0` 正常完成（不代表无诊断）；`1` 仅在
`--strict` 下存在缺陷/缺证诊断；`2` 表示某个输入文件
预处理或解析失败（错误会写入报告的 `error` 字段与文本
`ERROR` 行，不影响其他文件）。

## 实现要点

- 预处理复用 pycparser 的 `preprocess_file`（`cpp -nostdinc -I
  ../utils/fake_libc_include`），并对平台 cpp 可能残留的注释做保持
  行数的清除，避免词法分析器拒绝注释。
- AST 适配本冻结仓库的节点命名：调用节点为
  `FuncCall.name` / `args.exprs`，成员访问为
  `StructRef.name`（基表达式）、`StructRef.type`
  （`.`/`->`）、`StructRef.field`（字段 ID）。
- 路径行走对每个 `if` 分支 fork `PathState`；
  `return` 即记录一个出口快照；分支汇合按事件 eid 求公共事件、
  对字段绑定做保守合并。
- 合同注释在原始源码上用正则提取标记与结构体字段引用，不依赖 pycparser
  保留注释。

## 验证记录

- `python3 -m py_compile audit_review.py selftest.py` 通过。
- `selftest.py` 输出 `SELFTEST OK: 15 exits across 3 samples ...`。
- `run_review.sh` 重新生成 `review_report.md` /
  `review_result.json`，汇总与上文矩阵一致。
- 额外用仓库自带 `tests/c_files/memmgr.c` 等普通源码做过健壮性
  抽查：不匹配审计缓冲模式的文件产出 0 诊断且不崩溃；预处理失败的夹具被
  捕获为文件级 `ERROR`。

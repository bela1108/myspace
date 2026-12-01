# 临时审计缓冲清理回调：限定过程 C 静态审查报告

- 审查器：`audit_cleanup_review/audit_review.py`（基于仓库内 pycparser AST）
- 回调合同标记：`AUDIT_CLEANUP_CONTRACT`（普通源码注释，无额外标注）
- 证据规则：明示合同 + 可证明字段绑定 + 回调体内 free 证据；
  目标不可证明时一律判定 INSUFFICIENT_EVIDENCE（缺证）

## 判定口径

| 判定 | 含义 | 级别 |
| --- | --- | --- |
| `ZERO_CLEANUP` | 零次清理 | error |
| `EXACTLY_ONE` | 恰一次清理 | ok |
| `MULTIPLE_CLEANUP` | 多次清理 | error |
| `INSUFFICIENT_EVIDENCE` | 缺证 | unknown |
| `NOT_OWNED` | 分配失败出口 | info |

## 汇总

| 判定 | 出口数 |
| --- | --- |
| `ZERO_CLEANUP` | 1 |
| `EXACTLY_ONE` | 5 |
| `MULTIPLE_CLEANUP` | 2 |
| `INSUFFICIENT_EVIDENCE` | 4 |
| `NOT_OWNED` | 3 |
| **合计** | **15** |

## 样本 `delegate.c`

明示回调合同（源码注释摘录）：

```c
/*
 * Sample 1: delegation (委托).
 *
 * The temporary audit buffer is owned by audit_delegate_run and is handed to
 * the cleanup callback registered in struct audit_sink. Inside the reviewed
 * procedure the callback field is bound to the concrete function
```
审查过程：`audit_delegate_run`

| 出口位置 | 出口类型 | 判定 | 清理次数 | 诊断与证据链 |
| --- | --- | --- | --- | --- |
| `delegate.c:32:9` | return | `NOT_OWNED` 分配失败出口 | 0 | return@delegate.c:32:9：分配失败守卫出口，缓冲未取得所有权，无需清理 |
| `delegate.c:41:9` | return | `EXACTLY_ONE` 恰一次清理 | 1 | return@delegate.c:41:9：恰一次清理 — 委托回调 sink.release，证据链闭合<br>- 可证明字段绑定：sink.release = audit_buf_release（delegate.c:36:5）<br>- 回调实现 audit_buf_release 定义于 delegate.c:23:13<br>- 回调体内 delegate.c:25:5 对参数 「buffer」 调用 free，释放语义可证明<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 11），声明 audit_sink.release 负责恰好一次释放 |
| `delegate.c:46:9` | return | `EXACTLY_ONE` 恰一次清理 | 1 | return@delegate.c:46:9：恰一次清理 — 委托回调 sink.release，证据链闭合<br>- 可证明字段绑定：sink.release = audit_buf_release（delegate.c:36:5）<br>- 回调实现 audit_buf_release 定义于 delegate.c:23:13<br>- 回调体内 delegate.c:25:5 对参数 「buffer」 调用 free，释放语义可证明<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 11），声明 audit_sink.release 负责恰好一次释放 |
| `delegate.c:50:5` | return | `EXACTLY_ONE` 恰一次清理 | 1 | return@delegate.c:50:5：恰一次清理 — 委托回调 sink.release，证据链闭合<br>- 可证明字段绑定：sink.release = audit_buf_release（delegate.c:36:5）<br>- 回调实现 audit_buf_release 定义于 delegate.c:23:13<br>- 回调体内 delegate.c:25:5 对参数 「buffer」 调用 free，释放语义可证明<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 11），声明 audit_sink.release 负责恰好一次释放 |


## 样本 `manual.c`

明示回调合同（源码注释摘录）：

```c
/*
 * Sample 2: manual release with a retained manual teardown (人工释放).
 *
 * The interim refactor registered audit_sink.release for the temporary audit
 * buffer, but the legacy direct free(audit_buffer) calls were kept. One exit
 * releases through both paths (multiple cleanup), one exit keeps manual
```
审查过程：`audit_manual_run`

| 出口位置 | 出口类型 | 判定 | 清理次数 | 诊断与证据链 |
| --- | --- | --- | --- | --- |
| `manual.c:31:9` | return | `NOT_OWNED` 分配失败出口 | 0 | return@manual.c:31:9：分配失败守卫出口，缓冲未取得所有权，无需清理 |
| `manual.c:41:9` | return | `MULTIPLE_CLEANUP` 多次清理 | 2 | return@manual.c:41:9：2 次清理（manual.c:39:9 + manual.c:40:9），同一缓冲被重复释放<br>- 直接调用 free(audit_buffer)，释放已登记缓冲 「audit_buffer」（manual.c:39:9）<br>- 可证明字段绑定：sink.release = audit_buf_release（manual.c:35:5）<br>- 回调实现 audit_buf_release 定义于 manual.c:22:13<br>- 回调体内 manual.c:24:5 对参数 「buffer」 调用 free，释放语义可证明<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 10），声明 audit_sink.release 负责恰好一次释放 |
| `manual.c:46:9` | return | `EXACTLY_ONE` 恰一次清理 | 1 | return@manual.c:46:9：恰一次清理 — 人工 free(audit_buffer)，证据链闭合<br>- 直接调用 free(audit_buffer)，释放已登记缓冲 「audit_buffer」（manual.c:45:9） |
| `manual.c:50:9` | return | `ZERO_CLEANUP` 零次清理 | 0 | return@manual.c:50:9：路径上零次清理，审计缓冲在该出口泄漏 |
| `manual.c:55:5` | return | `MULTIPLE_CLEANUP` 多次清理 | 2 | return@manual.c:55:5：2 次清理（manual.c:53:5 + manual.c:54:5），同一缓冲被重复释放<br>- 可证明字段绑定：sink.release = audit_buf_release（manual.c:35:5）<br>- 回调实现 audit_buf_release 定义于 manual.c:22:13<br>- 回调体内 manual.c:24:5 对参数 「buffer」 调用 free，释放语义可证明<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 10），声明 audit_sink.release 负责恰好一次释放<br>- 直接调用 free(audit_buffer)，释放已登记缓冲 「audit_buffer」（manual.c:54:5） |


## 样本 `unknown_binding.c`

明示回调合同（源码注释摘录）：

```c
/*
 * Sample 3: unknown binding (未知绑定 -> 缺证).
 *
 * The audit_sink instance is supplied by the caller through a pointer
 * parameter, so its release field is not bound within this procedure. One
 * branch assigns the field from an opaque provider call whose target cannot
```
审查过程：`audit_unknown_run`

| 出口位置 | 出口类型 | 判定 | 清理次数 | 诊断与证据链 |
| --- | --- | --- | --- | --- |
| `unknown_binding.c:38:9` | return | `NOT_OWNED` 分配失败出口 | 0 | return@unknown_binding.c:38:9：分配失败守卫出口，缓冲未取得所有权，无需清理 |
| `unknown_binding.c:45:9` | return | `INSUFFICIENT_EVIDENCE` 缺证 | 缺证 | return@unknown_binding.c:45:9：缺证 — 字段 「sink->release」 在本过程内无可证明绑定，间接目标未知<br>- 字段调用 sink->release(...) 位于 unknown_binding.c:44:9<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 12），声明 audit_sink.release 负责恰好一次释放<br>- 本过程内没有 sink->release = 具名函数 的可证明绑定；结构体实例若由调用方传入，字段目标在本翻译单元内未知<br>- 原因：[unknown_binding.c:44:9] 字段 「sink->release」 在本过程内无可证明绑定，间接目标未知 |
| `unknown_binding.c:50:9` | return | `EXACTLY_ONE` 恰一次清理 | 1 | return@unknown_binding.c:50:9：恰一次清理 — 人工 free(audit_buffer)，证据链闭合<br>- 直接调用 free(audit_buffer)，释放已登记缓冲 「audit_buffer」（unknown_binding.c:49:9） |
| `unknown_binding.c:56:9` | return | `INSUFFICIENT_EVIDENCE` 缺证 | 缺证 | return@unknown_binding.c:56:9：缺证 — 字段 「sink->release」 绑定到不可证明目标：字段由调用表达式 [audit_cleanup_provider(7)] 赋值，返回的函数目标无法证明<br>- 字段绑定位置 unknown_binding.c:54:9：右值 audit_cleanup_provider(7)<br>- 字段由调用表达式 [audit_cleanup_provider(7)] 赋值，返回的函数目标无法证明<br>- 调用位置 unknown_binding.c:55:9<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 12），声明 audit_sink.release 负责恰好一次释放<br>- 原因：[unknown_binding.c:55:9] 字段 「sink->release」 绑定到不可证明目标：字段由调用表达式 [audit_cleanup_provider(7)] 赋值，返回的函数目标无法证明 |
| `unknown_binding.c:66:9` | return | `INSUFFICIENT_EVIDENCE` 缺证 | 缺证 | return@unknown_binding.c:66:9：缺证 — 未知目标分支：「sink->release」 在不同分支绑定到不同目标，合并后无法证明唯一回调<br>- 分支合并后字段 「sink->release」 绑定歧义：fn:audit_buf_release；unknown:字段由调用表达式 [audit_cleanup_provider(1)] 赋值，返回的函数目标无法证明<br>- 调用位置 unknown_binding.c:65:9<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 12），声明 audit_sink.release 负责恰好一次释放<br>- 原因：[unknown_binding.c:65:9] 未知目标分支：「sink->release」 在不同分支绑定到不同目标，合并后无法证明唯一回调 |
| `unknown_binding.c:70:5` | return | `INSUFFICIENT_EVIDENCE` 缺证 | 缺证 | return@unknown_binding.c:70:5：缺证 — 字段 「sink->release」 在本过程内无可证明绑定，间接目标未知<br>- 字段调用 sink->release(...) 位于 unknown_binding.c:69:5<br>- 存在明示回调合同 AUDIT_CLEANUP_CONTRACT（注释标记行 12），声明 audit_sink.release 负责恰好一次释放<br>- 本过程内没有 sink->release = 具名函数 的可证明绑定；结构体实例若由调用方传入，字段目标在本翻译单元内未知<br>- 原因：[unknown_binding.c:69:5] 字段 「sink->release」 在本过程内无可证明绑定，间接目标未知 |

## 复现方式

```sh
cd audit_cleanup_review
./run_review.sh
# 或：../.venv/bin/python audit_review.py samples/*.c --md review_report.md --json review_result.json
```

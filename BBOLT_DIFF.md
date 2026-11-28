# bbolt 连续快照的桶级差异读取

## 问题

离线配置仓保存了相邻事务的两个 bbolt 快照。桶重组（桶内页分裂、根页改名或页面重新分配）以后，同一个桶的页号会变化；如果只按页号或页边界比较，就会把整批键误报为“删除后重新添加”。

本实现按**桶内容**和**桶页图**两层比较：

| 依据 | 计算方式 | 用途 |
|---|---|---|
| `content_hash` | 对桶内直接条目按 key 排序，值为 key/type/value；子桶递归使用其 `content_hash`，忽略页号和 inline/外部页差异 | 判断两个桶是否为同一批键值 |
| `graph_hash` | 对页边界、分支拓扑、叶页条目顺序和内联页位置做规范化，忽略绝对 pgid | 判断页图是否同构；同内容不同页图即“重组相等” |
| 每页 `digest` | 读取实际页字节，清零页头 id 后取 SHA-256 | 可重新读取文件复核页引用 |
| 每页 `structure_digest` | 忽略 pgid、保留页类型/条目/子页结构的规范化摘要 | 判断左右页图逐跳同构 |

每条差异记录同时携带 `basis`（左右内容哈希、左右页图哈希、条目/页计数）和左右两侧的 `PageRef`（pgid、文件偏移、页类型、count、overflow、是否 inline、容器位置、页摘要）。

## 状态

| 状态 | 含义 |
|---|---|
| `strong_equal` | 桶路径相同，内容哈希和页图哈希均相同 |
| `equal` | 内容相同，但页图不同；典型桶重组，不应报告键被删除 |
| `changed` | 路径相同，内容不同 |
| `moved` | 内容相同，但只在另一路径下找到唯一候选 |
| `pending` | 存在两个或以上同分候选；不选择右侧桶，保留候选及其两侧页引用 |
| `only_left` / `only_right` | 只在一侧出现 |
| `unverified` | 子树页缺失或重复引用，不能下相等/删除结论 |

候选评分依次考虑内容哈希、页图哈希、父路径、key 集合和桶名。最高分候选超过一个时状态固定为 `pending`，不会按页号或遍历顺序擅自选一个。

## API

```python
from dissect.database.bbolt import Bbolt, diff_snapshots

left = Bbolt("left.db")
right = Bbolt("right.db")
report = diff_snapshots(left, right)       # 或 left.diff(right) / Bbolt.compare(left, right)

for item in report:
    print(item.path, item.status, item.basis.content_equal, item.basis.structure_equal)
    print("left pages :", item.left_page_references)
    print("right pages:", item.right_page_references)
    if item.pending:
        for candidate in item.candidates:
            print("candidate", candidate.path, candidate.score, candidate.page_refs)
    if item.graph:
        print(item.graph.as_text())
        assert item.graph.verify(left, right)
```

`report.as_dict()` 返回可直接序列化的左右快照身份、汇总、每条桶差异、候选和页图。JSON 中 `status` 使用小写值。

## 三个小桶的重放样本

`tests/bbolt/test_bbolt_diff.py` 构造了三个顶层小桶：

| 桶 | 左侧页 | 右侧页 | 结果 | 说明 |
|---|---|---|---|---|
| `stable` | inline@0x2084 | inline@0x20a5 | `strong_equal` | 两边都是内联页，内容和页图一致；图路径可复核 |
| `delta` | leaf pgid 3 | branch pgid 5 -> leaf 6,7 | `equal` | 同一批 `epsilon`/`zeta`，右侧分裂为分支树；页号不同但键未删除 |
| `ambiguous` | leaf pgid 4 | `dup_a` pgid 8 / `dup_b` pgid 9 | `pending` | 两个右侧候选内容和页图同分；不选其中一个 |

`stable` 的可复核图路径（CLI 文本输出）：

```text
graph : verified=True
  00 inline: left[inline inline@0@0x2084 count=2] -> right[inline inline@0@0x20a5 count=2]
```

复核时对每个 `PageRef` 重新读取 `offset` 处的页字节（inline 页长度取实际使用长度），清零前 8 字节的页号，重算 SHA-256 与 `digest` 比较；再逐跳比较 `structure_digest`。这就是 `GraphPath.verify(left, right)` 和 `PageRef.verify(db)` 的工作。

## 命令

```bash
dissect-bbolt-diff left.db right.db
dissect-bbolt-diff left.db right.db --json
dissect-bbolt-diff left.db right.db --values
dissect-bbolt-diff left.db right.db --strict   # pending/unverified 时退出码 2
.venv/bin/python -m pytest tests/bbolt/test_bbolt_diff.py
```

# bbolt 镜像复核工具 (mirror_review)

离线比对两次 bbolt 导出，解决“重建后页号变化、桶迁移到不同层级、不能按一个键名合并”的问题。所有读取都通过 `dissect.database.bbolt`（`Bbolt` / `Page` / `c_bbolt`）完成；以桶路径与记录身份（长度分帧的 `(key, value)` SHA-256）做离线对应，页级证据逐条保留、可回放追查。

## 场景数据

`tests/_tools/bbolt/generate_mirror_fixtures.py` 用纯 Python 的最小 bbolt 写入器（`mirror_review/bbolt_writer.py`，按真实页结构编码）生成两份导出到 `tests/_data/bbolt/mirror/`：

| 导出 | 文件 | txid | 页数 | 关键布局 |
| --- | --- | --- | --- | --- |
| 前一份小库 | `prev_export.db` | 17 | 9 | 原桶 `app/events`（root pgid=4），6 条记录 |
| 重建后导出 | `current_export.db` | 42 | 15 | 整桶迁至 `platform/audit/events`（root pgid=5），6 条记录字节一致；另有同名新桶 `legacy/events`（root pgid=8） |

同目录 `scenario_manifest.json` 记录预期关系，供核对工具输出。

刻意构造的四类对照：

- 真正挪动：`app/events` → `platform/audit/events`，记录集合指纹完全相同（6/6），但 pgid 与文件偏移全部改变。
- 后来的同名桶：`legacy/events` 与旧桶仅同名；只共享 1 条完全相同记录 `evt-1002`，3 个键名重合中 `evt-1001`、`evt-1003` 的值已变，另有新键 `evt-2001`、`evt-2002`。该桶必须保持独立。
- 部分镜像：`app/rollup` → `ops/rollup`，共享 `r-001`、`r-002`，`r-003` 同键异值，`r-004` 仅前份有、`r-009` 仅重建后有。
- 稳定锚点：`app/config` 与 `system` 同路径、同记录内容，仅页号变化。

## 用法

生成夹具（已随工作区生成，可重复执行，确定性输出）：

```bash
.venv/bin/python tests/_tools/bbolt/generate_mirror_fixtures.py
```

比对默认夹具并写出 JSON + 中文文本报告：

```bash
.venv/bin/python -m mirror_review compare
```

比对任意两份 bbolt 导出：

```bash
.venv/bin/python -m mirror_review compare --prev /path/to/prev.db --curr /path/to/current.db --out report.json --txt report.txt
```

只盘点单个库并导出 inventory JSON：

```bash
.venv/bin/python -m mirror_review inventory --db tests/_data/bbolt/mirror/prev_export.db --out prev_inventory.json
```

## 输出报告

默认产物：

- `mirror_review/output/mirror_report.json`：完整机器可读报告。
- `mirror_review/output/mirror_report.txt`：中文逐项复核报告。

`relations[]` 中每条关系都有独立 `id`（`REL-001` 起）、`status`（`confirmed` 或 `unresolved`）、`kind` 以及双方定位：

- `confirmed_bucket_move`：记录身份集合完全一致但桶路径不同，判定为整桶挪动；`record_links[]` 给出每条记录在两侧的页级证据。
- `confirmed_bucket_unchanged`：同一路径且直接记录集合一致（容器桶的子桶变动在 `structure.explained_by_relations` 中交叉引用）。
- `unresolved_bucket_name_collision`：仅桶名相同而记录指纹不同，生成独立未决关系，处置为保持两桶独立。
- `unresolved_partial_mirror`：部分记录身份重叠但集合不相等，附共享记录与同键异值清单及双侧偏移。
- `unresolved_record_key_collision`：键名相同但值字节不同的记录级独立未决关系。

其他顶层字段：

- `name_groups[]`：按桶名分组，列出每次出现的角色、路径、指纹、root pgid，以及精确身份边与未决边。`events` 组同时包含真正迁移目标 `platform/audit/events` 与后来的同名桶 `legacy/events`。
- `record_identity_index[]`：每条记录身份的全部出现位置（角色、桶路径、`page_pgid`、`page_offset`、`key_offset`、`value_offset`）。
- `page_ledger`：两份文件的逐页台账（pgid、偏移、页头 id、flags、count、overflow）。
- `evidence_verification`：按证据偏移回读字节并比对 SHA-256 的结果。
- `verdict`：结论摘要，明确列出已确认挪动的桶与必须保持独立的同名桶。

## 页级证据追查

普通页文件偏移等于 `pgid * page_size`。叶页中每个 `leafPageElement` 占 16 字节；键的文件偏移为 `element_offset + element.pos`，值紧随键后、长度由 `vsize` 给出。报告中每条记录都携带 `page_pgid`、`page_offset`、`element_index`、`element_offset`、`key_offset`、`value_offset`，可用十六进制工具或脚本逐条回放；`evidence_verification` 已对全部记录完成自动回读校验。

## 测试

```bash
.venv/bin/python -m pytest tests/bbolt/test_mirror_review.py -q
```

测试在 `tmp_path` 中现场生成两份 bbolt，覆盖：dissect 高层 `keys/get` 可读；整桶挪动关系与 6 条记录证据；后来的同名桶判定为独立；部分镜像与 3 条同键异值未决关系；证据偏移回读一致；CLI 写出 JSON/文本报告；已提交夹具与 `scenario_manifest.json` 的预期一致。

## 模块说明

- `mirror_review/bbolt_writer.py`：确定性 bbolt 页写入器，仅用于生成评估夹具。
- `mirror_review/scenario.py`：场景桶树、记录数据与夹具/manifest 生成。
- `mirror_review/inventory.py`：基于 `dissect.database.bbolt` 的桶树遍历、记录身份哈希、页级证据采集与页台账。
- `mirror_review/reconcile.py`：身份匹配、关系生成、同名分组、证据核验与报告装配。
- `mirror_review/text_report.py` 与 `mirror_review/cli.py`、`mirror_review/__main__.py`：中文文本报告与命令行入口。
- `tests/_tools/bbolt/generate_mirror_fixtures.py`：夹具生成脚本（与 `tests/_tools/sqlite3/generate_sqlite.py` 同约定）。
- `tests/bbolt/test_mirror_review.py`：回归测试。

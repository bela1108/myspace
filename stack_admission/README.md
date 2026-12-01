# stack_admission — 离线栈观察采信后端

把“同一份栈观察被事件分发抄送到多个归档”的场景做成离线、可追溯的观察图后端。
核心原则：**身份来自溯源链，不来自内容哈希**。

## 要解决的误判

- 一次分发 `disp-77` 把同一栈 `evt-crash-77`（原会话 `sess-origin-01`）抄送到归档 Alpha、Beta，
  两个归档各出一张收件凭据。旧报告按凭据数把它们当成 2 个独立佐证；本后端按
  「原会话 → 原始观察 → 转发登记腿 → 抄件 → 收件凭据」归并为 **1 条谱系、1 个独立见证**。
- 另一原会话 `sess-origin-02` 的栈帧内容与它**完全相同**（指纹一致），但没有任何转发关系；
  内容分组会把两者放在一起比较，而图中保留两条独立来源链，按来源计 **2 个独立见证**。
- 截短抄件（只保留前 2 帧）仍以自己的 `receipt_id` / 凭证入图、可溯源；
  但它是同谱系的派生节点：独立见证数不增加，谱系完整栈覆盖（5 帧 × `function/module/line`）
  也不增加；该抄件自身的覆盖报告标记为不完整并列出缺失帧。

## 数据模型（SQLite，纯标准库，离线）

- `session`：原会话；`archive`：归档；`coverage_spec`：完整栈所需帧与字段。
- `observation`：栈观察节点（`kind=original|copy`、`stack_ref` 业务栈标识、
  `origin_session_id` 继承自来源、`parent_observation_id`、`content_digest` 仅作内容比较）。
- `frame`：逐帧实际字段（`fields_json`），覆盖核算只认真实落库的字段。
- `forwarding`：转发登记腿（`dispatch_id` 把一次扇出的多条腿归组，含源/目标观察与归档）。
- `receipt`：归档收件凭据（独立 `receipt_id` 与 `credential`，内容相同也不合并）。

图边：`produced`（会话→原始观察）、`forwarded`（登记腿支撑的源→抄件）、
`received`（归档→凭据）、`acknowledges`（凭据→观察）。

## API 速览

```python
from stack_admission import AdmissionStore

store = AdmissionStore()              # 或 AdmissionStore("admit.sqlite") 持久化
store.register_session("s1", "会话一")
store.register_archive("a1", "归档一")
store.register_spec("spec", ["f0", "f1"], ["function", "module"], stack_ref="evt-1")
store.admit_original(observation_id="o1", stack_ref="evt-1", session_id="s1", frames=[...])
store.admit_copy(
    observation_id="c1", stack_ref="evt-1", frames=[...],
    archive_id="a1", receipt_id="r1", credential="RCpt-1",
    source_observation_id="o1", forward_id="f1", dispatch_id="disp-1",
)

lineage = store.lineage_report("o1")   # independent_witness_count / coverage / receipts
store.trace_receipt("r1").path          # 凭据 → 归档 → 抄件 → 转发登记 → 原会话
store.content_groups()                 # 同内容分组（不合并来源），independent_witness_count
store.admission_report().to_dict()     # 全量 JSON 报告
store.graph()                          # {nodes, edges} 观察图导出
```

## 运行演示与测试

```bash
.venv/bin/python -m stack_admission.demo          # 中文场景：扇出/截短/巧合同
.venv/bin/python -m stack_admission.cli \
    --input examples/stack_observations.jsonl \
    --report /tmp/report.json --graph /tmp/graph.json
.venv/bin/python -m pytest tests/test_stack_admission.py
```

本评测沙箱会拒绝 pytest 向上 stat 工作区父目录，根目录直接跑 pytest 会触发
`PermissionError`；可用以下任一方式：

```bash
.venv/bin/python -m pytest --confcutdir=tests -q tests/test_stack_admission.py   # 仓库根目录
(cd tests && ../.venv/bin/python -m pytest --confcutdir=. -q test_stack_admission.py)
```

`tests/test_stack_admission.py` 含 12 个测试，逐条钉住上述不变量；
仓库原有 138 个测试保持通过（合计 150）。

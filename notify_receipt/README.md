# notify_receipt：通知页外链审核动作收据

在 Bleach 的 linkifier、callback 链与最终序列化之上，构建一个可被发布系统
查询的低敏动作收据流水线。场景：通知页面的外部跳转必须由编辑注明原因；
编辑手工插入的外链与正文里自动识别的普通 URL 来自同一个编辑器输入，但走
两条不同的审批通道。

## 三个 Bleach 阶段如何结合

1. **Linkifier 阶段**：`notify_receipt/pipeline.py` 用自定义本地 TLD 正则
   （`.local/.localhost/.test/.example/.invalid`）构造 `bleach.linkifier.Linker`，
   识别裸 URL；已有 `<a>` 由 LinkifyFilter 的 `handle_a_tag` 路径重新过回调。
2. **Callback 阶段**：`notify_receipt/chain.py` 的 `AuditCallbackChain` 是一条
   普通 Bleach 回调链：`ChainBegin -> EditorReasonGate -> ProtocolSafetyCallback
   -> LocalDomainAllowlist -> ApprovalGate -> BleachNofollow -> BleachTargetBlank
   -> ReceiptStamp`。每个回调都写入 `CallbackDecision`；任一回调返回 `None` 时
   Bleach 会把链接降级为纯文本，链上记录该回调名为 `reject_source`，trail 在
   此终止，因此“多个回调中谁拒绝”始终可追溯。
3. **最终序列化阶段**：链接通过回调后被盖上 `data-receipt-id/data-review-route/
   data-review-status/data-review-code`，再经 `bleach.clean` 用显式标签、属性、
   协议白名单做发布级序列化；随后用标准库解析最终 HTML 回读锚点，把
   `rendered_as_link/final_anchor_text` 对账回收据。

## 两条审批通道

- `editor_reason_approval`：编辑器显式插入、带 `data-link-reason` 的外部跳转，
  以及缺少原因的已有链接。预审时策略通过则为 `pending_editor_approval`（保留可
  点击并带审计属性）；发布时必须在 `ApprovalLedger` 中存在审批记录，批准才保持
  链接，拒绝或缺失则在 `ApprovalGate` 降级为纯文本，并保留 `ApprovalRecord`
  （`record_id/approver/decision/reason`）这一决定来源。
- `auto_url_policy`：Bleach 从文本自动识别的普通 URL（`is_new=True`）。无需编辑
  原因，通过协议与本地域名策略后走自动审批：预审 `auto_approved`，发布
  `approved`（审批来源 `AUTO-POLICY`）。

## 低敏收据与查询

`ActionReceipt`（`notify_receipt/model.py`）只记录链接级动作，不保存文章正文：
正文仅以 `article_fingerprint`（SHA-256）关联；URL 脱敏为
`scheme://host/path`（去除 userinfo、query、fragment），完整 URL 只留 16 位
`url_digest`；保留锚点文字、编辑原因、系统审核原因、决定码、拒绝来源、回调
轨迹与审批记录。`ReceiptStore`（`notify_receipt/store.py`）支持按 article_id、
stage、action_id、kind、route、decision、reject_source、host、rendered_as_link
组合查询，并可 `save_json/load_json` 作为发布系统的收据 feed。

## 本地域名示例文章与对比结果

文章定义在 `notify_receipt/scenario.py`，全部 http(s) 主机均为完全本地/保留
域名：`notice.notify.local`、`status.alert.localhost`、`review.docs.test`、
`archive.notify.local`、`track.third-party.test`。运行 demo 后产物在
`artifacts/`（已加入 `.gitignore`）：

- `artifacts/preview.html` / `artifacts/published.html`：预审与发布的最终序列化 HTML；
- `artifacts/comparison.md` / `comparison.json`：逐链接的可点击文字与审核原因对比；
- `artifacts/receipts.json`：两阶段收据快照；`artifacts/edge_cases.json`：边缘用例。

本次数据的结果：预审可点击文字为 `查看取件详情`、
`https://status.alert.localhost/incident/20261203`、`2025 年 12 月归档`（3 个）；
发布可点击文字只剩前两个（2 个）。第 4 条归档链接预审待审批、发布因审批
`APR-20261203-02` 被 `reviewer-lin` 拒绝而降级为纯文本；第 3/5/6 条分别由
`EditorReasonGate`（缺原因）、`LocalDomainAllowlist`（域名不在本地白名单）、
`ProtocolSafetyCallback`（`javascript:` 协议）拒绝，来源均写入收据。

## 边缘情况

- 空文本：`Linker.linkify('')` 直接返回 `''`，收据 0 动作、摘要全零；
- 纯标点（`……！！？？??? ... ,,, ——`）：URL 正则不命中、无 `<a>`，输出不变、0 动作；
- 已有链接：只走 `is_new=False` 的回调路径，不被 linkifier 重复包裹；无原因的
  已有外链被 `EditorReasonGate` 拒绝并保留原文文本；带原因且审批通过的自引用
  URL 文本最终仍只有一个锚点。

## 运行方式

```sh
# 生成 artifacts/ 下的全部对比与收据
.venv/bin/python -m notify_receipt demo --out artifacts

# 查询发布阶段被拒绝的动作
.venv/bin/python -m notify_receipt query \
  --store artifacts/receipts.json --stage publish --decision rejected

# 运行新增测试（标准环境）
.venv/bin/python -m pytest tests/test_notify_receipt.py -q
```

在本工作区的沙箱里 pytest 9 会向上遍历父目录而父目录不可 stat，验证时使用：

```sh
.venv/bin/python -m pytest tests/test_notify_receipt.py -q \
  -p no:asyncio --confcutdir=tests
```

当前结果：新增 11 个测试全部通过；仓库全套 `tests/` 为 447 passed、
1 skipped、3 xfailed。

## 代码结构

- `notify_receipt/model.py`：收据/动作/回调决策/审批台账数据模型与脱敏；
- `notify_receipt/chain.py`：多回调记录链与四类闸门；
- `notify_receipt/pipeline.py`：Linker + 最终 clean + 锚点对账；
- `notify_receipt/store.py`：查询与 JSON 持久化；
- `notify_receipt/scenario.py`：本地域名文章、审批计划与对比报告；
- `notify_receipt/demo.py`：预审→查询→审批→发布的演示编排；
- `notify_receipt/__main__.py`：`demo` / `query` 命令行；
- `tests/test_notify_receipt.py`：需求覆盖测试。

## 程序化使用

```python
from notify_receipt import NotifyLinkPipeline, ReceiptStore, ApprovalLedger

pipeline = NotifyLinkPipeline()
preview = pipeline.process(body, article_id='ART-1', stage='preview')
store = ReceiptStore()
store.add(preview.receipt)
pending = store.query(article_id='ART-1', decision='pending_editor_approval')

ledger = ApprovalLedger()
for action in pending:
    ledger.record(action.action_id, 'approved', approver='lin',
                  reason='原因充分', record_id='APR-1')
published = pipeline.process(body, article_id='ART-1',
                             stage='publish', approvals=ledger)
```

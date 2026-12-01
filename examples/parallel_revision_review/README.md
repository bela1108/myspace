# 并行 STIX 修订本地复核小样

这两组小样演示同一条 `incident`（调查对象）被两个小组并行修订时的本地
提交复核：

- `auto_merge/`：左组修改 `description`，右组修改 `confidence`，字段互不
  影响，因此自动合并；已审批的 `relationship` 版本没有变化，旧签认继续有效。
- `resign_required/`：调查对象的两组字段修改仍可自动合并，但已审批的
  `relationship` 在并行期间被上游新版本替换。旧审批只绑定旧版本，不能迁移
  到新版本，复核结果给出阻塞性的 `re_sign` 动作。

每个目录中的文件：

- `submission.json`：复核输入，包含 `base`、`left`、`right`、可选的
  `upstream` 覆盖层以及 `approvals` 侧车记录。
- `review.json`：复核报告。
- `merged_bundle.json`：可安全合并时的合并结果。第二组仍会产出合并内容，
  但 `status` 为 `review_required`，在重新签认前不得提交。

## 复核入口

```bash
python -m stix2.review examples/parallel_revision_review/auto_merge/submission.json \
  --report /tmp/auto-review.json \
  --merged /tmp/auto-merged.json
```

第二组会以退出码 `2` 结束，报告中包含：

```json
{
  "status": "review_required",
  "merge": {"status": "clean"},
  "approvals": {
    "status": "resign_required",
    "resign_required": [
      {
        "reason": "relationship_version_superseded",
        "old_approval_migrated": false,
        "message": "旧审批无法迁移：已签认的关系版本 ... 已被 ... 替换，合并结果未复用旧签认，请对当前关系版本重新签认。"
      }
    ]
  },
  "required_actions": [
    {"action": "re_sign", "object_type": "relationship", "blocking": true}
  ]
}
```

## 合并规则

字段级三方合并以 `base` 为共同祖先：

- 两侧修改不同字段，或两侧写入相同值时，自动合并。
- 两侧修改同一字段但值不同时，记为冲突，不产出合并 bundle。
- 上游覆盖层与任一侧修改同一字段且值不同时，同样记为冲突。
- `id`、`type`、`spec_version`、`created` 不允许在修订中改变。
- 只要生成了新的调查对象版本，`modified` 会晚于所有输入版本。

审批记录绑定 `object_ref`、`object_modified`、内容 SHA-256、版本 token 和
签名。复核只复用与合并结果精确匹配的审批；被替换的关系版本会产生
`old_approval_migrated: false` 和重新签认要求。示例中的签名是确定性的内容
绑定；生产环境可传入 `--signing-key` 使用 HMAC，或接入组织自己的签名服务。

## 重新生成小样

```bash
python examples/parallel_revision_review/build_samples.py
```

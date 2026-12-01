# CFB 流许可跟随离线审查接口

本仓库在 olefile（CFB / Compound File Binary 解析库）之上新增了一套离线审查
接口，用来回答一个具体的许可溯源问题：

> 已发布报告的某个明确发布版允许使用某个 CFB 流；新版本把同一内容的流移进
> 另一个归属独立的 storage。许可是否跟随？同一内容出现两次（复制/共享）与真正
> 搬迁如何区分？最终只输出有许可的出处。

实现位于 olefile/license_review.py，配套一个最小确定性 CFB 写入器
olefile/cfb_writer.py（仅用于构造小流夹具，产物可被 olefile 正常读取）。

## 判定模型（三个锚点）

审查始终围绕三个锚点展开，并在报告中逐条给出中文解释与机器可读原因码：

1. 明确发布版：published.release（例如 report-2026.01），许可只对该发布版
   的锚点负责；
2. 目录原位置：published.original_path（例如 Reports/Shared/SharedNote），
   即在发布版 CFB 目录树中被授权的流位置；
3. 拥有者审批：ownership 归属登记给出每个 storage 的 owner，approvals 中
   必须存在一条来自候选位置所属 owner 的明确批准。

内容身份由流字节的 SHA-256 确定；bundle 可在 published.content_sha256 钉死
锚点哈希，不一致会直接抛出 GrantAnchorError。

## 拓扑分类：重复 vs 搬迁

对每个受审 CFB，引擎枚举全部流、计算哈希，并找出与锚点同内容的所有出现：

- unchanged：同内容只出现在目录原位置；
- duplicate：目录原位置仍保留同一内容，同时另有同内容副本——即
  “同一内容出现两次”的复制/共享，不是搬迁；
- moved：目录原位置缺失或内容已被替换，同内容出现在新目录——真正发生搬迁；
- missing：受审版本中找不到该内容。

注意：分类依据是“原位置是否仍持有同内容”的拓扑，而不是匹配到的数量本身。

## 许可是否跟随

- 发布锚点自身（发布版 CFB 的原位置流）：始终有许可，依据为
  published_report_grant:<release>；
- 目标版本中仍位于目录原位置且 storage 归属未变：发布授权沿原目录位置直接
  覆盖，依据含 directory_location_preserved；
- 目标位置位于其他 storage，或原位置归属已变更为独立 owner：必须有一条审批
  同时满足以下绑定，许可才随流跟随：
  - decision 为 approved（且未撤销、在有效期内）；
  - approval.owner 等于归属登记解析出的候选 storage owner；
  - approval.storage 是候选流路径的前缀；
  - content_sha256（若提供）与候选流一致；
  - source_path（若提供）等于发布目录原位置；
  - published_release / target_release（若提供）与受审信息一致。

不满足时该出处判为无许可，blockers 给出原因码（如
missing_explicit_owner_approval、approval_owner_mismatch、
approval_content_mismatch 等），并在 explanation 中给出中文说明。

报告的 licensed_sources 只包含 licensed=true 的出处；unlicensed_sources
列出被排除的出处。写入 --licensed-out 的 JSON 只保留有许可的出处。

## 内置标准场景（一个共享正常小流 + 一项明确批准）

运行演示生成并审查最小场景：

    .venv/bin/python scripts/license_review_demo.py

默认在仓库 review_demo/ 下生成：

- published_report_v1.cfb：明确发布版 report-2026.01，流位于
  Reports/Shared/SharedNote；
- new_report_v2.cfb：新版本 report-2026.02，原 Reports/Shared/ 已腾空，
  同一小流真正迁入独立归属 storage IndependentVault/Moved/SharedNote
  （owner 为 owner-indie-vault）；
- review_bundle.json：审查输入，含唯一一项明确批准 APPROVAL-032
  （由 owner-indie-vault 作出，绑定 storage、内容哈希、原位置与发布版）；
- review_report.json：完整结构化报告（拓扑、逐条判定、审批核对、总结）；
- licensed_sources.json：最终结果，仅有许可的两个出处——发布锚点与获批准的
  搬迁新出处；
- review_report.txt：中文可读审查报告。

该场景的预期结论：拓扑 moved；新出处凭 APPROVAL-032 获得许可；
summary.unlicensed_sources 为 0。

## CLI 用法

审查一个 bundle 并输出中文报告：

    .venv/bin/python -m olefile.license_review +        --bundle review_demo/review_bundle.json --format text

写出完整 JSON 报告与“仅有许可出处”文件，并在存在未许可出处时以退出码 3
失败：

    .venv/bin/python -m olefile.license_review +        --bundle review_bundle.json +        --report-out review_report.json +        --licensed-out licensed_sources.json +        --fail-on-unlicensed

仓库根目录还有一个便捷入口，行为与模块 CLI 相同：

    python license_review.py --bundle review_demo/review_bundle.json --format text

输入/数据错误（bundle 非法、产物缺失、锚点路径或哈希无法解析）输出到 stderr
并返回退出码 1；审查本身成功但存在未许可出处时，默认退出码 0，加
--fail-on-unlicensed 时返回 3。

## Bundle JSON 格式

顶层字段：

- schema：可选，建议 cfb-license-review-bundle/1；
- published（必填）：release、artifact（CFB 路径）、original_path，
  可选 content_sha256、owner、license；
- targets：受审版本列表，每项为路径字符串或 {release, artifact, label}；
- ownership：归属登记，可为
  [{"storage": "IndependentVault", "owner": "owner-..."}] 或
  {"IndependentVault": "owner-..."}；按最长前缀匹配解析流的 owner；
- approvals：批准记录列表，字段见上节绑定规则；
- options.now：可选 ISO 时间，用于审批有效期判定，保证离线结果确定。

相对路径一律相对于 bundle 文件所在目录解析。

## Python API

    from olefile.license_review import review_bundle, review_scenario, render_text

    report = review_bundle("review_demo/review_bundle.json")
    print(report.verdict)
    for source in report.licensed_sources:
        print(source.context, source.release, source.path, source.approval_id)
    print(render_text(report))

也可以不写 bundle，直接传路径：

    report = review_scenario(
        published_cfb="published_report_v1.cfb",
        published_release="report-2026.01",
        original_path="Reports/Shared/SharedNote",
        targets=[("report-2026.02", "new_report_v2.cfb")],
        ownership=[{"storage": "IndependentVault", "owner": "owner-indie-vault"}],
        approvals=[{"approval_id": "APPROVAL-032", "decision": "approved", ...}],
    )

ReviewReport.to_dict() 输出可 JSON 序列化的完整报告；
licensed_sources / unlicensed_sources 是过滤后的 SourceVerdict 列表。

## 测试

新增 tests/test_license_review.py（18 个用例）覆盖：

- CFB 写入器与 olefile 的 round-trip；
- 标准搬迁场景凭唯一明确批准跟随许可；
- 三副本重复拓扑被分类为 duplicate 而非 moved，未批准副本被排除；
- 无批准、owner 错配、内容哈希错配、发布版绑定错配、决定为 denied 时均不许可；
- 原位置缺失、哈希钉死不一致、CFB 产物缺失分别抛出对应错误；
- CLI JSON/text 输出、--fail-on-unlicensed 退出码、-m 与根 shim 子进程；
- 演示脚本端到端生成全部产物且 licensed_sources.json 只含有许可出处。

运行：

    .venv/bin/python -m pytest tests/test_license_review.py -q
    .venv/bin/python -m pytest tests -q

在本 worker 的受限沙箱中，pytest 按路径收集时会探测工作区父目录并被沙箱
拒绝；可改用包形式收集：

    .venv/bin/python -m pytest --pyargs tests.test_license_review -q
    .venv/bin/python -m pytest --pyargs tests -q

当前结果：新增 18 个用例全部通过；完整测试包 42 passed、2 skipped（上游既有
跳过项）。

## 文件清单

- olefile/license_review.py：审查接口、规则引擎、中文渲染与 CLI；
- olefile/cfb_writer.py：最小确定性 CFB 写入器（512 字节扇区 + 64 字节
  mini 扇区 + MiniFAT，仅支持 4096 字节以下小流）；
- tests/test_license_review.py：接口测试；
- scripts/license_review_demo.py：标准场景生成与运行脚本；
- license_review.py：仓库根便捷入口 shim；
- review_demo/：已生成的标准场景 CFB、bundle、完整报告与仅许可出处结果。

## 设计说明

- 全程离线、确定性：不发起任何网络请求；事实只来自本地 CFB 与 JSON bundle。
- CFB 格式不携带 storage owner 信息，因此“归属独立”由离线归属登记表达，
  拥有者审批是跨 storage 许可跟随的必要条件。
- 相同内容哈希只用于识别同一流，不构成跨归属的授权；授权链 = 明确发布版 +
  目录原位置 + 内容身份 + 匹配的拥有者明确批准。

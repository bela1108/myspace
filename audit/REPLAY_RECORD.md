# TUF 更新审计离线回放记录

本记录使用仓库内冻结的 python-tuf 7.0.1 源码与自带测试元数据，离线重建 TUF 顶层元数据验证链、一次成功更新前缀和一次目标元数据缺失终止回执。生成器为 audit/offline_replay.py，机器可读结果位于 audit/generated/。

## 1. 证据边界

- 当前工作区是 python-tuf 源码树，未发现题目所述的原始上传日志、打乱事件表、真实客户端缓存或 HTTP 访问日志。
- 因此，tests/repository_data/repository/metadata/ 是可重复的参考语料，不是真实事故现场证据。下文证明的是“在该少量本地元数据上，python-tuf 会形成哪些版本界限和终止状态”；不能把 fixture 的 v1 直接当作未知真实客户端的最终版本。
- 回放不访问网络。自定义 OfflineEvidenceFetcher 只读取本地元数据和目标文件，并把每次传输结果写入事件账本。
- HTTP 状态只描述一次取数结果；元数据是否可信由签名、角色密钥、版本单调性、过期时间和跨文件哈希/长度绑定决定。

## 2. python-tuf 验证顺序

TrustedMetadataSet 明确要求按以下顺序加载，且后续阶段必须以前一阶段的最终有效状态为前提：

1. root：初始化时先验证本地信任根自身签名；根轮换还要求新版本按旧根的 root 角色策略验证，并通过新根自签名和连续版本检查。
2. timestamp：最终根不能过期；timestamp 由当前 root 中的 timestamp 密钥验证；已有 timestamp 时检查版本不得回滚，并检查其承诺的 snapshot 版本不得回滚。
3. snapshot：先检查最终 timestamp 未过期；非本地可信快照必须通过 timestamp 中 snapshot.json 的长度和哈希校验，再由 root 的 snapshot 密钥验签；最后检查 snapshot 自身版本等于 timestamp 的 snapshot_meta.version。
4. targets：最终 snapshot 必须有效；snapshot 中必须存在 targets.json 的 MetaFile；数据先通过该 MetaFile 的长度/哈希校验，再由 root 的 targets 密钥验签；targets 版本必须等于 snapshot 记录的版本，且不能过期。
5. target file：下载后的目标内容必须通过 targets 中 TargetFile 的长度和哈希校验，之后才复制到目标路径。

关键实现位置：

- 顺序与中间元数据规则：tuf/ngclient/_internal/trusted_metadata_set.py:18
- Updater.refresh() 的调用顺序：tuf/ngclient/updater.py:174
- root bootstrap 与缓存根选择：tuf/ngclient/updater.py:139
- root 版本轮换与 403/404 探测终止：tuf/ngclient/updater.py:391
- timestamp 后加载 snapshot 的哈希绑定：tuf/ngclient/_internal/trusted_metadata_set.py:330
- snapshot 后加载 targets 的哈希、版本和过期检查：tuf/ngclient/_internal/trusted_metadata_set.py:427
- 目标文件哈希验证：tuf/ngclient/updater.py:297

## 3. 已复现的成功前缀

生成器先直接用 TrustedMetadataSet 按序验证四份本地元数据，再用真实 Updater.refresh() 和 download_target() 跑完整生命周期。两次结果一致。

### 3.1 版本与字节界限

| 阶段 | 已证明版本 | 原始文件 SHA-256 | 签名密钥 ID | 独立约束 |
| --- | ---: | --- | --- | --- |
| root | v1 | 9af8bb8e89b4d7a3dca37fd38f35770422cb97ad7c0a551f3d63e6496c63193c | 4e777de0d275f9d28588dd9a1606cc748e548f9e22b6795b7cb3f63f98035fcb | 本地 bootstrap；root 自签名通过；有效期到 2030-01-01T00:00:00Z |
| timestamp | v1 | 164c1be7c1501da44862f695fa4e0a5493ce0465515f3cb423f5ecdadf425536 | 8a1c4a3ac2d515dec982ba9910c5fd79b91ae57f625b9cff25d06bf0a61c1758 | root 的 timestamp 角色验签通过；承诺 snapshot.json v1、长度 515、SHA-256 8f88e2ba48b412c3843e9bb26e1b6f8fc9e98aceb0fbaa97ba37b4c98717d7ab |
| snapshot | v1 | 8f88e2ba48b412c3843e9bb26e1b6f8fc9e98aceb0fbaa97ba37b4c98717d7ab | 59a4df8af818e9ed7abe0764c0b47b4240952aa0d179b5b78346c470ac30278d | 与 timestamp 的长度/哈希和版本承诺完全一致；root 的 snapshot 角色验签通过；记录 targets.json v1 |
| targets | v1 | 415c9c2cf31827724e2f8f72a24e41fb6327e668761dcb401dddad6e0e1db5d3 | 65171251a9aff5a8b3143a813481cb07f6e0de4eb197c767837fe4491b739093 | 版本等于 snapshot 中 targets.json v1；root 的 targets 角色验签通过；未过期 |
| target file1.txt | 内容绑定 | 65b8c67f51c993d898250f40aa57a317d854900b3a04895464313e48785440da | 不适用 | targets 声明长度 31 和同一 SHA-256；下载后 verify_length_and_hashes 通过；副本保存在 audit/generated/verified-file1.txt |

因此，在该参考语料中可以证明的是一个闭合前缀：

root v1 -> timestamp v1 -> snapshot v1 -> targets v1 -> file1.txt 哈希匹配

这不是四个孤立版本号：timestamp 用哈希和版本把 snapshot 钉住，snapshot 用版本把 targets 钉住，root 用角色密钥把三个顶层角色的签名来源钉住。

### 3.2 生命周期事件顺序

成功回放的事件账本顺序为：

1. Updater 用本地 root.json 初始化 TrustedMetadataSet，root v1 自签名验证通过，并原子写入 root_history/1.root.json 与 root.json 符号链接。
2. root 轮换循环探测 2.root.json；离线 fetcher 返回 404，python-tuf 按“没有更新 root”处理并结束 root 轮换。该 404 不承担 root v1 的信任证明。
3. 读取并验证 timestamp.json，得到 timestamp v1，随后持久化非版本化 timestamp.json。
4. 读取并验证 snapshot.json：timestamp 中的哈希/长度先匹配，root 签名和版本检查后通过，随后持久化 snapshot.json。
5. 读取并验证 targets.json：snapshot 的 MetaFile 版本与 root 签名检查后通过，随后持久化 targets.json。
6. get_targetinfo("file1.txt") 在已验证 targets 中找到目标；download_target() 下载 31 字节并验证哈希，再复制到目标路径。

完整机器记录见 audit/generated/success-prefix.json，逐事件账本见 audit/generated/event-ledger.jsonl。

## 4. 一次终止回执

终止场景在同一链路上注入一个缺失：root、timestamp、snapshot 正常确认后，targets.json 的离线取数返回 404。

- 回执文件：audit/generated/termination-receipt.json
- 回执 ID：TUF-AUDIT-RCPT-b256725d6e812f1121d88cea
- 终止异常：tuf.api.exceptions.DownloadHTTPError
- HTTP 状态：404
- 终止阶段：Updater._load_targets -> remote targets.json fetch
- 终止进程内已确认角色：root v1、timestamp v1、snapshot v1
- 终止进程内未确认角色：targets
- 已落盘缓存：root.json 符号链接、root_history/1.root.json、timestamp.json、snapshot.json
- 未落盘：targets.json

回执中的关键状态可概括为：

    receipt_id=TUF-AUDIT-RCPT-b256725d6e812f1121d88cea
    termination=DownloadHTTPError(status_code=404, name=targets.json)
    trusted_versions={root:1, timestamp:1, snapshot:1}
    targets_confirmed=false
    preceding_confirmations=retained

这张回执证明：一次 targets 缺失只能终止 targets 阶段及后续目标安装，不能抹去此前已经通过密码学验证并进入 trusted set / 缓存的 root、timestamp、snapshot 确认。回执 ID 在重复运行生成器后保持稳定，因为它由场景、事件、异常和缓存清单的规范化哈希产生；文件中的 generated_at 会变化。

## 5. 打乱日志的离线重排规则

日志上传顺序不等于客户端验证顺序。恢复真实事件时，应把“传输记录”和“验证事实”分开，再按以下偏序重放：

1. 先找信任锚：bootstrap root 或历史已验证 root_history/N.root.json；不能用某个最终 HTTP 200 反推 root 可信。
2. root 轮换必须满足版本连续、旧 root 角色策略验签新 root、新 root 自签名。
3. root 最终未过期后，才允许接受 timestamp。
4. timestamp 的签名、版本单调性和 snapshot_meta 是下一层顺序的依据。
5. snapshot 必须匹配 timestamp 给出的长度/哈希/版本；否则即使 HTTP 200 且文件可解析，也不是最终有效 snapshot。
6. targets 必须匹配 snapshot 的 MetaFile 并由 root 指定的 targets 密钥验签；委托角色还要沿 targets delegation 图继续验证。
7. 目标内容只有在 TargetFile 长度/哈希匹配后才算更新成功。
8. 持久化位置可作为独立旁证：root 历史使用版本前缀，顶层 timestamp/snapshot/targets 使用非版本化文件名并原子替换；但缓存命中和远程下载路径仍需结合日志区分。

若上传日志中有乱序片段，应使用事件携带的角色、版本、文件哈希、请求 URL、异常类型和本地落盘清单建立约束，而不是按上传时间戳强行排序。缺失某条上传记录时，应把它标为“未观测”，不能把相邻事件或最终状态改写成该步骤已发生。

## 6. 现存证据不能确认的步骤

以下事项目前无法从工作区证据确认：

- 真实事故中的原始日志行、事件 ID、上传批次、时间戳、请求 URL、HTTP 状态和重试记录；题目只说明顺序被打乱，没有提供日志内容。
- “客户端最终停在某个版本”中的版本是应用版本、TUF 元数据版本、目标文件名还是日志系统版本；没有具体值和对应元数据。
- 乱序发生在客户端产生事件、日志采集、上传网络还是服务端归档阶段；无法判断是重复、丢失、时钟问题还是批量重排。
- 真实客户端的 root 来源是内置 bootstrap、缓存 root.json 还是某次 root 轮换；是否存在 root v2 或更高版本。
- 真实 timestamp/snapshot/targets 是本地缓存命中还是远程下载；是否经过代理、缓存或重试；实际字节是否与本仓库 fixture 相同。
- 真实客户端是否完成 targets 之后的委托元数据加载、目标文件下载、哈希验证、安装、重启或新版本激活。
- 日志上传回执是否对应客户端更新终止回执；两者可能是两个独立生命周期。

仓库中 tests/repository_data/client/test_repository1/metadata/current/role2.json 与 tests/repository_data/repository/metadata/role2.json 同为 role2 v1，但字节和签名内容不同；这说明仅看角色名和版本号不足以认定同一可信状态。本记录的成功前缀只覆盖顶层 targets.json 和 file1.txt，没有把 role1/role2 委托链当作已在本次顶层前缀中完成。

## 7. 与现有证据相容的终局可能性

| 可能终局 | 可证明边界 | 与当前材料的关系 |
| --- | --- | --- |
| targets 阶段终止 | root/timestamp/snapshot v1 已确认，targets 未接受 | 已由 termination-receipt.json 具体复现 |
| 完整顶层更新成功 | root/timestamp/snapshot/targets v1 和 file1 哈希匹配 | 已由 success-prefix.json 具体复现 |
| 乱序仅发生在日志上传 | 客户端实际可能已越过 fixture 的 v1，也可能完成委托和安装 | 与题目叙述相容，但缺少真实日志/元数据，不能判定 |
| 过期、回滚、哈希或签名失败 | 最后一个有效 trusted set 之前的确认仍保留；失败阶段之后无新可信状态 | python-tuf 有 ExpiredMetadataError、BadVersionNumberError、EqualVersionNumberError、LengthOrHashMismatchError 等路径，本次未注入这些分支 |
| 本地缓存命中后跳过远程请求 | 本地已验证元数据可直接成为当前状态；缺少 HTTP 事件不等于缺少验证 | _load_snapshot() 和 _load_targets() 都先尝试本地缓存，成功则不再下载 |
| root 轮换边界停止 | 最后一个已验证 root 版本仍是信任锚；版本化 root 探测 403/404 会结束轮换 | 本次离线假服务用 2.root.json 404 演示该控制流；真实 HTTP 状态不能单独证明仓库无更高 root |

## 8. 复现方法

在工作区根目录执行：

    PYTHONPATH=. .venv/bin/python audit/offline_replay.py

校验生成的 JSON：

    .venv/bin/python -m json.tool audit/generated/replay-record.json >/dev/null
    .venv/bin/python -m json.tool audit/generated/termination-receipt.json >/dev/null

产物：

- audit/offline_replay.py：离线回放生成器。
- audit/generated/replay-record.json：主回放记录，含证据清单、参考验证、成功生命周期和终止回执。
- audit/generated/success-prefix.json：成功前缀的完整机器记录。
- audit/generated/termination-receipt.json：终止回执。
- audit/generated/event-ledger.jsonl：规范化后的验证步骤与传输事件。
- audit/generated/verified-file1.txt：通过 TUF 哈希验证的目标副本。
- audit/generated/SHA256SUMS：本次生成产物的 SHA-256 清单；重新运行生成器会刷新记录和清单。

## 9. 审计结论

在现有材料范围内，能够严格重建的是一段可重复的 python-tuf 成功前缀和一张目标缺失终止回执：成功前缀证明 root/timestamp/snapshot/targets 均为 v1 且 file1.txt 哈希匹配；终止回执证明 targets 404 时，root、timestamp、snapshot v1 的独立确认和缓存仍然成立。

对于题目所述真实更新审计，不能从“客户端最终停在某版本”或最后一个 HTTP 状态反推 root、timestamp、targets 的可信来源，也不能把缺失日志片段之前的独立确认一并抹掉。下一步应收集真实客户端的 root.json/root_history/、timestamp.json、snapshot.json、targets.json、已下载目标、原始上传事件和异常栈，然后用同一顺序离线验签与绑定核对；在这些证据补齐前，真实案件的最终版本和终止阶段只能列为待确认可能性。

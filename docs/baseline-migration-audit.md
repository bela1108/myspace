# detect-secrets 离线基线迁移审计

## 1. 审计边界与输出约束

- 审计为只读、离线完成，不访问外部 secret store，不执行联网验证。
- 本报告及配套映射表只保留文件名、行号、检测类型、哈希前缀和长度分档，不复制任何原始值。
- 语料只来自本仓库上游 detect-secrets 自带的 `test_data/`、`tests/`、`testing/` 与 `docs/` 虚构测试串/示例；没有读取生产凭据。
- 结论是迁移审批建议，不是自动批准。安全组仍需用外部审批台账核对 `source_approval_id`。

## 2. 两个审阅代次

| 代号 | 基线文件 | 格式版本 | 生成时间 | 扫描根 | 条目/文件 |
|---|---|---|---|---|---|
| G0 | `test_data/baseline.file` | 0.14.2 | 2020-09-13T20:49:20Z | `test_data/` | 29 / 13 |
| G1 | `.secrets.baseline` | 1.5.0 | 2021-04-15T17:02:50Z | 仓库根 | 16 / 4 |

G2 是本次审计对 G0 的迁移投影：把 G0 的相对路径重定位到当前仓库的 `test_data/` 子树。G2 不是一次新的联网或生产扫描，只用于核对文件身份。

由于仓库只有一个冻结提交（`9f15942`），没有可用的 git rename 历史。文件身份按“路径归一化 + 内容哈希命中”核对，而不是按 inode 或 git rename 记录。

## 3. 身份与批准范围模型

detect-secrets 的条目身份是三元组：

```text
(normalized filename, type, hashed_secret)
```

行号不参与身份比较，见 `detect_secrets/core/potential_secret.py:54` 与 `docs/design.md:59`。因此：

- 同一文件内行号移动，不自动使旧审批失效。
- 同一哈希出现在另一个文件，是新的身份。
- 同一哈希在同一文件被另一个插件命中，也是新的身份，因为 `type` 不同。
- 只按哈希复用审批是错误的；必须同时核对文件名和用途/检测类型。

`SecretsCollection.merge()` 只在文件名仍存在且三元组命中时搬运 `is_secret` / `is_verified`，见 `detect_secrets/core/secrets_collection.py:92`。路径改名、跨文件复制和同文件跨类型复制都不会自动继承审批。

基线升级链 `v0_12` → `v1_0` → `v1_1` 只改 schema 和默认过滤器，不增加审批来源字段；见 `detect_secrets/core/baseline.py:117` 和 `detect_secrets/core/upgrades/`。

## 4. 批准来源核验结果

关键缺口：G0 的 29 条和 G1 的 16 条都没有 `is_secret` 字段；所有条目均为 `is_verified: false`。

因此：

- 基线本身没有记录“人工确认”的 true/false 决定。
- `is_verified: false` 只能说明没有外部验证，不能解释为人工拒绝。
- 本报告把 G0 条目的 `(filename, type, hash)` 作为“原始审批关系”（`source_approval_id`），但把审批决定标为 `NOT_RECORDED`。
- 如果安全组持有外部审批台账，必须按 `source_approval_id` 一一对齐后再执行迁移；仅凭基线不能证明“已批准”。
- 如果题设中的“人工确认”来自外部台账，本报告不否认该确认；`NOT_RECORDED` 只表示基线文件本身没有保存这个决定，需要安全组回填审批人、时间和代次。

## 5. 模拟短值批次

本次把“短值”定义为可从仓库虚构测试串恢复、长度不超过 15 字符的 G0 条目。共 8 条、6 个哈希：

| 原始 ID | G0 文件:行 | 检测类型 | 哈希前缀 | 恢复长度 | G2 目标 | 关系 |
|---|---|---|---|---|---|---|
| G0-002 | `config.ini:2` | Hex High Entropy String | `b5198bd9fe67` | 14 | `test_data/config.ini:2` | 同文件路径重定位 |
| G0-003 | `config.ini:2` | Secret Keyword | `b5198bd9fe67` | 14 | `test_data/config.ini:2` | 同文件路径重定位；同文件另一类型 |
| G0-004 | `config.ini:10` | Hex High Entropy String | `b1c6a9a65d29` | 10 | `test_data/config.ini:10` | 同文件路径重定位 |
| G0-006 | `config.yaml:3` | Hex High Entropy String | `5cbabd43e49a` | 11 | `test_data/config.yaml:3` | 同文件路径重定位 |
| G0-009 | `config.yaml:14` | Secret Keyword | `9e882e61ddaf` | 8 | `test_data/config.yaml:13` | 同文件路径重定位；行号 14→13 |
| G0-011 | `config2.yaml:2` | Secret Keyword | `9e882e61ddaf` | 8 | `test_data/config2.yaml:2` | 同文件路径重定位；与 G0-009 同哈希不同文件 |
| G0-023 | `sample.diff:10` | Hex High Entropy String | `e2a1cb4d8da9` | 10 | `test_data/sample.diff:10` | 同文件路径重定位 |
| G0-028 | `short_files/last_line.ini:5` | Hex High Entropy String | `0de9a11b3f37` | 15 | `test_data/short_files/last_line.ini:5` | 同文件路径重定位 |

说明：

- `9e882e61ddaf` 是 8 字符的 YAML 二进制标签语法标记，不是凭据内容；它同时出现在两个不同用途的 YAML 配置和 YAML 转换器测试源码中。
- G0-002 与 G0-003 是同文件、同哈希、不同检测类型；G0-009 与 G0-011 是同哈希、不同类型文件。两种情况都不能用一条审批覆盖。
- 另有 G0-007、G0-013、G0-018、G0-027 四条已找不到同哈希目标，不能证明仍属于“已确认短值批次”，按退役/重审处理（见第 8 节）。

## 6. 同文件改名与路径重定位

G0 的文件名相对于 `test_data/` 根生成；合并到当前仓库后，同一文件身份变成 `test_data/<原路径>`。这属于“同文件改名/路径重定位”，不是值复制。

没有观察到 basename 变化的历史 rename；由于只有冻结提交，能确认的是子树合并导致的路径前缀重定位。两类情况都按“同一内容身份、不同路径”处理。

核对结果：G0 的 29 条中有 25 条在同一内容身份的目标路径上仍能命中同哈希；8 条短值全部属于这一类。

处理规则：

- 只要 `(归一化文件名, type, hash)` 不变，旧审批可以按 `source_approval_id` 重新锚定；行号变化不构成新身份。
- 但必须用目标文件的实际内容命中哈希，不能只信旧行号。
- G1 的过滤器 `detect_secrets.filters.regex.should_exclude_file` 使用 `test*` 模式，因此这 8 条短值都没有进入 `.secrets.baseline`。它们当前处于“被过滤器排除”的状态，而不是“已被新基线批准”。
- 如果以后放宽 `test*` 过滤，只能按已核对的三元组重新引入；不能因为哈希相同就整批放行。

行号移动样例（只列变化项）：

| 原始 ID | G0 行 | G2 行 | 说明 |
|---|---|---|---|
| G0-008 | `config.yaml:14` | `config.yaml:13` | 行号移动，三元组不变 |
| G0-009 | `config.yaml:14` | `config.yaml:13` | 行号移动，三元组不变 |
| G0-012 | `each_secret.py:3` | `each_secret.py:4` | 行号移动 |
| G0-014/015 | `each_secret.py:4` | `each_secret.py:5` | 行号移动 |
| G0-016 | `each_secret.py:5` | `each_secret.py:6` | 行号移动 |
| G0-017 | `each_secret.py:8` | `each_secret.py:9` | 行号移动 |

## 7. 值被复制到其他用途

### 7.1 短值批次中的跨用途复制

`9e882e61ddaf`（8 字符 YAML 语法标记）出现在：

| 目标 | 与原始批准的关系 | 结论 |
|---|---|---|
| `test_data/config.yaml:13` | G0-009 同文件同类型 | 可按三元组承接 G0-009 的审批关系 |
| `test_data/config2.yaml:2` | G0-011 同文件同类型，但与 G0-009 是不同文件/用途 | 只能承接 G0-011；不能承接 G0-009 |
| `tests/transformers/yaml_transformer_test.py:19` | 无 G0 原始条目 | 新用途，必须重新审查 |
| `tests/transformers/yaml_transformer_test.py:20` | 无 G0 原始条目 | 新用途，必须重新审查 |
| `tests/transformers/yaml_transformer_test.py:21` | 无 G0 原始条目 | 新用途，必须重新审查 |

### 7.2 长值/其他值的代表性跨用途复制

| 原始 ID | 目标 | 目标用途 | 结论 |
|---|---|---|---|
| G0-001 | `docs/design.md:200`（即 G1-016） | 文档中的配置示例 | 跨文件复制，现为 G1 未审批条目，需重审 |
| G0-001 | `docs/design.md:231` | 文档示例，且带 allowlist 注释 | 不在 G1；不能借用 G0 审批 |
| G0-001 | `testing/custom_filters.py:2` | 测试过滤器的比较值 | 不在 G1；新用途 |
| G0-005 | `test_data/config.yaml:12`、`:16` | 另一用途的 allowlist/ID 测试配置 | 跨文件复制；即使同属测试数据，也不能借用 G0-005 |
| G0-017 | `tests/plugins/aws_key_test.py:12` | 测试常量 | 跨文件复制；需重审 |
| G0-019 | `tests/plugins/high_entropy_strings_test.py:15` | 测试参数 | 跨文件复制；需重审 |
| G0-020 | `detect_secrets/plugins/private_key.py:47`（即 G1-003） | 私钥检测器的规则字符串 | 同哈希/同类型但不同文件；这是规则，不是私钥，需重审 |
| G0-024 | `test_data/config2.yaml:1`、`tests/core/baseline_test.py:66`、`:76`、`tests/filters/gibberish_filter_test.py:42`、`tests/plugins/high_entropy_strings_test.py:11` | 注释、测试夹具、测试参数 | 多个新用途；均不能借用 G0-024 |

结论：哈希相同只说明“值相同”，不说明“批准范围相同”。跨文件复制、跨类型命中、以及规则/测试/文档用途，都必须单独重审。

## 8. 退役条目

以下 G0 条目在当前仓库中找不到同哈希目标，原审批范围不能平移到任何新条目：

| 原始 ID | G0 文件:行 | 类型 | 哈希前缀 | 处理 |
|---|---|---|---|---|
| G0-007 | `config.yaml:4` | Hex High Entropy String | `9080e79e67d9` | 退役；如当前同路径出现新哈希，按新条目重审 |
| G0-013 | `each_secret.py:3` | Secret Keyword | `1bc97f6cb10c` | 退役；原行已无同哈希 |
| G0-018 | `each_secret.py:8` | Secret Keyword | `abc87b1a41af` | 退役；原行已无同哈希 |
| G0-027 | `short_files/first_line.php:1` | Secret Keyword | `27537b9a43d6` | 退役；当前同路径仍是另一哈希，必须作为新条目重审 |

## 9. 给安全组的一一映射

完整机器可读映射见 `docs/baseline-migration-approval-map.csv`。每行只有一个 `target_id` 和一个 `source_approval_id`；新增用途写 `NONE`，避免把“相关”误写成“已批准”。

映射摘要：

- 25 条同文件重定位目标：`T-S01` 至 `T-S08`（8 条短值），以及 `T-R01` 至 `T-R17`（其余 17 条）。
- 3 条 YAML 转换器测试目标：`T-S09` 至 `T-S11`，`source_approval_id = NONE`；它们只与 G0-009/G0-011 发生哈希碰撞。
- 13 条跨用途目标：`T-C01` 至 `T-C13`，每行只对应一个原始 G0 ID，处理动作均为重新审查。
- 4 条退役原始条目：`T-N01` 至 `T-N04`，目标为 `NONE`。

合计 45 行，覆盖 29 条 G0 原始条目（25 条重定位 + 4 条退役）以及 16 个跨用途/新用途重审目标。

### 9.1 重新审查条目（摘要）

| 目标 ID | 目标 | 类型/用途 | 原始审批 ID | 关系 | 动作 |
|---|---|---|---|---|---|
| T-S01 | `test_data/config.ini:2` | Hex High Entropy String | G0-002 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S02 | `test_data/config.ini:2` | Secret Keyword | G0-003 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S03 | `test_data/config.ini:10` | Hex High Entropy String | G0-004 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S04 | `test_data/config.yaml:3` | Hex High Entropy String | G0-006 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S05 | `test_data/config.yaml:13` | Secret Keyword | G0-009 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S06 | `test_data/config2.yaml:2` | Secret Keyword | G0-011 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S07 | `test_data/sample.diff:10` | Hex High Entropy String | G0-023 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S08 | `test_data/short_files/last_line.ini:5` | Hex High Entropy String | G0-028 | 同文件重定位 | 待台账确认后承接三元组 |
| T-S09 | `tests/transformers/yaml_transformer_test.py:19` | YAML 转换器测试 | NONE | 仅哈希碰撞 | 新用途重审 |
| T-S10 | `tests/transformers/yaml_transformer_test.py:20` | YAML 转换器测试 | NONE | 仅哈希碰撞 | 新用途重审 |
| T-S11 | `tests/transformers/yaml_transformer_test.py:21` | YAML 转换器测试 | NONE | 仅哈希碰撞 | 新用途重审 |
| T-C01 | `docs/design.md:200`（G1-016） | 文档示例 | G0-001 | 跨文件复制 | 重审；当前未审批 |
| T-C02 | `detect_secrets/plugins/private_key.py:47`（G1-003） | 检测器规则 | G0-020 | 跨文件复制 | 重审；当前未审批 |
| T-C03 | `docs/design.md:231` | 文档示例/allowlist | G0-001 | 跨文件复制 | 复核；不能借用审批 |
| T-C04 | `testing/custom_filters.py:2` | 测试过滤器 | G0-001 | 跨文件复制 | 复核；不能借用审批 |
| T-C05 | `test_data/config.yaml:12` | allowlist 配置 | G0-005 | 跨文件复制 | 重审 |
| T-C06 | `test_data/config.yaml:16` | ID/allowlist 配置 | G0-005 | 跨文件复制 | 重审 |
| T-C07 | `tests/plugins/aws_key_test.py:12` | 测试常量 | G0-017 | 跨文件复制 | 重审 |
| T-C08 | `tests/plugins/high_entropy_strings_test.py:15` | 测试参数 | G0-019 | 跨文件复制 | 重审 |
| T-C09 | `test_data/config2.yaml:1` | 注释中的值 | G0-024 | 跨文件复制 | 重审 |
| T-C10 | `tests/core/baseline_test.py:66` | 测试夹具 | G0-024 | 跨文件复制 | 重审 |
| T-C11 | `tests/core/baseline_test.py:76` | 测试夹具 | G0-024 | 跨文件复制 | 重审 |
| T-C12 | `tests/filters/gibberish_filter_test.py:42` | 测试参数 | G0-024 | 跨文件复制 | 重审 |
| T-C13 | `tests/plugins/high_entropy_strings_test.py:11` | 测试参数 | G0-024 | 跨文件复制 | 重审 |

上表只列短值与跨用途目标；其余 17 条同文件重定位目标 `T-R01` 至 `T-R17` 见 CSV 与附录 A。

### 9.2 退役条目

| 目标 ID | 原始审批 ID | 原位置 | 类型 | 动作 |
|---|---|---|---|---|
| T-N01 | G0-007 | `config.yaml:4` | Hex High Entropy String | 关闭原审批；当前同路径有变化则新审 |
| T-N02 | G0-013 | `each_secret.py:3` | Secret Keyword | 关闭原审批；当前同路径有变化则新审 |
| T-N03 | G0-018 | `each_secret.py:8` | Secret Keyword | 关闭原审批；当前同路径有变化则新审 |
| T-N04 | G0-027 | `short_files/first_line.php:1` | Secret Keyword | 关闭原审批；当前同路径是另一哈希，必须新审 |

## 10. G1 基线的原始关系

G1 的 16 条中，只有 2 条能追到 G0 原始条目：

- `G1-003` `detect_secrets/plugins/private_key.py:47` → G0-020（跨文件复制，不作为同文件重定位）。
- `G1-016` `docs/design.md:200` → G0-001（跨文件复制，不作为同文件重定位）。

其余 14 条没有 G0 原始关系，属于 G1 自身的新条目，需按普通基线审查处理：

| G1 ID | 文件:行 | 类型 | 哈希前缀 | 原始审批 |
|---|---|---|---|---|
| G1-001 | `detect_secrets/plugins/private_key.py:45` | Private Key | `daefe0b4345a` | NONE |
| G1-002 | `detect_secrets/plugins/private_key.py:46` | Private Key | `f0778f3e140a` | NONE |
| G1-004 | `detect_secrets/plugins/private_key.py:48` | Private Key | `4ada9713ec27` | NONE |
| G1-005 | `detect_secrets/plugins/private_key.py:49` | Private Key | `1348b145fa1a` | NONE |
| G1-006 | `detect_secrets/plugins/private_key.py:50` | Private Key | `be4fc4886bd9` | NONE |
| G1-007 | `detect_secrets/plugins/private_key.py:51` | Private Key | `9279619d0c9a` | NONE |
| G1-008 | `detect_secrets/plugins/private_key.py:52` | Private Key | `11200d1bf5e1` | NONE |
| G1-009 | `detect_secrets/plugins/twilio.py:17` | Twilio API Key | `34c2246140bc` | NONE |
| G1-010 | `docs/audit.md:25` | Hex High Entropy String | `63e1b8ad9e94` | NONE |
| G1-011 | `docs/audit.md:25` | Secret Keyword | `63e1b8ad9e94` | NONE |
| G1-012 | `docs/audit.md:180` | JSON Web Token | `d6b66ddd9ea7` | NONE |
| G1-013 | `docs/audit.md:183` | Secret Keyword | `d6b66ddd9ea7` | NONE |
| G1-014 | `docs/design.md:53` | Hex High Entropy String | `2785b2a1c217` | NONE |
| G1-015 | `docs/design.md:53` | Secret Keyword | `2785b2a1c217` | NONE |

同文件/同哈希的多类型簇（G1-010/011、G1-012/013、G1-014/015）各自是独立审批范围；若外部台账只覆盖其中一个类型，另一个仍是未审批。

## 11. 附录 A：G0 全量 29 条范围核对

| 原始 ID | G0 文件:行 | 类型 | 哈希前缀 | 主要目标/状态 | 关系 |
|---|---|---|---|---|---|
| G0-001 | `config.env:1` | Base64 High Entropy String | `513e0a36963a` | `test_data/config.env:1` | 重定位；另有 §7.2 跨用途复制 |
| G0-002 | `config.ini:2` | Hex High Entropy String | `b5198bd9fe67` | `test_data/config.ini:2` | 重定位 |
| G0-003 | `config.ini:2` | Secret Keyword | `b5198bd9fe67` | `test_data/config.ini:2` | 重定位；独立类型范围 |
| G0-004 | `config.ini:10` | Hex High Entropy String | `b1c6a9a65d29` | `test_data/config.ini:10` | 重定位 |
| G0-005 | `config.md:10` | Base64 High Entropy String | `5343820d9546` | `test_data/config.md:10` | 重定位；另有 §7.2 跨用途复制 |
| G0-006 | `config.yaml:3` | Hex High Entropy String | `5cbabd43e49a` | `test_data/config.yaml:3` | 重定位 |
| G0-007 | `config.yaml:4` | Hex High Entropy String | `9080e79e67d9` | NONE | 退役 |
| G0-008 | `config.yaml:14` | Base64 High Entropy String | `10ab7ab9856a` | `test_data/config.yaml:13` | 重定位；行号 14→13 |
| G0-009 | `config.yaml:14` | Secret Keyword | `9e882e61ddaf` | `test_data/config.yaml:13` | 重定位；另有 §7.1 跨用途复制 |
| G0-010 | `config2.yaml:2` | Hex High Entropy String | `e278763134b8` | `test_data/config2.yaml:2` | 重定位 |
| G0-011 | `config2.yaml:2` | Secret Keyword | `9e882e61ddaf` | `test_data/config2.yaml:2` | 重定位；独立文件范围 |
| G0-012 | `each_secret.py:3` | Base64 High Entropy String | `1ca6beea06a8` | `test_data/each_secret.py:4` | 重定位；行号 3→4 |
| G0-013 | `each_secret.py:3` | Secret Keyword | `1bc97f6cb10c` | NONE | 退役 |
| G0-014 | `each_secret.py:4` | Hex High Entropy String | `871deb5e9ff5` | `test_data/each_secret.py:5` | 重定位；行号 4→5 |
| G0-015 | `each_secret.py:4` | Secret Keyword | `871deb5e9ff5` | `test_data/each_secret.py:5` | 重定位；独立类型范围 |
| G0-016 | `each_secret.py:5` | Basic Auth Credentials | `99b5e14eaf6b` | `test_data/each_secret.py:6` | 重定位；行号 5→6 |
| G0-017 | `each_secret.py:8` | Base64 High Entropy String | `d70eab08607a` | `test_data/each_secret.py:9` | 重定位；另有 §7.2 跨用途复制 |
| G0-018 | `each_secret.py:8` | Secret Keyword | `abc87b1a41af` | NONE | 退役 |
| G0-019 | `files/file_with_secrets.py:3` | Base64 High Entropy String | `262547656a76` | `test_data/files/file_with_secrets.py:3` | 重定位；另有 §7.2 跨用途复制 |
| G0-020 | `files/private_key:1` | Private Key | `27c6929aef41` | `test_data/files/private_key:1` | 重定位；另有 §7.2 跨用途复制 |
| G0-021 | `files/tmp/file_with_secrets.py:3` | Hex High Entropy String | `88aa1a600b44` | `test_data/files/tmp/file_with_secrets.py:3` | 重定位 |
| G0-022 | `files/tmp/file_with_secrets.py:3` | Hex High Entropy String | `eb33f663e25e` | `test_data/files/tmp/file_with_secrets.py:3` | 重定位；同行另一哈希 |
| G0-023 | `sample.diff:10` | Hex High Entropy String | `e2a1cb4d8da9` | `test_data/sample.diff:10` | 重定位 |
| G0-024 | `sample.diff:34` | Hex High Entropy String | `a539bed96675` | `test_data/sample.diff:34` | 重定位；另有 §7.2 跨用途复制 |
| G0-025 | `sample.diff:72` | Hex High Entropy String | `b5ce08435844` | `test_data/sample.diff:72` | 重定位 |
| G0-026 | `sample.diff:72` | Secret Keyword | `b5ce08435844` | `test_data/sample.diff:72` | 重定位；独立类型范围 |
| G0-027 | `short_files/first_line.php:1` | Secret Keyword | `27537b9a43d6` | NONE | 退役；当前同路径为另一哈希 |
| G0-028 | `short_files/last_line.ini:5` | Hex High Entropy String | `0de9a11b3f37` | `test_data/short_files/last_line.ini:5` | 重定位 |
| G0-029 | `short_files/middle_line.yml:4` | Base64 High Entropy String | `66e02bb499b2` | `test_data/short_files/middle_line.yml:4` | 重定位 |

## 12. 安全组签核清单

1. 用外部审批台账补齐 G0 每个 `source_approval_id` 的审批人、时间、代次和决定；基线本身不足以证明“人工确认”。
2. `REBASE` 行只在归一化文件名、类型、哈希三者全等时承接；不要按行号或只看哈希。
3. `COPY` 行一律新审；不能把原文件的批准复制到另一个文件或另一个检测类型。
4. `STALE` 行关闭原审批；当前同路径的新哈希按新条目处理。
5. 保持 `test*` 过滤器，或为短值测试串建立显式测试夹具审批台账；不要靠放宽过滤器批量放行。
6. 工单和报表只引用 `target_id` / `source_approval_id` / 哈希前缀，不回传原始值。

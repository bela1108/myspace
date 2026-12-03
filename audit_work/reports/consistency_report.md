# Signed JSON 离线一致性校对报告

- 任务标识：`ds20261203-myspace-py130-066`
- 生成时间：2026-12-04T03:06:30+08:00（Asia/Shanghai）
- 运行方式：**纯离线**；仅读取工作区内证据文件与临时测试密钥，未访问网络
- 校对工具：`investigation_audit`（规范编码与验签复用 `canonicaljson` + `signedjson` + PyNaCl Ed25519）
- 信任锚：签发实体 `evidence-issuer`，密钥标识 `ed25519:temp-test-066`，公钥指纹 `sha256:e22d79af22e790c126c7b322008430cf`
- 密钥性质：临时测试密钥（ephemeral test key），由 fixtures 每次重建时随机生成；仅用于本次离线一致性演示，不得用于任何真实材料。

## 一、结论总览

| 案例 | 场景 | 外部载体层 | 规范对象层 | 签名核验 | 声明材料 | 最终判定 |
| --- | --- | --- | --- | --- | --- | --- |
| case_01_consistent_pair | 两份相同证明（载体/unsigned 差异） | `CARRIER_UNSIGNED_FIELDS_DIFFER` | `CANONICAL_OBJECT_IDENTICAL` | `SIGNATURE_VALID_FOR_BOTH_COPIES` | `DECLARED_MATERIALS_COMPLETE` | **一致·可采信** |
| case_02_approval_changed | 批准字段篡改对照（签名不可沿用） | `CARRIER_PROTECTED_CONTENT_DIFFERS` | `CANONICAL_OBJECT_DIFFERS` | `SIGNATURE_VALID_FOR_BASE_COPY_ONLY` | `DECLARED_MATERIALS_COMPLETE` | **不能沿用签名** |
| case_03_materials_incomplete | 声明材料不全（MAT-003 未送达） | `CARRIER_UNSIGNED_FIELDS_DIFFER` | `CANONICAL_OBJECT_IDENTICAL` | `SIGNATURE_VALID_FOR_BOTH_COPIES` | `DECLARED_MATERIALS_INCOMPLETE` | **声明材料不全** |

## 二、三类差异的区分口径

1. **外部载体不同**：原始文件的缩进、属性顺序、Unicode 转义、末尾换行或字节长度不同；若解析后的语义内容一致（差异最多落在不参与签名的 `unsigned`），则不影响签名效力。
2. **签名适用的规范对象不同**：剔除 `signatures` 与 `unsigned` 后的规范 JSON 摘要不一致，说明签名覆盖的受保护字段（如批准字段）被改动；旧签名只绑定旧规范对象，不能迁移到新对象。
3. **声明材料不全**：签名内 `materials` 声明了材料路径与 SHA-256，但随案 bundle 缺少文件、字节不一致或摘要不匹配；该问题与签名是否有效相互独立，需单独补送。

报告对隐藏/敏感字段只记录 JSON 路径、类型与 SHA-256 摘要，**不复述任何字段原值**；签名值仅展示指纹前缀，私钥材料不进入报告。

## 三、逐案明细

### 两份相同证明（载体/unsigned 差异）

- 案例编号：`case_01_consistent_pair`
- 副本 A：`stage_1_archive.json`（1660 字节，原始 SHA-256 `8656d9fb1a7b…`）
- 副本 B：`stage_2_review.json`（2242 字节，原始 SHA-256 `a8174a4f3a29…`）
- 签发实体：`evidence-issuer`；签名密钥标识：`ed25519:temp-test-066`

**1) 外部载体层** — 判定 `CARRIER_UNSIGNED_FIELDS_DIFFER`

| 载体属性 | 副本 A | 副本 B |
| --- | --- | --- |
| 缩进 | `2` | `4` |
| 根对象属性顺序 | `proof_type, schema_version, task_id, case_ref, case_id, title, issued_by, issued_at, approval, materials, sealed, signatures, unsigned` | `approval, case_id, case_ref, issued_at, issued_by, materials, proof_type, schema_version, sealed, signatures, task_id, title, unsigned` |
| 非 ASCII 转义 | `否` | `是` |
| 含原始 UTF-8 字符 | `是` | `否` |
| 末尾换行 | `是` | `是` |
| 键序非字典序对象数 | `6` | `0` |

- 载体属性差异：缩进 2 -> 4
- 载体属性差异：根对象属性顺序不同
- 载体属性差异：非 ASCII 编码方式不同（原始 UTF-8 与 \uXXXX 转义）
- 载体属性差异：键序被重排的对象数 6 -> 0
- 载体属性差异：字节长度 1660 -> 2242
- 解析后仅 "unsigned" 未保护字段存在 7 处差异；该字段不参与签名规范对象

**2) 签名适用的规范对象层** — 判定 `CANONICAL_OBJECT_IDENTICAL`

- 规范对象 = 文档剔除 `signatures` 与 `unsigned` 后，经 `canonicaljson.encode_canonical_json`（键排序、紧凑分隔、UTF-8）编码的字节。
- 规范对象摘要 A：`d0675c8de795a69c`
- 规范对象摘要 B：`d0675c8de795a69c`
- 规范对象是否一致：**是**；受保护字段差异 0 处，`unsigned` 差异 7 处。

受保护（签名覆盖）字段差异：

- 无差异。

未保护 `unsigned` 字段差异（不影响签名有效性）：

| JSON 路径 | 操作 | 变更前 | 变更后 |
| --- | --- | --- | --- |
| `/unsigned/carrier_note` | removed | `"按导出工具默认 2 空格缩进、原始 UTF-8 写出"` | `null` |
| `/unsigned/copied_at` | changed | `"2026-12-04T09:40:00+08:00"` | `"2026-12-04T10:05:00+08:00"` |
| `/unsigned/extra_carrier_tag` | added | `null` | `"re-transcribed"` |
| `/unsigned/operator` | changed | `"archive-bot"` | `"review-clerk"` |
| `/unsigned/stage` | changed | `"preservation_stage_1"` | `"preservation_stage_2"` |
| `/unsigned/stage_name` | changed | `"环节一·原始归档导出"` | `"环节二·调查复核抄录"` |
| `/unsigned/transcription_note` | added | `null` | `"复核工具按 4 空格缩进、键名字典序与 ASCII 转义重排"` |

> 命中隐藏/敏感路径的取值已按脱敏策略替换为类型与摘要，报告不复述原值。

**3) 签名核验层** — 判定 `SIGNATURE_VALID_FOR_BOTH_COPIES`

- 副本 A 签名键：`ed25519:temp-test-066`；签名块与副本 B 逐字相同。
- 签名值指纹（SHA-256 前 16 位，不展开签名原文）：ed25519:temp-test-066→`sig:ba1127c4d2f4b3e5`

| 副本 | 验签结果 | 说明 |
| --- | --- | --- |
| A (`stage_1_archive.json`) | 通过 | Ed25519 签名有效 |
| B (`stage_2_review.json`) | 通过 | Ed25519 签名有效 |

**4) 声明材料层** — 判定 `DECLARED_MATERIALS_COMPLETE`

| 材料 ID | 声明路径 | 状态 | 实际字节 | 摘要核对 |
| --- | --- | --- | --- | --- |
| `MAT-001` | `MAT-001_handover_list.txt` | 到位且摘要匹配 | 331 | 匹配 |
| `MAT-002` | `MAT-002_copy_checksums.txt` | 到位且摘要匹配 | 362 | 匹配 |


**隐藏字段脱敏记录**（报告不复述原值）：

- 路径 `/sealed`：类型 `dict`，内容摘要 `940dbb3fbd8e`，策略：path_and_digest_only

**最终判定：一致·可采信**

> 两份文件是同一份签名证明的不同保存载体：差异仅为缩进、属性顺序、编码与未受保护的 unsigned 字段；签名覆盖的规范对象摘要一致，两份副本均验签通过，声明材料齐全。一致性成立，签名可在两份副本上沿用。

- 签名沿用结论：`allowed_for_both_carriers`
- 处置建议：可按同一证明归档；建议同时留存两份原始文件及其 SHA-256 作为载体链记录。
- 自检期望判定 `VERDICT_SAME_PROOF_CONSISTENT`：符合

### 批准字段篡改对照（签名不可沿用）

- 案例编号：`case_02_approval_changed`
- 副本 A：`genuine_approval.json`（1655 字节，原始 SHA-256 `f9ca9d6dd280…`）
- 副本 B：`approval_modified.json`（1655 字节，原始 SHA-256 `806b018cafe4…`）
- 签发实体：`evidence-issuer`；签名密钥标识：`ed25519:temp-test-066`

**1) 外部载体层** — 判定 `CARRIER_PROTECTED_CONTENT_DIFFERS`

| 载体属性 | 副本 A | 副本 B |
| --- | --- | --- |
| 缩进 | `2` | `2` |
| 根对象属性顺序 | `proof_type, schema_version, task_id, case_ref, case_id, title, issued_by, issued_at, approval, materials, sealed, signatures, unsigned` | `proof_type, schema_version, task_id, case_ref, case_id, title, issued_by, issued_at, approval, materials, sealed, signatures, unsigned` |
| 非 ASCII 转义 | `否` | `否` |
| 含原始 UTF-8 字符 | `是` | `是` |
| 末尾换行 | `是` | `是` |
| 键序非字典序对象数 | `6` | `6` |

- 解析后的受保护内容存在 1 处差异（超出纯载体范围）

**2) 签名适用的规范对象层** — 判定 `CANONICAL_OBJECT_DIFFERS`

- 规范对象 = 文档剔除 `signatures` 与 `unsigned` 后，经 `canonicaljson.encode_canonical_json`（键排序、紧凑分隔、UTF-8）编码的字节。
- 规范对象摘要 A：`38b043a3541a8efc`
- 规范对象摘要 B：`4ce8de9580b2a3a9`
- 规范对象是否一致：**否**；受保护字段差异 1 处，`unsigned` 差异 0 处。

受保护（签名覆盖）字段差异：

| JSON 路径 | 操作 | 变更前 | 变更后 |
| --- | --- | --- | --- |
| `/approval/status` | changed | `"approved"` | `"rejected"` |

> 命中隐藏/敏感路径的取值已按脱敏策略替换为类型与摘要，报告不复述原值。

未保护 `unsigned` 字段差异（不影响签名有效性）：

- 无差异。

**3) 签名核验层** — 判定 `SIGNATURE_VALID_FOR_BASE_COPY_ONLY`

- 副本 A 签名键：`ed25519:temp-test-066`；签名块与副本 B 逐字相同。
- 签名值指纹（SHA-256 前 16 位，不展开签名原文）：ed25519:temp-test-066→`sig:e81231739adbc05c`

| 副本 | 验签结果 | 说明 |
| --- | --- | --- |
| A (`genuine_approval.json`) | 通过 | Ed25519 签名有效 |
| B (`approval_modified.json`) | 失败 | Unable to verify signature for evidence-issuer: <class 'nacl.exceptions.BadSignatureError'> Signature was forged or corrupt |

**4) 声明材料层** — 判定 `DECLARED_MATERIALS_COMPLETE`

| 材料 ID | 声明路径 | 状态 | 实际字节 | 摘要核对 |
| --- | --- | --- | --- | --- |
| `MAT-001` | `MAT-001_handover_list.txt` | 到位且摘要匹配 | 331 | 匹配 |
| `MAT-002` | `MAT-002_copy_checksums.txt` | 到位且摘要匹配 | 362 | 匹配 |


**隐藏字段脱敏记录**（报告不复述原值）：

- 路径 `/sealed`：类型 `dict`，内容摘要 `940dbb3fbd8e`，策略：path_and_digest_only

**最终判定：不能沿用签名**

> 两份副本的签名适用规范对象不同：受签名覆盖的字段已发生变化，第二份材料沿用第一份的签名后验签失败。结论：不能沿用签名；原签名只对改动前的规范对象有效，改动后的材料必须由签发方重新签名。

- 签名沿用结论：`forbidden`
- 处置建议：不得把原 signatures 块迁移到改后材料；应将改后材料退回签发方，由持有对应私钥的实体对新规范对象重新签名，并重新走离线核验。
- 自检期望判定 `VERDICT_CANONICAL_DIVERGENCE_SIGNATURE_NOT_REUSABLE`：符合

### 声明材料不全（MAT-003 未送达）

- 案例编号：`case_03_materials_incomplete`
- 副本 A：`stage_1_archive.json`（1888 字节，原始 SHA-256 `055ec25d2719…`）
- 副本 B：`stage_2_review.json`（2511 字节，原始 SHA-256 `59774593aa1d…`）
- 签发实体：`evidence-issuer`；签名密钥标识：`ed25519:temp-test-066`

**1) 外部载体层** — 判定 `CARRIER_UNSIGNED_FIELDS_DIFFER`

| 载体属性 | 副本 A | 副本 B |
| --- | --- | --- |
| 缩进 | `2` | `4` |
| 根对象属性顺序 | `proof_type, schema_version, task_id, case_ref, case_id, title, issued_by, issued_at, approval, materials, sealed, signatures, unsigned` | `approval, case_id, case_ref, issued_at, issued_by, materials, proof_type, schema_version, sealed, signatures, task_id, title, unsigned` |
| 非 ASCII 转义 | `否` | `是` |
| 含原始 UTF-8 字符 | `是` | `否` |
| 末尾换行 | `是` | `是` |
| 键序非字典序对象数 | `7` | `0` |

- 载体属性差异：缩进 2 -> 4
- 载体属性差异：根对象属性顺序不同
- 载体属性差异：非 ASCII 编码方式不同（原始 UTF-8 与 \uXXXX 转义）
- 载体属性差异：键序被重排的对象数 7 -> 0
- 载体属性差异：字节长度 1888 -> 2511
- 解析后仅 "unsigned" 未保护字段存在 7 处差异；该字段不参与签名规范对象

**2) 签名适用的规范对象层** — 判定 `CANONICAL_OBJECT_IDENTICAL`

- 规范对象 = 文档剔除 `signatures` 与 `unsigned` 后，经 `canonicaljson.encode_canonical_json`（键排序、紧凑分隔、UTF-8）编码的字节。
- 规范对象摘要 A：`e746b910aa3d5d84`
- 规范对象摘要 B：`e746b910aa3d5d84`
- 规范对象是否一致：**是**；受保护字段差异 0 处，`unsigned` 差异 7 处。

受保护（签名覆盖）字段差异：

- 无差异。

未保护 `unsigned` 字段差异（不影响签名有效性）：

| JSON 路径 | 操作 | 变更前 | 变更后 |
| --- | --- | --- | --- |
| `/unsigned/carrier_note` | removed | `"按导出工具默认 2 空格缩进、原始 UTF-8 写出"` | `null` |
| `/unsigned/copied_at` | changed | `"2026-12-04T09:40:00+08:00"` | `"2026-12-04T10:05:00+08:00"` |
| `/unsigned/extra_carrier_tag` | added | `null` | `"re-transcribed"` |
| `/unsigned/operator` | changed | `"archive-bot"` | `"review-clerk"` |
| `/unsigned/stage` | changed | `"preservation_stage_1"` | `"preservation_stage_2"` |
| `/unsigned/stage_name` | changed | `"环节一·原始归档导出"` | `"环节二·调查复核抄录"` |
| `/unsigned/transcription_note` | added | `null` | `"复核工具按 4 空格缩进、键名字典序与 ASCII 转义重排"` |

> 命中隐藏/敏感路径的取值已按脱敏策略替换为类型与摘要，报告不复述原值。

**3) 签名核验层** — 判定 `SIGNATURE_VALID_FOR_BOTH_COPIES`

- 副本 A 签名键：`ed25519:temp-test-066`；签名块与副本 B 逐字相同。
- 签名值指纹（SHA-256 前 16 位，不展开签名原文）：ed25519:temp-test-066→`sig:762eea4730dfabda`

| 副本 | 验签结果 | 说明 |
| --- | --- | --- |
| A (`stage_1_archive.json`) | 通过 | Ed25519 签名有效 |
| B (`stage_2_review.json`) | 通过 | Ed25519 签名有效 |

**4) 声明材料层** — 判定 `DECLARED_MATERIALS_INCOMPLETE`

| 材料 ID | 声明路径 | 状态 | 实际字节 | 摘要核对 |
| --- | --- | --- | --- | --- |
| `MAT-001` | `MAT-001_handover_list.txt` | 到位且摘要匹配 | 331 | 匹配 |
| `MAT-002` | `MAT-002_copy_checksums.txt` | 到位且摘要匹配 | 362 | 匹配 |
| `MAT-003` | `MAT-003_approval_trace.txt` | 缺失 | — | — |


**隐藏字段脱敏记录**（报告不复述原值）：

- 路径 `/sealed`：类型 `dict`，内容摘要 `940dbb3fbd8e`，策略：path_and_digest_only

**最终判定：声明材料不全**

> 两份副本仅存在外部载体与 unsigned 差异，规范对象一致且双副本验签通过；但签名声明的材料未全部到位：MAT-003(MAT-003_approval_trace.txt)。结论：证明签名本身有效、两副本同源，惟声明材料不全，材料链暂不完整。

- 签名沿用结论：`allowed_for_both_carriers`
- 处置建议：按声明清单向保存环节补送缺失材料并核对 SHA-256；补齐前不得视为完整证据包。
- 自检期望判定 `VERDICT_DECLARED_MATERIALS_INCOMPLETE`：符合

## 四、总体处置意见

- **case_01_consistent_pair**（`一致·可采信`）：可按同一证明归档；建议同时留存两份原始文件及其 SHA-256 作为载体链记录。
- **case_02_approval_changed**（`不能沿用签名`）：不得把原 signatures 块迁移到改后材料；应将改后材料退回签发方，由持有对应私钥的实体对新规范对象重新签名，并重新走离线核验。
- **case_03_materials_incomplete**（`声明材料不全`）：按声明清单向保存环节补送缺失材料并核对 SHA-256；补齐前不得视为完整证据包。

---
本报告由离线校对工具自动生成，可与 `audit_result.json` 中的结构化结果逐项对应；技术一致性结论不替代真实调查中的密钥信任链与身份核验。

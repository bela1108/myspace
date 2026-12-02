# TUF 离线审查证据对照报告

- 审查时间(UTC)：`2026-12-02T19:34:01Z`
- 审查工具：`offline_tuf_audit/audit_offline.py`
- python-tuf 版本：`7.0.1`
- 审查方式：纯离线读取证据包，使用 python-tuf metadata 读取与签名验证接口

## 1. 结论（先读）

**结论：A/B 是同一 targets v1 签名内容上的正常加签（B 多了续期根授权的 K-t2 签名），不是发行内容不一致；C 才是格式合法但内容不同的对照样本。B 的 extensions 委派因材料缺失保持未知。**

- 正常加签判定成立：`True`
- A/B 规范化签名摘要相同：`True`
- A/B 实际发行产物摘要相同：`True`
- B 多出的签名由续期根授权并通过：`True`；旧根下未授权：`True`
- 内容不同但格式合法样本 C 同时签名通过：`True`
- 保留未知的委派分支：copy_beta:extensions
- 独立声明的根证据点：`root-old`, `root-renewed`；未选择任何一个作为唯一真相（`selected_truth_anchor: null`）

## 2. 三条证据轴的定义

| 证据轴 | 计算方式 | 回答的问题 |
| --- | --- | --- |
| 原始文件摘要 raw_file_sha256 | 对到达的原始 targets.json 文件字节做 SHA-256 | 运维实际传输/留存的那份文件；签名块不同则摘要不同 |
| 规范化签名内容摘要 canonical_signed_sha256 | 对 Metadata.from_bytes(...).signed_bytes（OLPC 规范化 JSON）做 SHA-256 | 所有签名共同覆盖的内容；加签不改变该摘要，内容差异会改变 |
| 通过的签名角色集合 passing_keyids | 对每个声明的 root 证据点调用 Root.get_verification_result('targets', ...) | 在该根声明的角色 keyids/threshold 下，哪些签名真正密码学通过 |
| 目标产物摘要 artifact_sha256 | TargetFile.verify_length_and_hashes 核对 artifacts/ 实际文件 | targets 签名内容绑定的发行物是否与随附产物一致 |

## 3. 证据清单

| 类型 | ID | 文件/目录 | 说明 |
| --- | --- | --- | --- |
| 信任根证据点 | root-old | `evidence/trust/root.1.old-root.json` | 旧根 root v1（分别声明的信任证据点之一） |
| 信任根证据点 | root-renewed | `evidence/trust/root.2.renewed-root.json` | 续期根 root v2（分别声明的信任证据点之二，不取代旧根） |
| 副本/样本 | copy_alpha | `bundles/copy_alpha_ops_a/targets.json` | 运维甲带回的有效副本 A（K-t1 单签，委派材料齐全） |
| 副本/样本 | copy_beta | `bundles/copy_beta_ops_b/targets.json` | 运维乙带回的有效副本 B（同一签名内容上 K-t1+K-t2 加签，缺委派材料） |
| 副本/样本 | divergent_example | `bundles/divergent_format_valid/targets.json` | 内容不同但格式合法的对照样本 C（K-t1 有效签名，目标摘要不同） |

## 4. 摘要轴对照（短哈希；完整值见第 8 节）

| 副本 | 原始文件 SHA-256 | 规范化签名内容 SHA-256 | 实际产物 SHA-256 | 产物核对 |
| --- | --- | --- | --- | --- |
| copy_alpha（v1） | b2d428a13b8d9259… | fb41986f841e8f5a… | 5f2c758771dbd399… | match |
| copy_beta（v1） | e32fd3110964e406… | fb41986f841e8f5a… | 5f2c758771dbd399… | match |
| divergent_example（v1） | 7814cd5490fb2514… | 393948f69e08dbf3… | 8f43eaa44e62733a… | match |

关键对照：copy_alpha 与 copy_beta 的**原始文件摘要不同**（签名块数量不同），但**规范化签名内容摘要相同**、产物摘要相同；divergent_example 的规范化摘要与产物摘要均不同。

## 5. 签名角色集合 × 根证据点矩阵

### 5.1 `copy_alpha` — 运维甲带回的有效副本 A（K-t1 单签，委派材料齐全）

| 根证据点 | 该根 targets 授权密钥 | 文件内签名 | 通过阈值的密钥 | 通过数/阈值 | 判定 |
| --- | --- | --- | --- | --- | --- |
| root-old (root v1) | K-t1 | K-t1 | K-t1 | 1/1 | PASS |
| root-renewed (root v2) | K-t1, K-t2 | K-t1 | K-t1 | 1/1 | PASS |

- 对根 `root-old` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`
- 对根 `root-renewed` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`

### 5.2 `copy_beta` — 运维乙带回的有效副本 B（同一签名内容上 K-t1+K-t2 加签，缺委派材料）

| 根证据点 | 该根 targets 授权密钥 | 文件内签名 | 通过阈值的密钥 | 通过数/阈值 | 判定 |
| --- | --- | --- | --- | --- | --- |
| root-old (root v1) | K-t1 | K-t1, K-t2 | K-t1 | 1/1 | PASS |
| root-renewed (root v2) | K-t1, K-t2 | K-t1, K-t2 | K-t2, K-t1 | 2/1 | PASS |

- 对根 `root-old` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`
  - `K-t2` (`6db403882af9…`)：授权=False，无法校验（锚点无此密钥），分类=`unknown_keyid_not_declared_by_anchor`
- 对根 `root-renewed` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`
  - `K-t2` (`6db403882af9…`)：授权=True，密码学有效，分类=`passing`

### 5.3 `divergent_example` — 内容不同但格式合法的对照样本 C（K-t1 有效签名，目标摘要不同）

| 根证据点 | 该根 targets 授权密钥 | 文件内签名 | 通过阈值的密钥 | 通过数/阈值 | 判定 |
| --- | --- | --- | --- | --- | --- |
| root-old (root v1) | K-t1 | K-t1 | K-t1 | 1/1 | PASS |
| root-renewed (root v2) | K-t1, K-t2 | K-t1 | K-t1 | 1/1 | PASS |

- 对根 `root-old` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`
- 对根 `root-renewed` 的逐签名分类：
  - `K-t1` (`b9949ced3f62…`)：授权=True，密码学有效，分类=`passing`

## 6. 根证据点自身验证与轮换链

| 根证据点 | 原始文件摘要 | 规范化签名摘要 | root 角色自验 |
| --- | --- | --- | --- |
| root-old (root v1) | 52c1fa370bc9652c… | f3a3e960d366013c… | PASS（通过 K-root-old） |
| root-renewed (root v2) | 7118f2c511a206ec… | afc21360e078ab0c… | PASS（通过 K-root-new） |

- 轮换链 `root-old`(v1) → `root-renewed`(v2)：`True`；旧根 root 密钥通过=K-root-old，新根 root 密钥通过=K-root-new

## 7. 委派材料状态（缺失即未知）

| 副本 | 委派角色 | 材料 | 验证状态 | 通过密钥 | 说明 |
| --- | --- | --- | --- | --- | --- |
| copy_alpha | extensions | delegated/extensions.json | PASS | K-ext | threshold_met=True |
| copy_beta | extensions | 缺失 | UNKNOWN | - | 委派角色 extensions 的元数据 extensions.json 未随该副本提供；缺少委派材料，验证状态保留未知 |

## 8. 完整摘要值（证据对照原始数据）

### `copy_alpha`

- 原始文件 targets.json SHA-256：`b2d428a13b8d9259f47d2f41c9bafd5980016a94dca74c20a48fd3f56eeae9be`
- 规范化签名内容 signed_bytes SHA-256：`fb41986f841e8f5a5ecc56a1ccedfc58fa89a224050fcd501f4abf533cb22618`
- 目标 `release/myapp-1.0.tar.gz` 声明 sha256：`5f2c758771dbd39941ecc449d62e0f17880c365a734fdbf90f06f21b6c81c55b`；随附产物实际 sha256：`5f2c758771dbd39941ecc449d62e0f17880c365a734fdbf90f06f21b6c81c55b`；核对：`match`
- 委派 `extensions` 规范化签名摘要：`0e35a145c0920c6a757b1a603a1d187e5cc38ac63bdf6750efae1008b2af1bed`；状态 `PASS`

### `copy_beta`

- 原始文件 targets.json SHA-256：`e32fd3110964e4068b38f48667a16d62575f7bc3733579b77235d2474649d323`
- 规范化签名内容 signed_bytes SHA-256：`fb41986f841e8f5a5ecc56a1ccedfc58fa89a224050fcd501f4abf533cb22618`
- 目标 `release/myapp-1.0.tar.gz` 声明 sha256：`5f2c758771dbd39941ecc449d62e0f17880c365a734fdbf90f06f21b6c81c55b`；随附产物实际 sha256：`5f2c758771dbd39941ecc449d62e0f17880c365a734fdbf90f06f21b6c81c55b`；核对：`match`

### `divergent_example`

- 原始文件 targets.json SHA-256：`7814cd5490fb2514550b8159c347d2968536222ae6b7ea692f82843ef74d501c`
- 规范化签名内容 signed_bytes SHA-256：`393948f69e08dbf310b38333f6d4400aac0b0ed69a16ab326a4cca7334d69124`
- 目标 `release/myapp-1.0.tar.gz` 声明 sha256：`8f43eaa44e62733a6cd68161f44093900bc80ada985e878bf3b0a77c340f3b2f`；随附产物实际 sha256：`8f43eaa44e62733a6cd68161f44093900bc80ada985e878bf3b0a77c340f3b2f`；核对：`match`

- 根 `root-old` 原始文件 SHA-256：`52c1fa370bc9652cce6d2e8e7971eb9995490fe17b6206c770bc0441b14a5203`；规范化签名摘要：`f3a3e960d366013cce09ae15372ad201fdf85d859ca551ab881ec4a969e25a63`
- 根 `root-renewed` 原始文件 SHA-256：`7118f2c511a206ec6a7f51ae6a8eb8eec4b5dc920cc6e8b5e9278e32b81634e9`；规范化签名摘要：`afc21360e078ab0c9b84497df55b84e4cf9f2aaf2fa18aff77c57c4b9f7312c0`

## 9. 审查发现

- **[info] `DIGEST_AXES_SEPARATED`**：每份 metadata 同时记录原始文件摘要、规范化签名内容摘要与逐根通过签名集合；原始文件摘要因 signatures 块不同而不同，不能用于判断被签名内容是否一致。
- **[support] `ALPHA_BETA_SAME_SIGNED_CONTENT`**：副本 A 与 B 的 canonical_signed_sha256 完全相同，且声明与实际产物 sha256 相同：两位运维拿到的 targets v1 被签名内容是同一份发行内容。
- **[support] `EXTRA_SIGNATURE_IS_COUNTERSIGN`**：副本 B 相对 A 多出签名 K-t2；该密钥在续期根 root v2 的 targets 角色中授权且验证通过=True；在旧根 root v1 下不属于 targets 授权集合=True。差异符合续期后正常加签。
- **[evidence] `DIVERGENT_LEGAL_FORMAT_EXAMPLE`**：对照样本 C 格式合法且在两个根证据点下签名阈值均通过，但其规范化签名摘要与目标产物摘要均不同于 A/B：证明签名通过不能证明发行内容相同，内容一致性必须看 canonical signed digest 与目标摘要。
- **[unknown] `DELEGATION_MATERIAL_UNKNOWN`**：委派分支 copy_beta:extensions 缺少委派元数据材料，离线审查保留 UNKNOWN，不推断其通过或失败。
- **[info] `DUAL_ROOT_EVIDENCE_POINTS`**：旧根 root.1 与续期根 root.2 作为两个分别声明的证据点独立给出验签矩阵；报告不选择任何一个作为唯一真相。

## 10. 复现方式

```bash
# 重新生成确定性证据（可选，会覆盖 evidence/）
./.venv/bin/python offline_tuf_audit/build_evidence.py
# 离线审查并产出 report/evidence_report.json 与 evidence_report.md
./.venv/bin/python offline_tuf_audit/audit_offline.py
# 或一键执行
./offline_tuf_audit/run_all.sh
```

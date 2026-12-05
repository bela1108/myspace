# 证书用途隔离与临时旧链启用证明

- 场景编号 / Scenario: `ds20261205-myspace-py140-053`
- 标题 / Title: 同一机构双用途证书：文档签收与设备登记用途隔离
- 生成时间 (UTC) / Generated at: `2026-12-05T19:25:30.353924+00:00`
- 证据模式 / Schema: `signxml.purpose-evidence/v1`

本证明由本地证书夹具与 SignXML 验证流程自动生成。同一机构的本地 CA 分别为**文档签收 (`document_receipt`)** 与 **设备登记 (`device_registration`)** 签发证书；两类证书的密码学签名与链校验都能通过，但 ExtendedKeyUsage 用途互不接受。

## 1. 消息字节不变、仅更换签署证书用途

| 核对项 / Check | 结果 / Result |
| --- | --- |
| 原始消息 SHA-256 | `e905f628de784da7d6e0e079940d7f6b7799e0f2878dc231c1433515066e233c` | 488 bytes |
| 文档用途证书指纹 | `5d09454f40ff7e4318fb31c8309487f5ebf10321ce36e13f82594cad18bfed15` | 1.3.6.1.4.1.49999.140.53.1, 1.3.6.1.5.5.7.3.3 |
| 设备用途证书指纹 | `7f22a66c53f7355c3500208de2d1a1e486b684db3023a4500678249ecefbb2a0` | 1.3.6.1.4.1.49999.140.53.2, 1.3.6.1.5.5.7.3.2 |
| 文档信封 SignatureValue SHA-256 | `42d9c52d90c90b44d1578a06693ee103d49704b34ad261d81989f5d77fc69a8b` |  |
| 设备信封 SignatureValue SHA-256 | `42d9c52d90c90b44d1578a06693ee103d49704b34ad261d81989f5d77fc69a8b` |  |
| 实际签名字节(signed_data) SHA-256 | `ca8a5d400b31fefbdd81d53b06edbd31d5c2bfeabe25f78410263b3f5e7a92fa` | doc=ca8a5d400b31fefb… device=ca8a5d400b31fefb… |

- 两条 SignatureValue 完全相同: **是 (yes)**
- 实际被签字节(signed_data)完全相同: **是 (yes)**
- 归一化（遮蔽 X509Certificate）后信封完全相同: **是 (yes)**
- 结论: Message bytes, signing key, SignedInfo and SignatureValue are unchanged; only the embedded certificate purpose (ExtendedKeyUsage) differs between the two envelopes.

## 2. 三阶段核对矩阵（加载证书 → 普通验签 → 上层用途裁决）

| 签署材料 | 普通验签 | 文档签收闸门(审批关) | 文档签收闸门(旧链审批开) | 设备登记闸门(审批关) | 设备登记闸门(旧链审批开) |
| --- | --- | --- | --- | --- | --- |
| `doc-purpose-swap` 文档签收用途证书（与设备证书同密钥、同主体） | ✅ 通过 | ✅ 允许 (purpose_match) | ✅ 允许 (purpose_match) | ⛔ 拒绝 (denied) | ⛔ 拒绝 (denied) |
| `device-purpose-swap` 设备登记用途证书（与文档证书同密钥、同主体） | ✅ 通过 | ⛔ 拒绝 (denied) | ⛔ 拒绝 (denied) | ✅ 允许 (purpose_match) | ✅ 允许 (purpose_match) |
| `legacy-doc-chain` 临时旧链文档证书（旧 CA、无 EKU 用途声明） | ✅ 通过 | ⛔ 拒绝 (denied) | ✅ 允许 (legacy_approval) | ⛔ 拒绝 (denied) | ⛔ 拒绝 (denied) |

裁决模式: `purpose_match` = 证书 EKU 直接命中用途规则；`legacy_approval` = 命中临时旧链审批；`denied` = 用途不符且无有效审批。

## 3. 临时启用的旧链审批证明

- 审批编号 / Approval ID: `LEGACY-CHAIN-APPROVAL-20261206-053`
- 批准人 / Approver: sameorg-compliance-approver (synthetic local fixture)
- 事由 / Reason: Temporary migration window: the retired SameOrg Legacy CA chain signed historical document receipts before ExtendedKeyUsage purpose claims existed. Admit this exact legacy leaf for document_receipt only until the migration completes.
- 启用开关 / Enabled: **是 (yes)**
- 生效时间 (UTC): `2026-12-05T19:25:30.353924+00:00`
- 失效时间 (UTC): `2026-12-06T19:25:30.353924+00:00`
- 适用用途 / Scopes: `document_receipt`
- 旧链叶子指纹 SHA-256: `18a04ccdd5f09edd5ea40ea4cbaacf764f5c888a5a7a3022618f4649c42de0a0`
- 旧链签发者主题: `CN=SameOrg Legacy Root CA (retired local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN`
- 旧链 CA 指纹 SHA-256: `455b59ca78cf3b6ec8d46f5a27ff9e85832badc5c086de39f29290875c063a86`

该审批仅在时间窗口内、且仅对登记的旧链材料与 `document_receipt` 用途生效；审批层不参与 `XMLVerifier.verify`，普通验签结果不受开关影响。

## 4. 本地证书夹具清单

| 文件 | 主体 | 签发者 | SHA-256 指纹 | EKU 用途 OID | 推断用途 |
| --- | --- | --- | --- | --- | --- |
| `purpose-ca.pem` | CN=SameOrg Purpose Root CA (local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | CN=SameOrg Purpose Root CA (local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | `ad044523698416ec4aad1ed…` | （无 EKU） | 未分类/旧链 |
| `legacy-ca.pem` | CN=SameOrg Legacy Root CA (retired local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | CN=SameOrg Legacy Root CA (retired local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | `455b59ca78cf3b6ec8d46f5…` | （无 EKU） | 未分类/旧链 |
| `doc-purpose.pem` | CN=purpose-swap-signer,OU=Admission Purpose Fixture,O=Same Institution Local Fixture,C=CN | CN=SameOrg Purpose Root CA (local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | `5d09454f40ff7e4318fb31c…` | 1.3.6.1.4.1.49999.140.53.1, 1.3.6.1.5.5.7.3.3 | document_receipt |
| `device-purpose.pem` | CN=purpose-swap-signer,OU=Admission Purpose Fixture,O=Same Institution Local Fixture,C=CN | CN=SameOrg Purpose Root CA (local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | `7f22a66c53f7355c3500208…` | 1.3.6.1.4.1.49999.140.53.2, 1.3.6.1.5.5.7.3.2 | device_registration |
| `legacy-doc.pem` | CN=legacy-document-receipt-signer,OU=Admission Purpose Fixture,O=Same Institution Local Fixture,C=CN | CN=SameOrg Legacy Root CA (retired local test),OU=Local Certificate Authority,O=Same Institution Local Fixture,C=CN | `18a04ccdd5f09edd5ea40ea…` | （无 EKU） | 未分类/旧链 |

## 5. 普通验签与审批层解耦

- verifier_entrypoint: signxml.XMLVerifier().verify(data, ca_pem_file=test/purpose_fixtures/trust-bundle.pem)
- approval_state_passed_to_verifier: False
- ordinary_verification_timing: Every envelope is verified by the stock XMLVerifier before any purpose adjudication; PurposeAdjudicator and LegacyChainApproval are never passed to verify().
- toggle_effect_scope: Enabling the legacy approval changes only the upper-layer decision for the exact registered old-chain materials; VerifyResult.signed_data and signature_key remain identical and ordinary signature/chain verification is unaffected.
- swap_pair_signed_data_sha256_equal: True
- swap_pair_signature_value_equal: True

## 6. 复现方式

- generate_fixtures: `python test/generate_purpose_fixtures.py --force`
- run_scenario: `python test/run_purpose_scenario.py`
- run_tests: `python test/test_purpose_rules.py -v`

---
本文件与同名 `.json` 机器可读记录由 `signxml.purpose.render_evidence_markdown` 生成；所有证书均为本地合成夹具，不含真实机构材料。

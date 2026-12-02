# offline_tuf_audit — TUF 离线签名审查与证据对照

本目录交付一次完整的 **python-tuf 离线审查**：用 `tuf.api.metadata` 的元数据读取与签名验证接口，核查“两位运维收到同一个 targets 版本、却带回不同签名集合”的争议，并按题目要求交付 **两档有效副本** 与 **一档格式合法但内容不同的例子**。

- 生成器：`build_evidence.py`（用 python-tuf 元数据 API + securesystemslib 生成确定性证据）
- 审查器：`audit_offline.py`（只读；输出 JSON 与 Markdown 报告）
- 一键脚本：`run_all.sh`（重建证据并审查）
- 审查报告：`report/evidence_report.md` 与 `report/evidence_report.json`（机器可读全量证据）

> 说明：当前工作区是 python-tuf 冻结源码快照，任务未附带真实证据文件。因此证据包是按题目场景**用 python-tuf 本身构造的确定性核验夹具**（固定 Ed25519 种子、固定过期时间，重建字节一致）；审查器对这些材料执行的是真实的解析、摘要与验签。审查器是通用的，把真实材料按第 7 节布局放入 `evidence/` 即可对真实副本运行。全程离线，无网络。

## 1. 结论

**A（`copy_alpha_ops_a`）与 B（`copy_beta_ops_b`）是同一份 targets v1 被签名内容上的正常加签，不是发行内容不一致；C（`divergent_format_valid`）才是“格式合法、签名有效但内容不同”的对照样本。**

- A/B 的原始 `targets.json` 文件摘要不同（签名块数量不同），但 `Metadata.signed_bytes` 的规范化签名内容摘要**完全相同**，绑定的目标产物摘要也相同。
- B 比 A 多一个签名 `K-t2`（keyid 前缀 `6db403882af9…`）。该密钥由**续期根 root v2** 的 `targets` 角色授权且验签通过；在**旧根 root v1** 下它不属于 targets 授权密钥（锚点中甚至没有该公钥），但旧根阈值 1 仍由共同签名 `K-t1` 满足，故 B 在两个根下均 PASS。
- C 仅由 `K-t1` 单签，在两个根证据点下阈值均通过，但规范化签名摘要与目标文件 sha256 都与 A/B 不同——证明“签名通过/格式合法”不能证明发行内容一致。
- B 声明了 `extensions` 委派却未携带 `delegated/extensions.json`，该分支状态为 `UNKNOWN_MATERIAL_MISSING`，**保留未知**，不推断通过或失败；A 的同一委派材料齐全且 PASS。
- 旧根与续期根作为**两个分别声明的证据点**独立给出验签矩阵；报告中 `selected_truth_anchor = null`，不擅自选择任何一份根作为真相。

## 2. 证据包布局

```text
offline_tuf_audit/
├── build_evidence.py                 # 确定性证据生成器
├── audit_offline.py                  # 离线审查器（CLI + 可导入 audit_evidence()）
├── run_all.sh                        # 重建 + 审查
├── README.md                         # 本说明
├── evidence/
│   ├── manifest.json                 # 场景、证据点/副本登记、keyid→别名映射
│   ├── trust/
│   │   ├── root.1.old-root.json      # 证据点 R-old：旧根 root v1
│   │   └── root.2.renewed-root.json  # 证据点 R-new：续期根 root v2
│   └── bundles/
│       ├── copy_alpha_ops_a/         # 有效副本 A（运维甲）：K-t1 单签 + 委派齐全
│       │   ├── targets.json
│       │   ├── delegated/extensions.json
│       │   └── artifacts/release/myapp-1.0.tar.gz
│       │   └── artifacts/extensions/plugin.bin
│       ├── copy_beta_ops_b/          # 有效副本 B（运维乙）：K-t1+K-t2 加签 + 缺委派
│       │   ├── targets.json
│       │   └── artifacts/release/myapp-1.0.tar.gz
│       └── divergent_format_valid/    # 内容不同但格式合法的例子 C
│           ├── targets.json
│           └── artifacts/release/myapp-1.0.tar.gz
└── report/
    ├── evidence_report.md            # 人读证据对照（表格 + 完整摘要）
    └── evidence_report.json          # 全量结构化结果
```

## 3. 信任模型与角色密钥

| 密钥别名 | keyid 前缀 | 角色 / 授权位置 |
| --- | --- | --- |
| `K-root-old` | `0462eca76cdb…` | 旧根 root v1 的 root 角色；并对续期根 v2 行使轮换签名 |
| `K-root-new` | `8076c7d1ea2f…` | 续期根 root v2 的 root 角色（根密钥轮换） |
| `K-t1` | `b9949ced3f62…` | targets 主签名密钥；旧根与续期根的 targets 角色均授权（threshold=1） |
| `K-t2` | `6db403882af9…` | targets 加签密钥；**仅续期根 v2** 的 targets 角色授权 |
| `K-ext` | `96fcd052117c…` | extensions 委派角色密钥，由 targets v1 的 delegations 声明 |
| `K-snapshot` / `K-timestamp` | 见 manifest | 顶层 snapshot/timestamp 角色（本场景不参与争议） |

根轮换链经 python-tuf `Root.get_root_verification_result(previous=root-v1, …)` 校验：续期根 v2 的签名同时满足“旧根 root 角色阈值”（`K-root-old` 通过）与“新根 root 角色阈值”（`K-root-new` 通过），`rotation_chain_valid = true`。该结果仅作补充证据；targets 矩阵仍对两个根独立计算。

## 4. 三条证据轴的对照结果

三个轴严格分离，互不替代：

1. **原始文件摘要 `raw_file_sha256`**：对运维实际带回的 `targets.json` 字节取 SHA-256。签名块不同 → A/B/C 各不相同；它只标识“那份文件”，不标识“被签名内容”。
2. **规范化签名内容摘要 `canonical_signed_sha256`**：对 `Metadata.from_bytes(raw).signed_bytes`（securesystemslib OLPC Canonical JSON，即签名实际覆盖的字节）取 SHA-256。加签只增加 signatures，不改变该摘要。
3. **通过的签名角色集合 `passing_keyids`**：在每个声明的根证据点下，用 `Root.get_verification_result("targets", signed_bytes, signatures)` 按该根声明的 `roles["targets"].keyids` 与 threshold 做阈值验证，并对每个签名用 `Key.verify_signature` 做单独分类。

| 副本 | targets 版本 | 原始文件 SHA-256（完整值见报告第 8 节） | 规范化签名摘要 | 主产物声明/实际 SHA-256 | 产物核对 |
| --- | --- | --- | --- | --- | --- |
| A `copy_alpha` | 1 | `b2d428a13b8d9259…eeae9be` | `fb41986f841e8f5a…cb22618` | `5f2c758771dbd399…c81c55b` | match |
| B `copy_beta` | 1 | `e32fd3110964e406…4649d323` | `fb41986f841e8f5a…cb22618` | `5f2c758771dbd399…c81c55b` | match |
| C `divergent_example` | 1 | `7814cd5490fb2514…f74d501c` | `393948f69e08dbf3…34d69124` | `8f43eaa44e62733a…340f3b2f` | match |

关键等式（由审查器与独立脚本双重计算）：

- `canonical(A) == canonical(B) == fb41986f…cb22618`，且产物摘要 `5f2c7587…` 相同 → 同一发行内容、同一被签名载荷；
- `raw(A) != raw(B)`（`b2d428…` vs `e32fd3…`）仅源于签名集合 `{K-t1}` vs `{K-t1,K-t2}`；
- `canonical(C) != canonical(A/B)` 且产物摘要 `8f43ea… != 5f2c75…` → C 的 signed 内容确实不同，尽管它结构合法、可解析、签名有效。

## 5. 逐根验签矩阵（通过的签名角色集合）

| 副本 | 根证据点 | 根 targets 授权 | 文件内签名 | 通过阈值的 keyid | 通过/阈值 | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| A | `root-old` v1 | `K-t1` | `K-t1` | `K-t1` | 1/1 | PASS |
| A | `root-renewed` v2 | `K-t1,K-t2` | `K-t1` | `K-t1` | 1/1 | PASS |
| B | `root-old` v1 | `K-t1` | `K-t1,K-t2` | `K-t1`（`K-t2` 为锚点未知 keyid，未授权） | 1/1 | PASS |
| B | `root-renewed` v2 | `K-t1,K-t2` | `K-t1,K-t2` | `K-t1,K-t2` | 2/1 | PASS |
| C | `root-old` v1 | `K-t1` | `K-t1` | `K-t1` | 1/1 | PASS |
| C | `root-renewed` v2 | `K-t1,K-t2` | `K-t1` | `K-t1` | 1/1 | PASS |

委派分支：

| 副本 | 委派角色 | 材料 | 状态 | 通过密钥 |
| --- | --- | --- | --- | --- |
| A | `extensions`（paths=`extensions/*`，threshold=1） | `delegated/extensions.json` 存在 | PASS | `K-ext` |
| B | `extensions` | 缺失 | **UNKNOWN_MATERIAL_MISSING** | —（保留未知） |

## 6. 复现与已执行的验证

```bash
# 在仓库根目录执行；使用仓库自带 .venv（python-tuf 7.0.1，可编辑指向本仓库 tuf/）
./offline_tuf_audit/run_all.sh
# 或分步：
./.venv/bin/python offline_tuf_audit/build_evidence.py
./.venv/bin/python offline_tuf_audit/audit_offline.py
```

已完成的校验：

- 审查器端到端运行成功，生成 `report/evidence_report.json` 与 `evidence_report.md`，结论字段 `normal_countersign_supported=true`、`selected_truth_anchor=null`、`unknown_delegation_branches=["copy_beta:extensions"]`。
- **独立复核**：另写不依赖审查器的脚本，直接用 `Metadata.from_bytes` 与 `SSlibKey.verify_signature` 逐签名复算，结果与报告一致。
- **变异测试**（临时副本位于 worker 临时目录 TMPDIR）：
  1. 篡改 B 中声明的目标 sha256 → 两个根下 targets 验签均 FAIL、产物核对 mismatch、正常加签结论翻为 false；
  2. 破坏 B 的 `K-t2` 签名 hex → 续期根下 `K-t2` 分类 `invalid_signature`，但 `K-t1` 仍满足 threshold=1，角色级判定仍 PASS；
  3. 破坏 A 的 JSON 语法 → `parse_ok=false`（DeserializationError）；
  4. 删除 A 的委派材料 → `extensions` 状态 UNKNOWN。
- **确定性**：固定种子/过期时间下重建，`evidence/` 全部文件 SHA-256 前后一致。

## 7. 对真实调查的使用方式

把现场材料按同一约定放入一个证据目录（或用 `--evidence DIR` 指定）：

- `trust/root.<n>....json`：负责人声明的一个或多个根证据点（旧根、续期根并列，互不覆盖）；
- `bundles/<副本名>/targets.json`：运维带回的 targets 元数据；
- `bundles/<副本名>/delegated/<角色名>.json`：随附的委派元数据（缺则 UNKNOWN）；
- `bundles/<副本名>/artifacts/<TUF 目标路径>`：随附目标产物；
- 可选 `manifest.json`：登记副本标签与 keyid 别名（不参与判定，只用于展示）。

运行命令 `./.venv/bin/python offline_tuf_audit/audit_offline.py --evidence <DIR> --report-dir <OUT>` 即可得到同样的三轴对照与逐根矩阵。调查口径建议：**先用规范化签名摘要判定“被签名内容”是否同一，再用逐根通过集合解释签名差异（加签/轮换/未授权），委派材料缺失一律存疑，根锚点并列声明、不代为选择真相。**

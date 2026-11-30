# 保护模式校对报告：目录记录 vs 封装声明 vs 复制证据

日期：2026-12-01 ｜ 范围：`tests/inputs/` 全批 12 件复制件 ｜ 方法：只读公开结构，不解密卷上内容

## 结论摘要

- 归档清单"全批同一保护模式"的说法**与卷上结构证据矛盾，不成立**。12 件复制件呈现 **5 类**保护形态：ECMA-376 agile（3 件）、ECMA-376 standard（1 件）、RC4 CryptoAPI（3 件）、XOR 混淆（1 件）、无保护明文（4 件）。
- 即便只看 agile 一家，封装声明的参数也不一致（SHA1/AES-128 与 SHA512/AES-256 并存），"同一种"在严格口径下同样不成立。
- 清单记录与封装声明均属**自报信息**；可由当前材料独立支持的是**容器结构证据**与**密码学校验结果**（口令 verifier 8/8 通过，agile HMAC 完整性 3/3 通过）。
- 样本实验证实：同一无敏感内容做两种封装，公开结构上得到**两个不同的保护观察**（4.4 agile XML 声明 vs 3.2 standard 二进制头），两者解密回原文逐字节一致。

## 信息源可信度分级

| 信息源 | 性质 | 当前材料可否独立支持 |
|---|---|---|
| 归档清单的"同一保护模式"记录 | 自报（目录记录） | 否；且被结构证据直接否定 |
| 文件名、扩展名 | 自报 | 否（仅命名约定） |
| EncryptionInfo 中声明的算法/参数（cipherAlgorithm、keyBits、spinCount、algId、CSP 名称） | 自报（写入方声明） | 结构存在性可佐证；参数取值本身只能经密码学校验间接印证 |
| OLE/ZIP 容器类型、流目录（EncryptionInfo / EncryptedPackage / \x06DataSpaces）、EncryptionInfo 版本号、FilePass 记录、FIB fEncrypted 位、PPT CurrentUser headerToken | 结构证据 | 是（只读公开结构即可复核） |
| 口令 verifier 校验、agile dataIntegrity HMAC、解密输出与已知明文一致 | 密码学证据 | 是（本批口令为公开测试口令） |
| "复制件来自不同来源"的具体来源归属 | 推断 | 否——结构差异（有无 DataSpaces、CSP 字符串、布局）只能支持"非同一次写入"，不能证明具体来源 |

## 批次校对明细（公开结构观察）

| 复制件 | 容器 | 公开结构观察 | 口令 verifier | 完整性 |
|---|---|---|---|---|
| ecma376agile_sha1_password.xlsx | OLE2 | EncryptionInfo 4.4，agile，声明 AES-128/SHA1 | 通过 | HMAC 通过 |
| example_password.docx | OLE2 | EncryptionInfo 4.4，agile，声明 AES-256/SHA512 | 通过 | HMAC 通过 |
| example_password.xlsx | OLE2 | EncryptionInfo 4.4，agile，声明 AES-256/SHA512 | 通过 | HMAC 通过 |
| ecma376standard_password.docx | OLE2 | EncryptionInfo 3.2，standard，algId 0x660E（AES-128），无 DataSpaces | 通过 | —（standard 无 HMAC） |
| rc4cryptoapi_password.doc | OLE2 | FIB fEncrypted=1，1Table 内 EncryptionInfo 4.2 | 通过 | — |
| rc4cryptoapi_password.xls | OLE2 | FilePass wEncryptionType=1，EncryptionInfo 4.2 | 通过 | — |
| rc4cryptoapi_password.ppt | OLE2 | CurrentUser headerToken=0xF3D1C4DF（非明文标记） | 通过 | — |
| xor_password_123456789012345.xls | OLE2 | FilePass wEncryptionType=0（XOR 混淆） | 通过 | — |
| plain.doc / plain.ppt / plain.xls / plain_xlwt_padding.xls | OLE2 | 无任何加密标记（fEncrypted=0 / 明文 token / 无 FilePass） | 不适用 | 不适用 |

交叉验证：独立结构检查器与 msoffcrypto 自身分类（`OfficeFile().format/type/is_encrypted`）对 12 件完全一致，构成两个独立观察者的相互印证。

## 样本实验：同内容、不同封装 → 两个不同保护观察

- 样本：`tests/outputs/example.xlsx`（公开测试夹具，8369 字节，无敏感内容）。
- 封装 A（agile）：库自带 `OOXMLFile.encrypt` → 观察为 EncryptionInfo **4.4**，XML 声明 AES-256/SHA512/spinCount=100000，含 DataSpaces 与 HMAC。
- 封装 B（standard）：用库内 `ECMA376Standard.makekey_from_password` + `ECMA376Encrypted` OLE 写入器手工封装 → 观察为 EncryptionInfo **3.2**，二进制头 algId=0x660E/keySize=128，无 DataSpaces。
- 两份封装经 msoffcrypto 解密均回原文（逐字节一致），证明内容相同而保护观察不同——**"保护观察"刻画的是封装，不是内容**；目录记录若只记内容或只记单一模式，必然失真。

## 复现方式

脚本与样本均在本 worker 的 `$TMPDIR`（一次性材料）：

- `inspect_protection.py`：只读公开结构检查器（OLE 目录、EncryptionInfo 版本、FilePass/FIB/headerToken）。
- `make_samples.py`：生成 `sample_agile.xlsx` 与 `sample_standard.xlsx` 并做解密回环校验。
- `batch_observation.json`：12 件完整观察记录。

运行：`.venv/bin/python $TMPDIR/inspect_protection.py tests/inputs/*`

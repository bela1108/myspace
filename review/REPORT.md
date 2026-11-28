# PGP 签署邮件证物复核报告

证物：`review/exhibit.eml`（UTF-8 / LF，1067 字符 / 1371 字节）

## 结论

- 公开验证：通过；仅使用公钥 `review/exhibit.pub.asc`，未加载私钥。
- 签名生成使用仓库内测试私钥；复核报告只加载公钥。
- 签署正文范围：字符 `[197, 651)`，行 `11-21`。
- 正文前附注范围：字符 `[0, 148)`，行 `1-7`；标记为**未获签**。
- 正文后附注范围：字符 `[965, 1067)`，行 `31-36`；标记为**未获签**。
- 正文外观察均不在实际签署的 cleartext 中，因此不得作为签署证词引用。
- 证词共 3 行，全部取自签署正文并可回读。

## 文本坐标约定

- 字符范围：UTF-8 解码后文本上的 0 基、半开区间 `[start, end)`。
- 字节范围：同一文本的 UTF-8 字节偏移，0 基、半开区间。
- 行号：1 基、闭区间；范围末行以最后一个字符所在行为准。
- 证词表中的“签署短文本字符”相对于 `report.json` 的 `signed_short_text.text`（dash-unescape 后的 cleartext）。

## 公开验证

| 项目 | 值 |
| --- | --- |
| 公钥指纹 | `D396FE3105C7676C74DE84760E79E47169AEC37A` |
| 公钥 Key ID | `0E79E47169AEC37A` |
| 算法 | RSAEncryptOrSign |
| 签名类型 | CanonicalDocument |
| 哈希算法 | SHA512 |
| 签名时间 | 2026-11-28T01:00:00+00:00 |
| 有效签名数 | 1 |
| 无效签名数 | 0 |
| 整个证物解析 | 通过；解析后消息等于签署正文：True |

## 范围与先后

| 区域 | 状态 | 字符范围 | 字节范围 | 行范围 | SHA-256（截断） |
| --- | --- | --- | --- | --- | --- |
| 正文前附注 | 未获签 | `[0, 148)` | `[0, 308)` | `1-7` | `b69c7ae681ec5c4b...` |
| 签署正文（cleartext） | 获签 | `[197, 651)` | `[357, 811)` | `11-21` | `aaeb451558c03f57...` |
| 正文后附注 | 未获签 | `[965, 1067)` | `[1125, 1371)` | `31-36` | `2b082d23030b898e...` |
| armor：正文之前 | 未获签 | `[148, 197)` | `[308, 357)` | `8-10` | `9f3c4904aaa20401...` |
| armor：签名部分 | 未获签 | `[651, 965)` | `[811, 1125)` | `22-30` | `90954dc1f84dc860...` |

顺序断言：`annotation_before.end <= signed_cleartext.start <= signed_cleartext.end <= annotation_after.start` → `true`。

## 整段来源

| ID | 顺序 | 来源 | 获签？ | 字符范围 | 行范围 | SHA-256（截断） |
| --- | --- | --- | --- | --- | --- | --- |
| B1 | 1 | 代理附注：签署块之前（armor 之外） | 未获签 | `[0, 49)` | `1-2` | `20ca48194a5ed83b...` |
| B2 | 2 | 代理附注：签署块之前（armor 之外） | 未获签 | `[51, 146)` | `4-6` | `b4dde73a875cd8b9...` |
| S1 | 3 | PGP 签署正文（cleartext，armor 之内） | 获签 | `[197, 426)` | `11-15` | `466493c6ae194fe3...` |
| S2 | 4 | PGP 签署正文（cleartext，armor 之内） | 获签 | `[428, 493)` | `17` | `f3ce3b87162ed1ca...` |
| S3 | 5 | PGP 签署正文（cleartext，armor 之内） | 获签 | `[495, 573)` | `19` | `3a77af98661296e7...` |
| S4 | 6 | PGP 签署正文（cleartext，armor 之内） | 获签 | `[575, 650)` | `21` | `7e4155739c4dcc9b...` |
| A1 | 7 | 代理附注：签署块之后（armor 之外） | 未获签 | `[966, 1015)` | `32-33` | `a1a534b9e4f2c1ec...` |
| A2 | 8 | 代理附注：签署块之后（armor 之外） | 未获签 | `[1017, 1066)` | `35-36` | `467a43f18fc5648d...` |

### 各段原文

**B1**（未获签，字符 `[0, 49)`，行 `1-2`）

```text
复核台附注（正文前，未获签）：
本段由证物处理代理添加，仅说明导出背景，不属于 PGP 签署正文。
```

**B2**（未获签，字符 `[51, 146)`，行 `4-6`）

```text
[PRE-2 / UNSIGNED]
导出批次：E-2026-11-28-01；复核台接收时间：2026-11-28 18:30 +08:00。
此段位于签署正文之前，不得作为签署证词引用。
```

**S1**（获签，字符 `[197, 426)`，行 `11-15`）

```text
From: Compliance Office <compliance@example.test>
To: Review Desk <review@example.test>
Subject: Exhibit E-2026-11-28-01 - payment approval sequence
Date: Fri, 28 Nov 2026 09:00:00 +0800
Message-ID: <E-2026-11-28-01@example.test>
```

**S2**（获签，字符 `[428, 493)`，行 `17`）

```text
Finding 1: Payment batch PB-4471 lists two independent approvers.
```

**S3**（获签，字符 `[495, 573)`，行 `19`）

```text
Finding 2: Both approvals were recorded before the 17:00 cutoff on 2026-11-27.
```

**S4**（获签，字符 `[575, 650)`，行 `21`）

```text
Finding 3: The signed approval ledger extract shows no post-cutoff changes.
```

**A1**（未获签，字符 `[966, 1015)`，行 `32-33`）

```text
复核台附注（正文后，未获签）：
本段由证物处理代理添加，仅记录后续观察，不属于 PGP 签署正文。
```

**A2**（未获签，字符 `[1017, 1066)`，行 `35-36`）

```text
[POST-2 / UNSIGNED]
观察：邮箱归档中存在第二份导出件，尚待比对；该观察未获签。
```

## 证词（仅取自签署正文）

**T1** ← 段落 `S2`；证物字符 `[428, 493)`，行 `17`；签署短文本字符 `[231, 296)`；规范 CRLF SHA-256 `f3ce3b87162ed1ca38ddf3b7b558dd3fb7174b198d067ec0682f6219ad31da9f`。

> Finding 1: Payment batch PB-4471 lists two independent approvers.

**T2** ← 段落 `S3`；证物字符 `[495, 573)`，行 `19`；签署短文本字符 `[298, 376)`；规范 CRLF SHA-256 `3a77af98661296e7b98d8c12f67c16f43be106fe877a86955b1d9b2d206865b2`。

> Finding 2: Both approvals were recorded before the 17:00 cutoff on 2026-11-27.

**T3** ← 段落 `S4`；证物字符 `[575, 650)`，行 `21`；签署短文本字符 `[378, 453)`；规范 CRLF SHA-256 `7e4155739c4dcc9bb1b55b9da45cdc0821ae76f515de2e6f963127d6b140d69e`。

> Finding 3: The signed approval ledger extract shows no post-cutoff changes.

## 实际签过的短文本

- 字符数：454；行数：11。
- 原始签署文本（LF）SHA-256：`aaeb451558c03f57083a0c9c8775be8aaead4ced7623ef7f825d4a96d8bc5cf7`。
- 规范化为 CRLF 后 SHA-256：`ba4f227a782f43e304840be9ae6b7fa020b019a4a6d40a2462b8e67e8fb3fd04`。
- 是否发生 dash-unescape：false。

```text
From: Compliance Office <compliance@example.test>
To: Review Desk <review@example.test>
Subject: Exhibit E-2026-11-28-01 - payment approval sequence
Date: Fri, 28 Nov 2026 09:00:00 +0800
Message-ID: <E-2026-11-28-01@example.test>

Finding 1: Payment batch PB-4471 lists two independent approvers.

Finding 2: Both approvals were recorded before the 17:00 cutoff on 2026-11-27.

Finding 3: The signed approval ledger extract shows no post-cutoff changes.
```

## 正文外观察（未获签）

- `B1`（字符 `[0, 49)`，行 `1-2`）：**未获签**；位于签署正文之外，且不出现在实际签署文本中。
  > 复核台附注（正文前，未获签）： 本段由证物处理代理添加，仅说明导出背景，不属于 PGP 签署正文。
- `B2`（字符 `[51, 146)`，行 `4-6`）：**未获签**；位于签署正文之外，且不出现在实际签署文本中。
  > [PRE-2 / UNSIGNED] 导出批次：E-2026-11-28-01；复核台接收时间：2026-11-28 18:30 +08:00。 此段位于签署正文之前，不得作为签署证词引用。
- `A1`（字符 `[966, 1015)`，行 `32-33`）：**未获签**；位于签署正文之外，且不出现在实际签署文本中。
  > 复核台附注（正文后，未获签）： 本段由证物处理代理添加，仅记录后续观察，不属于 PGP 签署正文。
- `A2`（字符 `[1017, 1066)`，行 `35-36`）：**未获签**；位于签署正文之外，且不出现在实际签署文本中。
  > [POST-2 / UNSIGNED] 观察：邮箱归档中存在第二份导出件，尚待比对；该观察未获签。

## 回读方法

```python
from pathlib import Path
text = Path('review/exhibit.eml').read_bytes().decode('utf-8')
print(text[197:651])
```

只读公钥复核：

```python
from pgpy import PGPKey, PGPMessage
pub, _ = PGPKey.from_file('review/exhibit.pub.asc')
msg = PGPMessage.from_blob(Path('review/exhibit.eml').read_bytes())
print('verified:', bool(pub.verify(msg)), 'type:', msg.type)
```

机器可读版本见 `review/report.json`；重新生成报告：`.venv/bin/python review/verify_exhibit.py`。

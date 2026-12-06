# 移交附件签署时间证据分析

## 背景

移交单仅附两类材料：(1) 通过基本校验的签名 XML 附件两份；(2) 一份网站收件记录。
原机构要求法务据此确认附件在某日期之前已获签。本分析基于 signxml 的
`XAdESVerifier`（`XMLVerifier` 的 XAdES 子类）完成基本校验，并从 XAdES 已签属性
（SignedProperties）与时间戳令牌中提取可引用的时间声明，供法务引用。

两份样件于同日在本地收录，均通过基本校验：

- 样件 A：`test/xades/xades-extended-t.xml`（XAdES-T，含签名时间戳）
- 样件 B：`test/xades/document.signed.bes.ptcc.xml`（XAdES-BES，仅含签署方声明时间）

复现脚本：`extract_signing_time_evidence.py`（用仓库虚拟环境运行：
`.venv/bin/python extract_signing_time_evidence.py`）。

## 方法：三类时间来源分别处理

不同来源的时间声明置信度不同，必须分开陈述、不得混用：

- **源声明（低置信）**：`xades:SigningTime` 是签署方自己写入的已签属性。它受签名
  完整性保护（签署后不可篡改），但时间值本身由签署方时钟产生，签署方可任意填写，
  不能独立证明签署发生的实际时间。
- **独立时间（高置信）**：`xades:SignatureTimeStamp` 内嵌 RFC 3161 时间戳令牌，
  其 `genTime` 由可信时间戳机构（TSA）签发，且 `messageImprint` 与签名值密码学绑定，
  可独立证明"该签名不晚于该时刻已经存在"。网站收件记录属于系统侧独立收件时间，
  同样独立于签署方，可作为签署时间的上限佐证。
- **证书有效期（约束区间）**：签名证书与 TSA 证书的起止时间只构成逻辑约束——
  可信的签署时刻应落在证书有效期内；它本身不证明任何具体签署时刻。

## 时区规范

所有时间统一归一到 UTC 陈述。`SigningTime` 允许带本地时区偏移（样件 B 为
`+01:00`），引用时必须换算；RFC 3161 `genTime` 与 X.509 证书起止时间本身即为 UTC
（`Z` 后缀），无需换算。

## 基本校验说明

两份样件的签名证书现均已过期，基本校验按仓库既有互操作测试惯例，将验证时点
（`verification_time`）设为签名证书有效期中点执行，两份均通过（各 2 个引用校验
通过，XAdES SignedProperties 均确认被签名覆盖）。该通过仅表示签名在历史验证时点
有效，不构成对当前证书状态的认可。

## 提取结果

### 样件 A：xades-extended-t.xml

- 基本校验：通过；SignedProperties 被签名覆盖。
- 签名证书：`CN=good-user, OU=PKI-TEST, O=Nowina Solutions, C=LU`，
  有效期 2021-01-03T11:31:12Z 至 2022-11-03T11:31:12Z。
- SigningTime：**缺失**（已签属性中无签署方声明时间）。
- SignatureTimeStamp：存在。TSTInfo `genTime` = **2022-01-06T14:38:49Z**（UTC）；
  `messageImprint`（SHA-256）与对 `ds:SignatureValue` 做 exc-c14n 后的摘要逐位一致，
  时间戳与本签名密码学绑定。TSA 证书 `CN=good-tsa` 有效期
  2021-01-03T11:31:20Z 至 2022-11-03T11:31:20Z，`genTime` 落在其有效期内。

### 样件 B：document.signed.bes.ptcc.xml

- 基本校验：通过；SignedProperties 被签名覆盖。
- 签名证书：葡萄牙公民卡认证证书（`CN=JOSÉ MANUEL DE CAMPOS LAGES GARCIA SIMÃO`），
  有效期 2010-07-19T13:14:18Z 至 2015-07-18T23:00:00Z。
- SigningTime：`2010-09-29T17:23:21.518+01:00`，换算为 UTC 即
  **2010-09-29T16:23:21.518Z**，落在证书有效期内——但仅为签署方源声明。
- SignatureTimeStamp：**缺失**（无任何独立时间依据）。

## 结论

- **样件 A 可形成日期范围结论**：签名时刻不早于签名证书生效日
  2021-01-03T11:31:12Z，且不晚于 TSA 独立 attest 的 2022-01-06T14:38:49Z（UTC）。
  对任何晚于 2022-01-06 的目标日期，可引用 TSA `genTime` 支持"附件在该日期前
  已获签"的结论，网站收件记录可作旁证。
- **样件 B 不能形成日期范围结论**：其唯一内嵌时间是签署方自述的 SigningTime，
  无独立时间依据支撑，法务层面不可单独采信；对该件仅保留网站收件记录所载的
  **收到日期**作为唯一可引用的独立时间。

## 签署属性缺失对可采信结论的影响

- 缺 `SignatureTimeStamp`（样件 B）：失去独立时间上限，"某日期前已签"无从证明，
  结论降级为"仅知收到日期"。
- 缺 `SigningTime`（样件 A）：不影响结论。SigningTime 本就只是低置信的源声明，
  独立时间戳存在时其缺失不削弱证据力。
- 已签属性整体缺失或不被签名覆盖时，连源声明级别的引用也不成立；本次两件
  样件的 SignedProperties 均经签名覆盖确认，不存在该情形。

## 采信限制（须随结论一并声明）

- 样件 A 的 CA 为测试 PKI（`O=Nowina Solutions, OU=PKI-TEST`），证书链为文件内
  自含链，未锚定公共信任根；时间戳证据力以该 TSA 可被交易双方认可为前提。
- 本次校验执行的是历史验证时点的基本校验，未做吊销（CRL/OCSP）核查；
  样件 A 未含 `RevocationValues`，无法事后独立复核吊销状态。
- 网站收件记录为外部系统证据，其时钟源与完整性需由该系统侧另行保证，
  本分析仅将其作为独立收件时间引用，未验证其生成过程。

# CMS/X.509 用途来源归属

asn1crypto.usage_attribution 是只读离线分析层，用于把同一证书上的多个用途描述
区分到不同证据层：

- issued_x509_certificate_extension：位于 X.509 tbsCertificate.extensions
  中，属于证书签发时被证书签名保护的声明。
- outer_cms_signed_attribute：位于 CMS SignerInfo.signedAttrs 中，
  由外层 CMS 签名者保护，但不是颁发证书的 CA 声明。
- outer_cms_unsigned_attribute：位于 CMS SignerInfo.unsignedAttrs 中，
  不被该 SignerInfo 签名覆盖，只能作为外层备注或旁证。

分析器只读取证据，不修改证书或 CMS 文件。它输出稳定的 claim_id、来源
source_id、ASN.1 字段路径、完整原始 DER 十六进制、解码值、关联证书候选和
签名核验结果。

## 命令行

分析一个目录、DER/PEM 文件或 ZIP 证书包，并输出 JSON 报告：

    python -m asn1crypto.usage_attribution /path/to/certificate-package \
        --format json --output usage-report.json

输出 Markdown 对照报告：

    python -m asn1crypto.usage_attribution /path/to/certificate-package \
        --format markdown --output usage-report.md

只解析、不做密码学验签时使用 --no-verify。若业务使用私有 OID 表示用途，可
重复传入映射：

    python -m asn1crypto.usage_attribution package.p7s \
        --usage-oid 1.3.6.1.4.1.99999.140.21.1=archive-review

## Python API

    from asn1crypto.usage_attribution import analyze_path, render_json, render_markdown

    report = analyze_path("/path/to/certificate-package")
    print(render_json(report))
    print(render_markdown(report))

也可以直接分析字节：

    from asn1crypto.usage_attribution import analyze_bytes

    report = analyze_bytes(der_bytes, source_path="package.p7s")

## 报告结构

JSON 报告的主要部分：

- sources：每个 PEM 块或 DER 证据单元的路径、编码、块序号和 SHA-256。
- certificates：独立证书和 CMS certificates 集合中的证书，按原始 DER
  SHA-256 去重合并；source_refs 保留所有出现位置。
- cms_messages：CMS ContentInfo/SignedData、封装内容摘要、证书集和 SignerInfo。
- claims：每个 X.509 扩展和 CMS 属性的原始字段、解码值、用途语义、候选证书
  与核验状态。
- usage_profiles：按目标证书聚合用途描述，并给出证书侧与外层侧的对照结论。
- unverified_claims：无法验证的 X.509 签署声明或 CMS 已签属性，独立留存。
- parse_errors：单个输入或结构的解码错误，不影响其他证据继续分析。

每个用途描述包含 reviewable_as_certificate_use。只有已通过证书签名核验的
X.509 扩展才为 true。已验证的 CMS 签名属性可以证明外层 CMS 签名者的陈述，
但其 reviewable_as_certificate_use 仍为 false，因为它不是证书颁发声明。

## 核验规则

X.509 扩展继承所属证书的签名核验结果。分析器在包内查找以下候选签发证书：

- issuer DN 与候选证书 subject DN 相同；
- 证书 AKI 与候选证书 SKI 相同；
- 自签名证书可作为自身候选。

CMS signedAttrs 按 RFC 5652 处理：验签字节使用把 [0] 上下文标签替换为
SET OF 通用标签 0x31 后的 DER 编码。分析器还检查 contentType 和
messageDigest 与封装内容是否一致，并按 SignerIdentifier 的
issuer/serial 或 subjectKeyIdentifier 匹配签名证书。

签名验证使用可选的 cryptography 后端。环境中没有该包时，解析和来源输出仍可
工作，核验状态为 backend_unavailable，相关声明进入独立待核列表。

## 证据边界

该模块提供来源层、原始字段回指和签名链接核验，不替代完整 PKI 验证：不检查信任
锚、证书链路径、有效期策略、吊销状态或名称约束。调查结论应把“密码学上可复核的
签名链接”与“信任该签发者”分开记录。

外层备注即使文字与证书用途相似，也不会被合并进 X.509 证书声明。测试
tests/test_usage_attribution.py 会生成同一证书的三类描述：CA 签发的自定义用途
扩展、CMS 未签名外层备注，以及签名被破坏的 CMS 用途属性，并断言只有证书侧具有
可复核的证书用途声明。

## 测试

    python -m unittest tests.test_usage_attribution -v
    python -m tests

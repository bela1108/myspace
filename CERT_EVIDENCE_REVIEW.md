# 2015 年签收证书离线复核

## 结论

交接记录中的两份无秘钥公开叶子证书，本次按 `codex.crt` 与 `admin.ch.crt` 核对：

> 仓库内没有单独的交接正文文件；这里按“已公开、无对应私钥、2015 年有效期有交集、终端实体叶子证书”把交接记录映射到 `tests/fixtures/geotrust_certs/codex.crt` 和 `tests/fixtures/admin.ch.crt`。如果交接记录实际指向另一对文件，只需替换 `evidence/handover_2015_receipts.json` 中的证书路径，判定逻辑不变。

- `codex.crt` 在虚构签收时点 `2015-06-01T10:00:00Z` **通过**时间、终端实体角色、`digital_signature`、`client_auth`、调用方身份固定值和链签名检查；可以作为当时该身份的签收候选证书。
- `admin.ch.crt` 的时间也在同一区间内，但 **不能支持同一笔签收**：它只有 `server_auth`，证书策略还明确写明“仅用于 SSL Web 服务器认证”；其主体、SAN、组织名和 SHA-256 指纹也与调用方确认的 `codexns.io` 身份不符。
- 因此，“两份都能支持当时那笔签收”的复查意见不成立。时间有效只是必要条件，不是授权本身。
- 两张证书在 `2026-11-30` 都已过期，但这不改变对 `2015-06-01` 当时可证明结果的判断。

## 核对对象

| 项目 | `codex.crt` | `admin.ch.crt` |
| --- | --- | --- |
| 主体 | `CN=codexns.io, O=Codex Non Sufficit LC` | `CN=www.admin.ch, O=Swiss Government PKI` |
| 签发者 | `GeoTrust EV SSL CA - G4` | `Swiss Government SSL CA 01` |
| notBefore | `2014-12-17T00:00:00Z` | `2015-04-21T11:08:25Z` |
| notAfter | `2015-10-29T23:59:59Z` | `2018-04-20T11:08:25Z` |
| keyUsage | `digital_signature`, `key_encipherment` | `digital_signature`, `key_encipherment` |
| extendedKeyUsage | `server_auth`, `client_auth` | `server_auth` |
| 证书策略提示 | GeoTrust 法律声明链接 | “The purpose of this certificate is solely intended for SSL web server authentication.” |
| SHA-256 | `e56d973a227755e4856f7178da4d69930ce287f8855ebe1a8cf7fe7880eba5f0` | `efc5f63c504bd56ae82cb1a658d1ec6dea28ad4e188955654275b18026e8c3cb` |

两张证书的有效期交集为 `2015-04-21T11:08:25Z` 至 `2015-10-29T23:59:59Z`。虚构回执 `RCPT-2015-0601-001` 的签收时点取交集内的 `2015-06-01T10:00:00Z`。

## 主例：同一笔签收、同一调用方身份

调用方独立确认的签收身份为 `Codex Non Sufficit LC / codexns.io`，并固定证书 SHA-256 为 `e56d973a227755e4856f7178da4d69930ce287f8855ebe1a8cf7fe7880eba5f0`。回执要求签收者具备 `digital_signature` 与 `client_auth`。

### `codex.crt`

- 时间：`PASS`，签收时点落在有效期内。
- 角色：`PASS`，`basicConstraints CA=false`，是终端实体证书。
- keyUsage：`PASS`，包含 `digital_signature`。
- extendedKeyUsage：`PASS`，包含 `client_auth`。
- 身份：`PASS`，SHA-256、SAN 中的 `codexns.io`、组织名 `Codex Non Sufficit LC` 均与调用方记录一致。
- 链：`PASS`。`codex.crt` 由 `GeoTrust EV SSL CA - G4` 签发，中间证书由 `GeoTrust Primary CA` 签发；两级签名、issuer/subject 名称链和 AKI/SKI 均匹配，根证书 SHA-256 与固定值 `37d51006c512eaab626421f1ec8c92013fc5f82ae98ee533eb4619b8deb4d06c` 一致。
- 当前状态：`WARN`，已过期；仅作提示，不参与历史判定。
- 结论：`ACCEPT`，针对 `2015-06-01` 的证书资格成立。

### `admin.ch.crt`

- 时间：`PASS`，签收时点落在有效期内。
- 角色：`PASS`，是终端实体证书。
- keyUsage：`PASS`，包含 `digital_signature`。
- extendedKeyUsage：`FAIL`，只有 `server_auth`，缺少签收要求的 `client_auth`。
- 策略：证书自带用户提示明确限定“仅用于 SSL Web 服务器认证”，与业务签收职责冲突。
- 身份：`FAIL`，SHA-256 不匹配调用方固定值，SAN 只有 `www.admin.ch`，组织为 `Swiss Government PKI`，不是 `codexns.io / Codex Non Sufficit LC`。
- 链：`UNKNOWN`，现有夹具未提供其签发 CA；即使补链，也不能弥补用途和身份失败。
- 结论：`REJECT`。时间通过与调用方确认的身份、允许职责是相互独立的检查项，不能互相替代。

## 链角色不能被误当成签收授权

`GeoTrust EV SSL CA - G4` 和 `GeoTrust Primary CA` 同样是无秘钥公开证书，且在 `2015-06-01` 时间有效，但它们是链上的签发者，不是回执签收者：

- 中间证书：`basicConstraints CA=true, pathLen=0`，keyUsage 只有 `key_cert_sign`、`crl_sign`，没有 `digital_signature`。
- 根证书：自签信任锚，keyUsage 只有 `key_cert_sign`、`crl_sign`。
- 因此它们的作用是证明 `codex.crt` 的签发链，而不是自身作为业务回执的签名实体。把“链能验通”写成“中间证书也能签收”同样是职责混淆。

## 演示：有时间覆盖、没有用途授权

虚构回执 `RCPT-DEMO-2016-0115-001`：

- 签收时点：`2016-01-15T09:30:00Z`。
- 证书：`tests/fixtures/admin.ch.crt`。
- 调用方确认身份：`Swiss Government PKI / www.admin.ch`，并固定该证书 SHA-256 为 `efc5f63c504bd56ae82cb1a658d1ec6dea28ad4e188955654275b18026e8c3cb`。
- 业务要求：`digital_signature` 与 `client_auth`。

结果：

- 时间：`PASS`，`2016-01-15` 落在 `2015-04-21` 至 `2018-04-20` 内。
- 身份：`PASS`，指纹、SAN 和组织名均匹配。
- keyUsage：`PASS`，包含 `digital_signature`。
- extendedKeyUsage：`FAIL`，只有 `server_auth`，没有 `client_auth`。
- 决策：`REJECT`，唯一阻断项就是用途授权。

这个例子刻意让时间、身份和签名位都通过，只保留 EKU 不通过，用来证明“当时仍有效”不能推出“有权签收”。

## 边界与独立佐证

- 本次只用公开证书和公钥，没有使用任何私钥；证书链签名可以用公钥离线验证。
- 没有联网获取 AIA、OCSP 或 CRL，因此**吊销状态为 `UNKNOWN`**。离线结论只覆盖证书字节能证明的时间、用途、身份和链关系。
- 当前过期不是吊销，也不能倒推历史时点无效；反过来，历史时点有效也不能推出今天仍可用于新签收。
- 证书有效期覆盖只证明“该证书在声明时点处于有效区间”，不证明回执确实在该时点签署。独立的 RFC 3161 时间戳、第三方签收日志或对方系统记录才是事件时间的独立佐证；CMS `signingTime` 之类由签名方自报的时间不能单独当作独立时间证据。
- 调用方固定的 SHA-256 是指纹级独立佐证；仅凭证书里自报的 `CN` 或 `O` 不构成独立身份确认。
- `codex.crt` 有 `digital_signature`，但没有 `non_repudiation`。本演示把回执要求定义为 `digital_signature + client_auth`；如果业务/法律规则要求 `non_repudiation`，则 `codex.crt` 也会因缺少该位而不合格，不能把本结论外推成法律意义上的不可否认签收。
- 虚构回执没有真实签名值，所以本次没有验证“回执签名由该证书私钥产生”这一层。若要做完整的不可否认性判断，还需要回执原文、签名值、可信时间戳/签收日志，以及历史吊销证据。
- `admin.ch.crt` 的签发链未包含在现有夹具中，故其链状态为 `UNKNOWN`；这不影响本次因 EKU 和身份失败而作出的拒绝结论。

## 复跑

```bash
python cert_evidence.py evidence/handover_2015_receipts.json --root .
python cert_evidence.py evidence/handover_2015_receipts.json --root . --json
```

输出包含每个检查项的 `PASS` / `FAIL` / `WARN` / `UNKNOWN`、链的逐步签名结果、当前是否过期以及最终 `ACCEPT` / `REJECT`。默认返回 0；加 `--fail-on-reject` 可在 CI 中把任一拒绝变成非零退出码。

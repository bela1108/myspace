# 交付证明：字段类别级声明授权与局部撤销

本目录用一份**含两类清单项、两把测试密钥**的签名 JSON 交付清单，证明
signedjson.claims 在不改变 signedjson 既有签名规范的前提下，能够对同一份
签名 JSON 给出**字段类别级验收结论**，并证明合规撤销只在指定范围局部生效。

## 业务场景

- 合规组准许供应商甲（实体 supplier-packaging，测试密钥 A，key id
  ed25519:supplier-a）确认 packaging（包装字段），覆盖 line-alpha 与
  line-beta 两条产品线。
- 另一主体乙（实体 license-authority，测试密钥 B，key id
  ed25519:license-b）具备 license（许可证字段）确认资格，覆盖两条产品线。
- 同一份交付清单由甲、乙分别用各自 Ed25519 密钥签名（多角色签名，签名格式仍是
  signedjson 既有 signatures.<entity>.<alg:version> 规范）。
- 清单还包含一个组合字段项 COMBO-ALPHA-001（同时声明
  ["packaging", "license"]）和一个未纳入类别目录的未知业务字段项
  BIZ-UNKNOWN-001（类别 carbon_footprint）。
- 发布后，合规组仅撤销供应商甲在 line-alpha 产品线上的包装确认资格
  （撤销记录 REV-A-PKG-ALPHA-20261203）。

## 证明结论

| 类别 / 作用域 | 发布时快照 | 当前复核（撤销后） | 确认主体 |
| --- | --- | --- | --- |
| packaging @ product_line=line-alpha | accepted | **revoked** | supplier-packaging |
| packaging @ product_line=line-beta | accepted | accepted（不受影响） | supplier-packaging |
| license @ product_line=line-alpha | accepted | accepted（不受影响） | license-authority |
| license @ product_line=line-beta | accepted | accepted（不受影响） | license-authority |
| 组合项 COMBO-ALPHA-001 | accepted（两类齐全） | **partial**：packaging=revoked，license=accepted | 甲+乙 |
| 未知字段 carbon_footprint | unknown_category | unknown_category（始终明确，不自动通过） | - |
| 甲、乙两份 Ed25519 签名 | 全部验证通过 | 全部验证通过（发布证明保留） | - |

结论要点：撤销只命中 (supplier-packaging, packaging, product_line=line-alpha)
这一个类别-作用域；同一供应商的 line-beta、另一主体的全部许可证字段、以及两份
密码学签名本身都保持有效。发布时策略快照（撤销前）的验收结论原样保留在
publication_review.json 中，满足“保留发布时的证明”；current_review.json
满足“当前复核需要”。

## 产物清单

- delivery_checklist.py：可重复运行的证明脚本（构造清单、双密钥签名、两次评估、
  断言、写产物、回盘走原验证）。
- test_keys.json：两把**确定性测试密钥**（固定 seed，仅用于测试，禁止生产使用），
  含 seed、私钥 base64 与公钥 base64。
- delivery_checklist.signed.json：那份双角色签名的交付清单（展示用美化 JSON；
  签名针对 canonical JSON，回盘后仍可验证）。
- publication_review.json：发布时证明，含当时策略快照（无撤销）与完整报告。
- current_review.json：当前复核报告，含撤销记录与字段类别级结论。
- proof_checks.json：19 项证明检查的逐条 PASS/FAIL 与明细。

所有 JSON 产物由固定 seed 与固定时间戳生成，重复运行哈希不变。

## 复现方式

在仓库根目录使用项目虚拟环境运行：

    .venv/bin/python delivery/delivery_checklist.py

脚本退出码为 0 表示 19 项检查全部通过；控制台会打印两份报告摘要和检查清单。
也可以运行测试套件（其中 tests/test_delivery_proof.py 会以进程内方式执行同一
证明并再次运行 main() 回盘校验）：

    .venv/bin/python -m unittest discover -s tests

## 实现与 API 概览

新增可选模块 signedjson/claims.py，既有 signedjson/sign.py、
signedjson/key.py 与签名线格式**未做任何修改**。评估流水线为：

1. verify_document_signatures / evaluate_claims 内部对每个
   (entity, key_id) 调用原有 signedjson.sign.verify_signed_json，失败被捕获为
   显式 SignatureResult，不会中断多角色报告。
2. AuthorizationRegistry 记录 Grant（实体-类别-作用域）与 Revocation
   （可按产品线等维度局部撤销）；snapshot() 生成不可变 AuthorizationView，
   发布证明与当前复核各用一个快照。
3. KeyRing 按 (entity, key_id) 注册公钥，支持同一实体多密钥轮换。
4. evaluate_claims(...) 输出 AcceptanceReport，包含：
   - signature_results：每条签名的原验证结果；
   - fields：每个清单项的聚合结论；组合字段给出每个类别贡献 CategoryResult
     与 partial 标记；
   - category_conclusions：按 (category, scope_label) 聚合的字段类别级验收
     结论（状态、是否 accepted、签名主体、关联 item、原因）；
   - review_flags 与 to_dict()（可直接 JSON 序列化）。

关键状态码：accepted、revoked、signature_invalid、unknown_signer、
not_authorized、missing_signature、unknown_category、malformed_item。

作用域匹配规则：授权/撤销的 scope 是项 scope 的约束子集，空 scope 表示全量；
撤销优先于授权，因此精确到 product_line=line-alpha 的撤销不会波及 line-beta。
未在 known_categories 目录中的业务类别一律得到 unknown_category，不会被静默
接受。

## 测试

- tests/test_claims.py：17 项单元/集成测试，覆盖本场景、篡改载荷/单签名、
  无签名、未注册密钥、有效签名但未授权、同实体多密钥、作用域子集匹配、
  自定义字段名 schema、报告 JSON 序列化等。
- tests/test_delivery_proof.py：3 项测试，导入并运行本交付脚本的场景与检查。

运行完整测试（仓库原生 unittest 方式）：

    .venv/bin/python -m unittest discover -s tests

本环境沙箱禁止 stat 仓库的祖先目录，pytest 9 收集期会触发 PermissionError
（对未改动的基线测试同样如此）；unittest 下 43 项全部通过。

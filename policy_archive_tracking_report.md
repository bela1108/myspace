# 证书策略路径用途追踪实现报告

## 1. 任务要点

本题要求在 asn1crypto 已有 X.509 结构解析能力之上，建立面向本地审批输入的离线用途追踪：

- 从证书中提取 Certificate Policies、Policy Mappings、Policy Constraints、Inhibit Any Policy、Key Usage、Extended Key Usage 和扩展 critical 标记。
- 对多个中间证书候选分别保留候选路径，不能只选择第一个签发者。
- 同一张终端证书存在两条连接路径时，必须逐条计算策略来源。
- 只有同一路径上存在显式 PolicyMapping，且映射结果能到达本地审批要求的 OID，该路径才能为材料归档结论提供依据。
- 普通政策名称、UserNotice 文本或审批标签相同，不能替代 OID 映射。
- Policy Constraints 必须绑定到具体证书和路径位置解释，不能把一条路径上的限制套用到另一条候选路径。

## 2. 交付文件

- policy_archive_audit.py：核心只读审计模块和命令行入口。
- policy_archive_demo.py：生成双路径合成 PKI、审批输入和审计报告的可复现演示器，也被单元测试复用。
- tests/test_policy_archive_audit.py：8 个 unittest/pytest 用例。
- examples/policy-archive-demo/：本次生成的 PEM 证书、approval.json、audit-report.json 和简版 audit-report.md。

未修改 asn1crypto 包本身；新模块直接使用 asn1crypto 解析 PEM/DER 和扩展，密码学签名校验使用环境中已有的 cryptography 作为可选增强。

## 3. 双路径样例拓扑

样例使用以下合成 OID：

- 机构 A 材料归档策略：1.3.6.1.4.1.99999.140.56.1
- 合作机构 B 材料归档策略：1.3.6.1.4.1.99999.140.56.2
- 仅本地办公策略：1.3.6.1.4.1.99999.140.56.9
- 自定义归档 EKU：1.3.6.1.4.1.99999.140.56.10

证书角色如下：

- examples/policy-archive-demo/root_a.pem：机构 A 信任根，携带 OID ...56.1。
- examples/policy-archive-demo/internal_office_root.pem：内部办公根，携带 OID ...56.9，并带 critical 的 PolicyConstraints（requireExplicitPolicy=0、inhibitPolicyMapping=0）。
- examples/policy-archive-demo/bridge_archive_candidate.pem：桥接候选中间证，与本地候选使用相同主体 DN 和相同中间公钥；其 PolicyMappings 显式映射 ...56.1（issuer domain）到 ...56.2（subject domain）。
- examples/policy-archive-demo/local_office_candidate.pem：本地办公候选中间证，与桥接候选共享同一主体和公钥，但只携带 ...56.9，没有 PolicyMappings。
- examples/policy-archive-demo/material_archive_leaf.pem：同一张终端证书，由共享中间密钥签名；同时携带 ...56.2 和 ...56.9，含 critical KeyUsage=digitalSignature 与自定义归档 EKU；...56.9 的 UserNotice 文本和审批标签均为“材料归档政策”。

因为两张中间候选证书共享同一主体名称和公钥，同一张终端证书可以形成两条密码学上均有效的连接路径。审计器不会把它们合并成一条链。

当前 examples/policy-archive-demo/audit-report.json 的结果为：

- 总裁决：approved。
- 选中路径：path-518dfa1fe5f8cfd6。
- 该路径 eligible，证据为 leaf 的 ...56.2 经桥接证上的显式映射到达本地要求的 ...56.1，basis_type=explicit_policy_mapping。
- 另一条路径 path-ee71f2184f1dbc73 为 rejected。
- 拒绝码包含 policy_name_equality_without_mapping 和 required_policy_not_reached。
- 两条路径的所有链边签名校验均为 valid，主体 DN 和 AKI/SKI 均匹配。

重新运行演示器会生成新密钥和新的 path_id/fingerprint，但裁决结构和断言不变。

## 4. 实现方法

### 4.1 证据提取

CertificateRecord 使用 asn1crypto.x509.Certificate 保存原始证书，并通过 OID 对象的 dotted 属性取得规范 OID。friendly native 名称只作为展示字段；例如 anyPolicy 的 native 可能是 any_policy，但身份判断始终使用 2.5.29.32.0。

提取内容包括：

- 证书主体、签发者、序列号、有效期、SHA-256 指纹、SKI、AKI。
- BasicConstraints、CA 标志和 pathLenConstraint。
- KeyUsage 与 ExtendedKeyUsage。
- CertificatePolicies 的 OID、符号名、CPS 和 UserNotice。
- PolicyMappings 的 issuerDomainPolicy 与 subjectDomainPolicy。
- PolicyConstraints 的 requireExplicitPolicy 和 inhibitPolicyMapping。
- InhibitAnyPolicy。
- 每个扩展的 OID、名称、critical 标志和 JSON 安全值；未知或不可解析扩展保留 parse_error 与 raw_hex，不会使整个证书池加载失败。

### 4.2 候选路径枚举

CertificateStore 按证书指纹去重，并按 subject DER 与子证 issuer DER 精确匹配签发者候选。若子证 AKI 与候选 SKI 都存在，会记录是否一致并优先排序，但不会提前丢弃候选。

enumerate_leaf_paths 从指定终端证书或所有非 CA 证书出发做简单路径 DFS：

- 审批输入给出 trust_anchor_fingerprints 时，到达任一配置锚点即形成完整路径。
- 未配置锚点时，保留到达自签发终端的路径并检查自签名状态。
- 环和超过 max_path_depth 的情况写入 enumeration_diagnostics。
- 每个候选中间证都产生独立 PathEvaluation，输出各自节点、边、策略轨迹、匹配、阻断和复核项。

### 4.3 路径内策略回溯

路径在内部按 leaf-to-anchor 顺序保存，策略回溯从终端证书的每个 policy OID 开始：

1. 遇到中间证书上的 PolicyMapping 时，以当前 OID 匹配 mapping.subject_policy_oid。
2. 匹配后沿映射反推到 mapping.issuer_policy_oid，并记录具体证书指纹、映射 OID 和方向。
3. 没有匹配映射时，OID 身份保持不变；不会根据中文名称或标签创建等价关系。
4. 多个映射分支会展开为多个 policy lineage。
5. 最终 OID 等于审批要求 OID 且存在映射跳时，标记 explicit_policy_mapping；终端直接携带要求 OID 时标记 same_policy_oid。

因此，样例中的路径一可以由 ...56.2 经显式映射得到 ...56.1；路径二上的 ...56.9 即使显示名称相同，也只能保持为 ...56.9，不能匹配 ...56.1。

### 4.4 约束的位置解释

mapping_restriction 只检查当前映射节点朝向锚点方向的祖先证书，因此每条路径独立解释约束。当前可复核规则为：

- inhibitPolicyMapping=0：保守地抑制该约束之后的所有映射。
- inhibitPolicyMapping=n（n>0）：当映射节点与约束节点的位置距离不超过 n 时抑制该映射。
- 被抑制的映射进入 lineage.suppressed_mappings，并给出约束证书指纹、两个位置、skip_count 和 distance。
- requireExplicitPolicy 用于检查受约束覆盖的终端是否缺少 CertificatePolicies。
- 未知 critical 扩展不被静默接受，会产生 unknown_critical_extension 复核项，使路径进入 needs_review。

tests/test_policy_archive_audit.py 中专门构造了根证书带 inhibitPolicyMapping=0 的链，断言映射被抑制且目标策略不可达；同一链去掉约束后则由显式映射批准。

### 4.5 审批裁决

ApprovalRequest 支持：

- usage 和 required_policy_oids。
- policy_labels（仅审计展示，不参与匹配）。
- leaf_fingerprint。
- trust_anchor_fingerprints。
- validation_time。
- verify_signatures。
- required_key_usage 和 required_extended_key_usage。
- max_path_depth。

每条路径的 decision 为 eligible、needs_review 或 rejected。AuditReport 聚合所有路径：

- 任一 eligible 路径：报告 decision=approved，并选择排序后的第一个 eligible path_id 作为归档依据。
- 没有 eligible 但有 needs_review：报告 needs_review。
- 其余情况：rejected。

即使总体 approved，所有被拒绝的候选路径及其原因仍保留在 JSON 中，满足“多个中间证书候选保留各自可用路径”的审计要求。

## 5. 复现命令

运行新增测试：

    .venv/bin/python -m unittest tests.test_policy_archive_audit -v

使用禁用损坏 pytest 插件自动加载的方式运行 pytest：

    PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/pytest -q tests/test_policy_archive_audit.py

重新生成双路径样例：

    .venv/bin/python policy_archive_demo.py --output examples/policy-archive-demo

用 CLI 审计仓库内样例：

    .venv/bin/python policy_archive_audit.py --certs examples/policy-archive-demo --approval examples/policy-archive-demo/approval.json --json examples/policy-archive-demo/audit-report-cli.json --markdown examples/policy-archive-demo/audit-report-cli.md --require-approved

静态检查与既有 X.509 回归：

    ruff check --line-length 120 policy_archive_audit.py policy_archive_demo.py tests/test_policy_archive_audit.py
    .venv/bin/python -m unittest tests.test_x509

本次验证结果：

- 新增测试：8 passed / OK。
- 既有 tests.test_x509：Ran 522 tests，OK。
- Ruff：All checks passed。
- 三个新 Python 文件已按 120 列使用 Black 格式化。

## 6. 程序化调用示例

    from policy_archive_audit import ApprovalRequest, load_certificate_store, audit_store

    store = load_certificate_store(["/path/to/certificate-bundle-or-directory"])
    approval = ApprovalRequest.from_dict(
        {
            "usage": "material_archive",
            "required_policy_oids": ["1.3.6.1.4.1.99999.140.56.1"],
            "trust_anchor_fingerprints": ["<sha256-fingerprint>"],
            "validation_time": "2026-12-07T10:30:00Z",
            "required_key_usage": ["digital_signature"],
            "required_extended_key_usage": ["1.3.6.1.4.1.99999.140.56.10"],
        }
    )
    report = audit_store(store, approval)
    print(report.decision, report.selected_path_id)
    for path in report.path_evaluations:
        print(path.path_id, path.decision, [item["code"] for item in path.blockers])

## 7. 边界说明

该实现是面向离线审批输入的策略路径审计层，不是完整的 RFC 5280 证书验证器：

- 已检查链边密码学签名、证书有效期、DN/AKI/SKI 一致性、CA 标志、KeyUsage/EKU 和锚点配置。
- 未实现 CRL/OCSP 吊销检查、完整 name constraints、完整策略集合交集和所有路径长度规则。
- 约束计数采用报告中明确写出的保守位置规则，便于人工复核；接入生产审批时可按机构 PKI 策略进一步替换为完整路径校验状态机。
- 所有样例 OID、密钥和证书均为本地合成材料，不对应真实机构信任关系。


# 证书策略路径用途追踪报告

- 裁决: approved
- 选中路径: path-518dfa1fe5f8cfd6
- 验证时间: 2026-12-07T10:30:00Z
- 目标用途: material_archive
- 目标策略 OID: 1.3.6.1.4.1.99999.140.56.1

## 路径裁决

| 路径 | 终端证书前16位 | 裁决 | 依据类型 | 阻断原因 |
| --- | --- | --- | --- | --- |
| path-518dfa1fe5f8cfd6 | 990753a2ddf21264 | eligible | 1.3.6.1.4.1.99999.140.56.1:explicit_policy_mapping | - |
| path-ee71f2184f1dbc73 | 990753a2ddf21264 | rejected | - | policy_name_equality_without_mapping; required_policy_not_reached |

## 解释规则

OID 与同一路径上的显式 PolicyMapping 是策略等价的唯一依据；普通政策名称、展示文本或审批标签一致不能补全缺失映射。

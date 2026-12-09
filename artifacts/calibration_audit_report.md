# 标定阈值回放审核报告

- 结果：PASS
- 随机种子：20261209
- 曲线数量：256
- 标定跨度：1e-12 至 1e+08
- 状态与预期一致：256/256
- 已确认唯一交点：218 条
- 最大相对参考误差：2.614e-12 （限制 < 1e-09）
- 平均函数评估：175.53/条 （限制 < 250；最大值 278）
- 三起点变换一致性：True
- 相邻曲线隔离：True （['insufficient_evidence', 'confirmed_unique', 'no_root']）

## 状态分布

| 状态 | 数量 | 含义 |
| --- | ---: | --- |
| confirmed_unique | 218 | 已确认唯一交点 |
| insufficient_evidence | 4 | 证据不足 |
| multiple_authorized_roots | 18 | 多个合格交点 |
| no_authorized_root | 4 | 授权区间无交点 |
| no_root | 4 | 标定区域无交点 |
| tangent_evidence | 8 | 相切/重根证据 |

## 夹具类别

| 类别 | 数量 | 实际状态 | 平均评估次数 |
| --- | ---: | --- | ---: |
| authorized_branch_choice | 24 | confirmed_unique | 205.0 |
| close_coincident_roots | 6 | multiple_authorized_roots | 278.0 |
| multiple_authorized_roots | 12 | multiple_authorized_roots | 208.2 |
| no_root | 4 | no_root | 129.0 |
| nonfinite_evidence_gap | 4 | insufficient_evidence | 129.0 |
| root_outside_authorization | 4 | no_authorized_root | 167.0 |
| simple_unique | 194 | confirmed_unique | 166.6 |
| tangent_contact | 8 | tangent_evidence | 228.0 |

## 裁决口径

- confirmed_unique 仅用于授权区间内存在一个有括号和局部斜率证据的简单交点。
- multiple_authorized_roots 表示授权区间内有多个可区分交点，不签发阈值。
- tangent_evidence 表示相切或偶重接触，不能用低残差冒充唯一 crossing。
- no_authorized_root / no_root 分别表示根在授权外或全区域无交点。
- insufficient_evidence 表示非有限评估、预算缺口或无法排除隐藏交点。
- 逐案例证据见 calibration_audit_results.csv 与 calibration_audit_report.json。

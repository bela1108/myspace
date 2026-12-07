# 离线复算夹具

每个夹具是一个 JSON 文档，字段如下：

- `case_id` / `title`：漏洞标识与说明。
- `environment`：当前评估环境；`environments` 为空数组的来源适用于所有环境。
- `as_of`：评估日期（ISO 8601）。来源的 `valid_from` / `valid_until` 为闭区间，
  缺省一侧表示不限制。
- `approval_threshold`：签字审批线，默认 `7.0`。
- `sources[].claims`：来源声明的指标取值范围，值必须是 CVSS v4.0 规范中的合法缩写；
  单值用单元素数组表示。

## case_proceed.json（可推进分段）

- `vendor` 的高危向量已过有效期、`staging-only` 与 `prod-eu` 环境不匹配，二者均被剔除。
- 生效来源在 `PR` 上接受 `L/H` 一个范围，其余指标一致，属于 `consensus` 模式。
- 可成立区间为 1.0–1.1，整体低于审批线 7.0，判定 `signable`。
- 两个端点各自是完整、规范合法的 CVSS v4.0 向量，可直接用 `cvss.CVSS4` 复算。

## case_straddle.json（横跨审批线分段）

- 供应商与内部小组在 `AV`、`AT`、`PR`、`E` 上的取值集合互不相交，进入 `branched` 模式。
- 系统不会把供应商的 `AV:N` 与内部的 `PR:H/AT:P` 拼成新向量；每个分支只使用一个
  来源的完整声明，再叠加双方共同接受的指标。
- 供应商情形复算为 8.7（High，达到审批线），内部情形复算为 3.2（Low，低于审批线），
  包络区间 3.2–8.7 横跨 7.0，判定 `disputed_disjoint`，需要人工裁决后才能签字。

# YAML 防护配置签审往返检查（工单 DS20261202-MYSPACE-PY130-049）

本目录是 `yaml_signoff` 工具的工单样例与产物：

- `approved-guard-config.yaml`：已审批语义基线（字符串令牌 `'on'`）。
- `guard-toggle-plain.yaml`：两份近似 YAML 之一，裸写 `feature_toggle: on`。
- `guard-toggle-quoted.yaml`：两份近似 YAML 之二，引号写法 `feature_toggle: 'on'`。
- `roundtrip_report.json`：工具实跑生成的结构化签审结果。
- `SIGNOFF_REPORT.md`：可供工单显示的中文签审报告（最短业务路径 + 类型 + 规则）。

复现：

```bash
python -m yaml_signoff ticket \
  --fixtures-dir examples/yaml_signoff \
  --out-json examples/yaml_signoff/roundtrip_report.json \
  --out-md examples/yaml_signoff/SIGNOFF_REPORT.md

python -m yaml_signoff pair \
  examples/yaml_signoff/guard-toggle-plain.yaml \
  examples/yaml_signoff/guard-toggle-quoted.yaml \
  --loader safe \
  --approved examples/yaml_signoff/approved-guard-config.yaml
```

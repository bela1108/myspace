# 离线 Signed JSON 一致性校对工作区

任务 `ds20261203-myspace-py130-066` 的演示证据与校对产物，全部由 `investigation_audit` 生成，
使用一次性临时 Ed25519 测试密钥（公钥指纹 `sha256:e22d79af22e790c1…`）。

## 目录结构

- `keys/`：临时测试密钥元数据与公钥/私钥（仅演示用）。
- `cases/case_01_consistent_pair/`：两份相同证明的两个载体副本。
- `cases/case_02_approval_changed/`：原件与仅改 `approval.status` 的材料。
- `cases/case_03_materials_incomplete/`：声明 3 份材料但 bundle 仅 2 份。
- `reports/consistency_report.md`：中文校对报告（脱敏，不复述隐藏字段）。
- `reports/audit_result.json`：结构化校对结果。

## 一键复现

```bash
.venv/bin/python -m investigation_audit demo --rebuild
```

只校对已有产物：

```bash
.venv/bin/python -m investigation_audit audit-all --root audit_work
```

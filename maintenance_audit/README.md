# 离线 COSE 对象维护声明复查

检验设备离线保存两份 COSE Sign1 对象(基准 + 维护后),维护记录声明
"只调整了未受保护的展示字段"。`cose_maintenance_audit.py` 利用 pycose
的消息与 header 表示做受控比较,输出三类清单:

1. **可解释字段变更**:落在声明范围内的未受保护展示字段
   (`DisplayNote`,自定义标签 -70002);
2. **持有签名能力者可确认的变化**:受保护头(含自定义 `IssuedAt`
   发布时间,标签 -70001)、payload、签名值。这些都在 COSE
   Sig_structure 覆盖范围内,改动后只有持有签名密钥的一方才能产出
   仍可通过验签的对象;
3. **未知扩展**:未在 pycose 属性注册表中的 header 标签(示例用
   -70099),审核者无法解释语义,只列出并核对两份对象是否一致。

## 运行

```sh
.venv/bin/python maintenance_audit/cose_maintenance_audit.py
```

产物写入 `maintenance_audit/artifacts/`:

- `base.cose`:基准对象;
- `group_a_display_only.cose`:第一组,仅改未受保护展示备注,原签名
  原样保留(未受保护头不在签名覆盖范围内,验签仍通过);
- `group_b_retimed.cose`:第二组,受保护发布时间被更换并用设备密钥
  重新签名;
- `audit_report.txt`:两组比较报告。

## 审核逻辑

认可维护声明的充要条件:受保护头零差异、payload 与签名值零差异、
未受保护头的全部差异都落在声明的展示字段集合内、未知扩展无变化。

- 第一组:差异只有 `DISPLAY_NOTE`,签名字节与基准完全一致且验签
  通过,与"只调展示字段"的声明吻合,认可。
- 第二组:`ISSUED_AT` 位于受保护头,属于签名覆盖结构;原签名必然
  失效,新签名能验签通过反而证明改动出自持钥者。无论哪种情况都与
  "只调展示字段"矛盾,拒绝。

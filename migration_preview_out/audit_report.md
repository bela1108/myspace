# DNS 迁移预览 · 内审待审清单

> **内部资料 / INTERNAL ONLY**：本文件包含保密区真实依赖名，仅供内审处理，不得随合作方公开工单发出。

- 源区（测试区）：testlab.example.
- 目标区（合作方复核区）：partner-review.example.
- 保密区策略后缀：ops-secret.internal.

## 分流结论

- 迁移种子记录：6 条；进入公开包：4 条；进入待审清单：2 条。
- 公开包共 7 行重绑定记录，已通过泄漏守卫校验，不含任何内审依赖名。
- 两条看似只改本地名称的记录中：portal 的闭包仅含可披露记录，进入公开包；ops-portal 的别名闭包触及保密区，进入本清单。

## 待审条目

### AUDIT-001 · ops-portal.testlab.example.（CNAME）

- 处置：暂缓公开，转内审
- 命中保密区：ops-secret.internal.
- 阻塞依赖名：bastion.ops-secret.internal.
- 判定原因：
  - alias closure reaches protected zone ops-secret.internal. via bastion.ops-secret.internal.
- 依赖闭包链路（含内部真实名称）：
    - [seed] ops-portal.testlab.example. CNAME ops-app -> ops-app.testlab.example.
    - [closure] ops-app.testlab.example. CNAME bastion.ops-secret.internal. -> bastion.ops-secret.internal. [保密依赖]
- 建议处置：暂缓发布该记录；将别名改指至已批准的公开目标，或取得保密依赖的书面披露许可后重跑预览。
- 可对外脱敏摘要（不含真实依赖名）：Migration record REDACTED_INTERNAL_01 (CNAME) cannot be published because its alias closure depends on restricted name(s): REDACTED_INTERNAL_03.

### AUDIT-002 · monitor.testlab.example.（CNAME）

- 处置：暂缓公开，转内审
- 命中保密区：ops-secret.internal.
- 阻塞依赖名：monitor.ops-secret.internal.
- 判定原因：
  - alias closure reaches protected zone ops-secret.internal. via monitor.ops-secret.internal.
- 依赖闭包链路（含内部真实名称）：
    - [seed] monitor.testlab.example. CNAME monitor.ops-secret.internal. -> monitor.ops-secret.internal. [保密依赖]
- 建议处置：暂缓发布该记录；将别名改指至已批准的公开目标，或取得保密依赖的书面披露许可后重跑预览。
- 可对外脱敏摘要（不含真实依赖名）：Migration record REDACTED_INTERNAL_05 (CNAME) cannot be published because its alias closure depends on restricted name(s): REDACTED_INTERNAL_06.

## 公开包内容（供合作方复核）

详见 public_package.zone 与 public_manifest.json；其中记录均已重绑定到目标区，相对名按新原点重定基，外部公开别名目标保持绝对名。

## 复核步骤

1. 内审逐条确认待审条目：批准披露、改指公开目标，或维持隔离。
2. 处理完成后调整迁移计划并重跑本预览，直到 audit_list.json 为空。
3. 核对 public_package.zone 可被 dnspython 解析且别名闭包完整。


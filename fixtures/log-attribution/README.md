# 离线常量归属夹具：两个本地包的同名日志去向来源

本夹具为 `javalang.attribution` 提供固定、可离线审查的 Java 源码，模拟“安全策略把日志去向写在 Java 注解参数里”的场景。所有 Java 源码只被 javalang 解析为 AST，不会被编译、加载或运行。

## 场景设计

两个彼此独立的本地包中，定义了同名注解 `LogRoute` 和同名 final 常量 `LOG_DEST`（以及中间常量 `DEFAULT_SINK`），但真实声明与取值不同：

| 包 | 注解声明 | 常量持有者 | 同名常量 | 解析出的日志去向 |
| --- | --- | --- | --- | --- |
| `com.acme.policy.file` | `com/acme/policy/file/LogRoute.java` | `LogDestinations` | `LOG_DEST` | `/var/log/acme/file-security.log` |
| `com.acme.policy.audit` | `com/acme/policy/audit/LogRoute.java` | `LogDestinations` | `LOG_DEST` | `kafka://audit-bus.acme.internal:9092/security-events` |

常量链：

- file 包：`LOG_DEST` → `DEFAULT_SINK` → `FILE_LOG_PATH` → 字面量 `/var/log/acme/file-security.log`
- audit 包：`LOG_DEST` → `DEFAULT_SINK` → `AUDIT_TOPIC` → 字面量 `kafka://audit-bus.acme.internal:9092/security-events`

`com.acme.app` 下的使用点覆盖三类判定与两种歧义：

| 文件 | 注解参数写法 | 期望状态 | 追踪目标 |
| --- | --- | --- | --- |
| `FileSecurityReporter.java` | `LogDestinations.LOG_DEST`（file 导入） | decidable | file 包 `LOG_DEST` 声明 |
| `AuditSecurityReporter.java` | `LogDestinations.LOG_DEST`（audit 导入） | decidable | audit 包 `LOG_DEST` 声明 |
| `DirectLiteralReporter.java` | 字符串字面量 | decidable | 参数内字面量 |
| `LocalConstantReporter.java` | 同类私有 `LOCAL_LOG_DEST` | decidable | 本类字段声明 |
| `StaticImportFileReporter.java` | 静态单导入的裸 `LOG_DEST` | decidable | file 包声明 |
| `StaticImportAuditReporter.java` | 静态单导入的裸 `LOG_DEST` | decidable | audit 包声明 |
| `AnnotationDefaultFileReporter.java` | 省略参数，走注解默认值 | decidable | file `LogRoute.destination` 默认链 |
| `AnnotationDefaultAuditReporter.java` | 省略参数，走注解默认值 | decidable | audit 默认链 |
| `AmbiguousStaticWildcardReporter.java` | 两个静态通配导入同名 `LOG_DEST` | ambiguous | 同时列出两个候选声明及取值 |
| `AmbiguousAnnotationWildcardReporter.java` | 两个类型通配导入同名 `LogRoute` | 注解 ambiguous，参数 decidable | 同时列出两个注解声明 |
| `ExternalQualifiedReporter.java` | 全限定第三方常量 | external_unresolved | `com.thirdparty.observability.LogSinks`（不在本地索引） |
| `ExternalImportReporter.java` | 显式导入的第三方 `LogSinks` | external_unresolved | `com.thirdparty.observability.LogSinks` |
| `RuntimeExpressionReporter.java` | `System.getProperty(...)` | unresolvable | 运行期值，按要求不执行 Java |

## 生成报告

在仓库根目录执行：

```sh
./fixtures/log-attribution/run_review.sh
```

或直接调用模块 CLI：

```sh
python -m javalang.attribution fixtures/log-attribution/src \
  --annotation LogRoute \
  --json fixtures/log-attribution/review-report.json \
  --md fixtures/log-attribution/review-report.md
```

产物：

- `review-report.json`：结构化报告，包含每个参数的状态、判定值、完整追踪链、歧义候选与跨包同名对照。
- `review-report.md`：人读审查报告，每个参数都能沿 `文件:行:列` 追到真正的注解声明与常量声明。

## 运行测试

```sh
python -m unittest javalang.test.test_constant_attribution -v
```

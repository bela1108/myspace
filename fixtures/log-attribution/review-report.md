# 注解参数离线常量归属审查报告

- 工具：`javalang.attribution`（schema 1.0）
- 扫描根：`fixtures/log-attribution/src`
- Java 文件：17（成功解析 17，解析错误 0）
- 索引类型声明：17；索引字段/常量/枚举项：7
- 扫描注解站点：17；输出参数归属：13
- 分析方式：仅基于 javalang AST 的离线静态归属，不编译、不运行目标 Java 代码

## 状态分布

| 参数归属状态 | 数量 | 含义 |
| --- | ---: | --- |
| `decidable`（可判定） | 9 | 字面量或常量链可折叠出确定值 |
| `external_unresolved`（外部未决符号） | 2 | 符号指向本地索引之外的包/依赖/JDK |
| `ambiguous`（导入歧义） | 1 | 导入规则给出多个同名候选声明 |
| `unresolvable`（不可静态判定） | 1 | 表达式非编译期常量或缺少初始化器 |

## 跨包同名来源对照

- 同名注解 `LogRoute`：
    - `com.acme.policy.audit.LogRoute` @ `com/acme/policy/audit/LogRoute.java:16`（annotation）
    - `com.acme.policy.file.LogRoute` @ `com/acme/policy/file/LogRoute.java:17`（annotation）
- 同名 final 成员 `DEFAULT_SINK`（2 个包内声明）：
    - `com.acme.policy.audit.LogDestinations.DEFAULT_SINK` @ `com/acme/policy/audit/LogDestinations.java:16` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events" [可判定]
    - `com.acme.policy.file.LogDestinations.DEFAULT_SINK` @ `com/acme/policy/file/LogDestinations.java:16` → 判定值 "/var/log/acme/file-security.log" [可判定]
- 同名 final 成员 `LOG_DEST`（2 个包内声明）：
    - `com.acme.policy.audit.LogDestinations.LOG_DEST` @ `com/acme/policy/audit/LogDestinations.java:19` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events" [可判定]
    - `com.acme.policy.file.LogDestinations.LOG_DEST` @ `com/acme/policy/file/LogDestinations.java:19` → 判定值 "/var/log/acme/file-security.log" [可判定]

## 参数追踪明细

### F0001 · [可判定] com/acme/app/AmbiguousAnnotationWildcardReporter.java:12:1

- 注解用法：`@LogRoute(destination = "/var/log/acme/wildcard-annotation.log")` @ `com/acme/app/AmbiguousAnnotationWildcardReporter.java:12:1`
- 注解类型归属：`LogRoute` 存在导入歧义，候选：
    - `com.acme.policy.file.LogRoute` @ `com/acme/policy/file/LogRoute.java:17`
    - `com.acme.policy.audit.LogRoute` @ `com/acme/policy/audit/LogRoute.java:16`
- 标注目标：type `AmbiguousAnnotationWildcardReporter` @ `com/acme/app/AmbiguousAnnotationWildcardReporter.java:13`
- 策略参数：`destination`，表达式 `"/var/log/acme/wildcard-annotation.log"` @ `com/acme/app/AmbiguousAnnotationWildcardReporter.java:12:11`
- 归属结论：可判定值 "/var/log/acme/wildcard-annotation.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `"/var/log/acme/wildcard-annotation.log"`（com/acme/app/AmbiguousAnnotationWildcardReporter.java:12:11）
    - 字面量 `"/var/log/acme/wildcard-annotation.log"` → 判定值 "/var/log/acme/wildcard-annotation.log"（string）

### F0002 · [导入歧义] com/acme/app/AmbiguousStaticWildcardReporter.java:13:1

- 注解用法：`@LogRoute(destination = LOG_DEST)` @ `com/acme/app/AmbiguousStaticWildcardReporter.java:13:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `AmbiguousStaticWildcardReporter` @ `com/acme/app/AmbiguousStaticWildcardReporter.java:14`
- 策略参数：`destination`，表达式 `LOG_DEST` @ `com/acme/app/AmbiguousStaticWildcardReporter.java:13:11`
- 归属结论：导入歧义，存在 2 个候选声明
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LOG_DEST`（com/acme/app/AmbiguousStaticWildcardReporter.java:13:11）
    - 引用 `LOG_DEST`（com/acme/app/AmbiguousStaticWildcardReporter.java:13:25）
- 候选声明明细：
        - 候选声明 `com.acme.policy.file.LogDestinations.LOG_DEST` @ `com/acme/policy/file/LogDestinations.java:19:25` → "/var/log/acme/file-security.log" [可判定]
            - 声明 `com.acme.policy.file.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
            - 引用 `DEFAULT_SINK`（com/acme/policy/file/LogDestinations.java:19:43）
            - 声明 `com.acme.policy.file.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:16:25`；初始化表达式 `FILE_LOG_PATH`
            - 引用 `FILE_LOG_PATH`（com/acme/policy/file/LogDestinations.java:16:47）
            - 声明 `com.acme.policy.file.LogDestinations.FILE_LOG_PATH`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:13:25`；初始化表达式 `"/var/log/acme/file-security.log"`
            - 字面量 `"/var/log/acme/file-security.log"` → 判定值 "/var/log/acme/file-security.log"（string）
        - 候选声明 `com.acme.policy.audit.LogDestinations.LOG_DEST` @ `com/acme/policy/audit/LogDestinations.java:19:25` → "kafka://audit-bus.acme.internal:9092/security-events" [可判定]
            - 声明 `com.acme.policy.audit.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
            - 引用 `DEFAULT_SINK`（com/acme/policy/audit/LogDestinations.java:19:43）
            - 声明 `com.acme.policy.audit.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:16:25`；初始化表达式 `AUDIT_TOPIC`
            - 引用 `AUDIT_TOPIC`（com/acme/policy/audit/LogDestinations.java:16:47）
            - 声明 `com.acme.policy.audit.LogDestinations.AUDIT_TOPIC`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:13:25`；初始化表达式 `"kafka://audit-bus.acme.internal:9092/security-events"`
            - 字面量 `"kafka://audit-bus.acme.internal:9092/security-events"` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events"（string）

### F0003 · [可判定] com/acme/app/AnnotationDefaultAuditReporter.java:8:1

- 注解用法：`@LogRoute` @ `com/acme/app/AnnotationDefaultAuditReporter.java:8:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.audit.LogRoute`（annotation @ `com/acme/policy/audit/LogRoute.java:16:8`）
- 标注目标：type `AnnotationDefaultAuditReporter` @ `com/acme/app/AnnotationDefaultAuditReporter.java:9`
- 策略参数：`destination`（注解默认值），表达式 `LogDestinations.DEFAULT_SINK` @ `com/acme/policy/audit/LogRoute.java:19:5`
- 归属结论：可判定值 "kafka://audit-bus.acme.internal:9092/security-events"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LogDestinations.DEFAULT_SINK`（com/acme/policy/audit/LogRoute.java:19:5）
    - 引用 `LogDestinations.DEFAULT_SINK`（com/acme/policy/audit/LogRoute.java:19:34）
    - 声明 `com.acme.policy.audit.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:16:25`；初始化表达式 `AUDIT_TOPIC`
    - 引用 `AUDIT_TOPIC`（com/acme/policy/audit/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.audit.LogDestinations.AUDIT_TOPIC`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:13:25`；初始化表达式 `"kafka://audit-bus.acme.internal:9092/security-events"`
    - 字面量 `"kafka://audit-bus.acme.internal:9092/security-events"` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events"（string）

### F0004 · [可判定] com/acme/app/AnnotationDefaultFileReporter.java:8:1

- 注解用法：`@LogRoute` @ `com/acme/app/AnnotationDefaultFileReporter.java:8:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `AnnotationDefaultFileReporter` @ `com/acme/app/AnnotationDefaultFileReporter.java:9`
- 策略参数：`destination`（注解默认值），表达式 `LogDestinations.DEFAULT_SINK` @ `com/acme/policy/file/LogRoute.java:20:5`
- 归属结论：可判定值 "/var/log/acme/file-security.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LogDestinations.DEFAULT_SINK`（com/acme/policy/file/LogRoute.java:20:5）
    - 引用 `LogDestinations.DEFAULT_SINK`（com/acme/policy/file/LogRoute.java:20:34）
    - 声明 `com.acme.policy.file.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:16:25`；初始化表达式 `FILE_LOG_PATH`
    - 引用 `FILE_LOG_PATH`（com/acme/policy/file/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.file.LogDestinations.FILE_LOG_PATH`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:13:25`；初始化表达式 `"/var/log/acme/file-security.log"`
    - 字面量 `"/var/log/acme/file-security.log"` → 判定值 "/var/log/acme/file-security.log"（string）

### F0005 · [可判定] com/acme/app/AuditSecurityReporter.java:11:1

- 注解用法：`@LogRoute(destination = LogDestinations.LOG_DEST)` @ `com/acme/app/AuditSecurityReporter.java:11:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.audit.LogRoute`（annotation @ `com/acme/policy/audit/LogRoute.java:16:8`）
- 标注目标：type `AuditSecurityReporter` @ `com/acme/app/AuditSecurityReporter.java:12`
- 策略参数：`destination`，表达式 `LogDestinations.LOG_DEST` @ `com/acme/app/AuditSecurityReporter.java:11:11`
- 归属结论：可判定值 "kafka://audit-bus.acme.internal:9092/security-events"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LogDestinations.LOG_DEST`（com/acme/app/AuditSecurityReporter.java:11:11）
    - 引用 `LogDestinations.LOG_DEST`（com/acme/app/AuditSecurityReporter.java:11:25）
    - 声明 `com.acme.policy.audit.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
    - 引用 `DEFAULT_SINK`（com/acme/policy/audit/LogDestinations.java:19:43）
    - 声明 `com.acme.policy.audit.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:16:25`；初始化表达式 `AUDIT_TOPIC`
    - 引用 `AUDIT_TOPIC`（com/acme/policy/audit/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.audit.LogDestinations.AUDIT_TOPIC`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:13:25`；初始化表达式 `"kafka://audit-bus.acme.internal:9092/security-events"`
    - 字面量 `"kafka://audit-bus.acme.internal:9092/security-events"` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events"（string）

### F0006 · [可判定] com/acme/app/DirectLiteralReporter.java:8:1

- 注解用法：`@LogRoute(destination = "/var/log/acme/direct-literal.log")` @ `com/acme/app/DirectLiteralReporter.java:8:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `DirectLiteralReporter` @ `com/acme/app/DirectLiteralReporter.java:9`
- 策略参数：`destination`，表达式 `"/var/log/acme/direct-literal.log"` @ `com/acme/app/DirectLiteralReporter.java:8:11`
- 归属结论：可判定值 "/var/log/acme/direct-literal.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `"/var/log/acme/direct-literal.log"`（com/acme/app/DirectLiteralReporter.java:8:11）
    - 字面量 `"/var/log/acme/direct-literal.log"` → 判定值 "/var/log/acme/direct-literal.log"（string）

### F0007 · [外部未决符号] com/acme/app/ExternalImportReporter.java:10:1

- 注解用法：`@LogRoute(destination = LogSinks.CLOUD_AUDIT)` @ `com/acme/app/ExternalImportReporter.java:10:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.audit.LogRoute`（annotation @ `com/acme/policy/audit/LogRoute.java:16:8`）
- 标注目标：type `ExternalImportReporter` @ `com/acme/app/ExternalImportReporter.java:11`
- 策略参数：`destination`，表达式 `LogSinks.CLOUD_AUDIT` @ `com/acme/app/ExternalImportReporter.java:10:11`
- 归属结论：外部未决符号 `com.thirdparty.observability.LogSinks.CLOUD_AUDIT`（external_symbol_not_in_index）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LogSinks.CLOUD_AUDIT`（com/acme/app/ExternalImportReporter.java:10:11）
    - 引用 `LogSinks.CLOUD_AUDIT`（com/acme/app/ExternalImportReporter.java:10:25）

### F0008 · [外部未决符号] com/acme/app/ExternalQualifiedReporter.java:10:1

- 注解用法：`@LogRoute(destination = com.thirdparty.observability.LogSinks.CLOUD_SECURITY)` @ `com/acme/app/ExternalQualifiedReporter.java:10:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `ExternalQualifiedReporter` @ `com/acme/app/ExternalQualifiedReporter.java:11`
- 策略参数：`destination`，表达式 `com.thirdparty.observability.LogSinks.CLOUD_SECURITY` @ `com/acme/app/ExternalQualifiedReporter.java:10:11`
- 归属结论：外部未决符号 `com.thirdparty.observability.LogSinks.CLOUD_SECURITY`（external_symbol_not_in_index）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `com.thirdparty.observability.LogSinks.CLOUD_SECURITY`（com/acme/app/ExternalQualifiedReporter.java:10:11）
    - 引用 `com.thirdparty.observability.LogSinks.CLOUD_SECURITY`（com/acme/app/ExternalQualifiedReporter.java:10:25）

### F0009 · [可判定] com/acme/app/FileSecurityReporter.java:11:1

- 注解用法：`@LogRoute(destination = LogDestinations.LOG_DEST)` @ `com/acme/app/FileSecurityReporter.java:11:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `FileSecurityReporter` @ `com/acme/app/FileSecurityReporter.java:12`
- 策略参数：`destination`，表达式 `LogDestinations.LOG_DEST` @ `com/acme/app/FileSecurityReporter.java:11:11`
- 归属结论：可判定值 "/var/log/acme/file-security.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LogDestinations.LOG_DEST`（com/acme/app/FileSecurityReporter.java:11:11）
    - 引用 `LogDestinations.LOG_DEST`（com/acme/app/FileSecurityReporter.java:11:25）
    - 声明 `com.acme.policy.file.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
    - 引用 `DEFAULT_SINK`（com/acme/policy/file/LogDestinations.java:19:43）
    - 声明 `com.acme.policy.file.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:16:25`；初始化表达式 `FILE_LOG_PATH`
    - 引用 `FILE_LOG_PATH`（com/acme/policy/file/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.file.LogDestinations.FILE_LOG_PATH`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:13:25`；初始化表达式 `"/var/log/acme/file-security.log"`
    - 字面量 `"/var/log/acme/file-security.log"` → 判定值 "/var/log/acme/file-security.log"（string）

### F0010 · [可判定] com/acme/app/LocalConstantReporter.java:12:5

- 注解用法：`@LogRoute(destination = LOCAL_LOG_DEST)` @ `com/acme/app/LocalConstantReporter.java:12:5`
- 注解类型归属：`LogRoute` → `com.acme.policy.audit.LogRoute`（annotation @ `com/acme/policy/audit/LogRoute.java:16:8`）
- 标注目标：method `reportSecurityEvent` @ `com/acme/app/LocalConstantReporter.java:13`
- 策略参数：`destination`，表达式 `LOCAL_LOG_DEST` @ `com/acme/app/LocalConstantReporter.java:12:15`
- 归属结论：可判定值 "/var/log/acme/local-constant.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LOCAL_LOG_DEST`（com/acme/app/LocalConstantReporter.java:12:15）
    - 引用 `LOCAL_LOG_DEST`（com/acme/app/LocalConstantReporter.java:12:29）
    - 声明 `com.acme.app.LocalConstantReporter.LOCAL_LOG_DEST`（String final private static field）@ `com/acme/app/LocalConstantReporter.java:10:26`；初始化表达式 `"/var/log/acme/local-constant.log"`
    - 字面量 `"/var/log/acme/local-constant.log"` → 判定值 "/var/log/acme/local-constant.log"（string）

### F0011 · [不可静态判定] com/acme/app/RuntimeExpressionReporter.java:10:1

- 注解用法：`@LogRoute(destination = System.getProperty("acme.log.destination", "/var/log/acme/runtime-fallback.log"))` @ `com/acme/app/RuntimeExpressionReporter.java:10:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `RuntimeExpressionReporter` @ `com/acme/app/RuntimeExpressionReporter.java:12`
- 策略参数：`destination`，表达式 `System.getProperty("acme.log.destination", "/var/log/acme/runtime-fallback.log")` @ `com/acme/app/RuntimeExpressionReporter.java:10:11`
- 归属结论：不可静态判定（runtime_expression_not_constant）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `System.getProperty("acme.log.destination", "/var/log/acme/runtime-fallback.log")`（com/acme/app/RuntimeExpressionReporter.java:10:11）
    - 运行期表达式 `System.getProperty("acme.log.destination", "/var/log/acme/runtime-fallback.log")`（不执行 Java，无法离线取值）

### F0012 · [可判定] com/acme/app/StaticImportAuditReporter.java:10:1

- 注解用法：`@LogRoute(destination = LOG_DEST)` @ `com/acme/app/StaticImportAuditReporter.java:10:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.audit.LogRoute`（annotation @ `com/acme/policy/audit/LogRoute.java:16:8`）
- 标注目标：type `StaticImportAuditReporter` @ `com/acme/app/StaticImportAuditReporter.java:11`
- 策略参数：`destination`，表达式 `LOG_DEST` @ `com/acme/app/StaticImportAuditReporter.java:10:11`
- 归属结论：可判定值 "kafka://audit-bus.acme.internal:9092/security-events"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LOG_DEST`（com/acme/app/StaticImportAuditReporter.java:10:11）
    - 引用 `LOG_DEST`（com/acme/app/StaticImportAuditReporter.java:10:25）
    - 声明 `com.acme.policy.audit.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
    - 引用 `DEFAULT_SINK`（com/acme/policy/audit/LogDestinations.java:19:43）
    - 声明 `com.acme.policy.audit.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:16:25`；初始化表达式 `AUDIT_TOPIC`
    - 引用 `AUDIT_TOPIC`（com/acme/policy/audit/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.audit.LogDestinations.AUDIT_TOPIC`（String final public static field）@ `com/acme/policy/audit/LogDestinations.java:13:25`；初始化表达式 `"kafka://audit-bus.acme.internal:9092/security-events"`
    - 字面量 `"kafka://audit-bus.acme.internal:9092/security-events"` → 判定值 "kafka://audit-bus.acme.internal:9092/security-events"（string）

### F0013 · [可判定] com/acme/app/StaticImportFileReporter.java:9:1

- 注解用法：`@LogRoute(destination = LOG_DEST)` @ `com/acme/app/StaticImportFileReporter.java:9:1`
- 注解类型归属：`LogRoute` → `com.acme.policy.file.LogRoute`（annotation @ `com/acme/policy/file/LogRoute.java:17:8`）
- 标注目标：type `StaticImportFileReporter` @ `com/acme/app/StaticImportFileReporter.java:10`
- 策略参数：`destination`，表达式 `LOG_DEST` @ `com/acme/app/StaticImportFileReporter.java:9:11`
- 归属结论：可判定值 "/var/log/acme/file-security.log"（类型 `string`）
- 追踪链（参数 → 引用 → 声明 → 字面量）：
    - 参数 `destination` 表达式 `LOG_DEST`（com/acme/app/StaticImportFileReporter.java:9:11）
    - 引用 `LOG_DEST`（com/acme/app/StaticImportFileReporter.java:9:25）
    - 声明 `com.acme.policy.file.LogDestinations.LOG_DEST`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:19:25`；初始化表达式 `DEFAULT_SINK`
    - 引用 `DEFAULT_SINK`（com/acme/policy/file/LogDestinations.java:19:43）
    - 声明 `com.acme.policy.file.LogDestinations.DEFAULT_SINK`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:16:25`；初始化表达式 `FILE_LOG_PATH`
    - 引用 `FILE_LOG_PATH`（com/acme/policy/file/LogDestinations.java:16:47）
    - 声明 `com.acme.policy.file.LogDestinations.FILE_LOG_PATH`（String final public static field）@ `com/acme/policy/file/LogDestinations.java:13:25`；初始化表达式 `"/var/log/acme/file-security.log"`
    - 字面量 `"/var/log/acme/file-security.log"` → 判定值 "/var/log/acme/file-security.log"（string）

---
报告由 `javalang.attribution` 离线生成；所有位置均为源码文件中的 1-based 行/列。

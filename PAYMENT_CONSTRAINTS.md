# 付款单跨字段约束图（Marshmallow）

本目录在 Marshmallow 4.3 之上实现了一个可查询的付款单跨字段约束图，覆盖
schema 级校验、部分更新（partial update）与嵌套联系人数据，并把“仅审签岗
可用的内部备注”隔离在有权限的执行路径中。

## 领域模型

付款单包含两类字段：

- 普通联系人（低权限可见、可修订）：嵌套对象 contact，含 contact.name、
  contact.phone、contact.company；以及单据字段 order_id、payment_method。
- 内部备注（仅审签岗）：internal_note，访问级别 restricted；低权限 schema
  不声明该字段，输入中的该键在进入 Marshmallow 前被剥离，且永不回显。

付款方式 payment_method 是约束图的判别节点：

- offline_cash（线下现金，题目中的“某类线下付款”）激活 5 条规则：
  - 联系人组（公共路径执行）：PUB-CASH-CONTACT-NAME（contact.name 至少 2 字）、
    PUB-CASH-CONTACT-PHONE（contact.phone 为有效手机号）。
  - 内部备注组（仅审签路径）：INT-CASH-NOTE-REQUIRED（备注必填）、
    INT-CASH-NOTE-FORMAT（格式“现金交收-凭证码-手机尾号4位”）、
    INT-CASH-NOTE-PHONE-TAIL（备注尾号与 contact.phone 尾号一致的跨组关系，
    错误归属 internal_note）。
- offline_check（线下支票）激活 PUB-CHECK-CONTACT-COMPANY（contact.company 必填）。
- online_bank 不触发上述专项关系。

每条规则都声明：触发条件 when、校验 validate、涉及字段 source_fields、
唯一负责字段 responsible_field、执行路径 access（public/restricted）以及
字段间有向边 edges。图在构造时校验所有规则/边引用的节点均已注册。

## 代码结构

- src/payment_constraints/graph.py
  ConstraintGraph / FieldNode / GraphEdge / ConstraintRule / Violation；
  提供 rules_for_method、rules_for_field、neighbors、adjacency、project(role)、
  evaluate、error_tree、to_dict/to_json/to_markdown/to_mermaid。
  project(Role.PUBLIC) 只保留公共节点与公共规则，并断言保留规则不触碰任何
  restricted 字段（把 confidentiality 边界变成图不变量）。
- src/payment_constraints/catalog.py
  付款方式常量、字段节点与 6 条规则的权威目录 build_payment_graph()。
- src/payment_constraints/schemas.py
  ContactSchema（Nested）、PublicPaymentOrderSchema（无 internal_note，
  Meta.unknown=EXCLUDE，运行公共图投影的 validates_schema）、
  ReviewerPaymentOrderSchema（增加 internal_note，运行完整图）。
  partial 加载时图钩子跳过；跨字段规则在合并后的完整单据上全量校验。
- src/payment_constraints/services.py
  PublicRevisionService（低权限部分修订路径：剥离受限键 -> partial 字段校验
  -> 深合并 -> 全量公共图校验 -> 持久化合并结果 -> 公共 schema 导出，
  保留但不回显已存 internal_note）；
  AuthorizedReviewService（审签岗路径：角色校验 -> 全量 schema/图校验 ->
  返回字段级错误、结构化 Violation(rule_id, responsible_field) 与审计记录）；
  PaymentRepository、Actor、deep_merge、strip_restricted_fields。
- src/payment_constraints/cli.py 与 __main__.py
  命令行查询：nodes / rules [--access] / show RULE_ID /
  for-method METHOD / neighbors FIELD / export-json / export-md。
- tests/test_payment_constraint_graph.py
  26 个测试项，逐条固化题目保证（见下）。
- examples/payment_constraint_demo.py
  端到端演示并断言全部关键性质，运行后重新生成根目录的图目录产物。
- payment_constraint_graph.json / payment_constraint_graph.md
  由图导出的可查询目录（JSON 机器可读；Markdown 含 Mermaid 图、节点表、
  规则表与边表）。

## 题目保证如何被满足

- 可查的跨字段约束图：图即单一事实源，schema 与两条服务路径都投影/执行它；
  可按付款类别、字段、规则 ID 查询负责字段，并导出 JSON/Markdown/Mermaid。
- 低权限不得反推受限字段：PublicRevisionService 在 schema 之前剥离
  internal_note，公共 schema 不声明该字段且 unknown=EXCLUDE，公共图投影不含
  任何受限规则；测试用 8 种差异备注（含审签路径才会区分的合规/违约值）证明
  外部结果逐字段相等、响应中不出现备注秘密、已存备注不被改写。
- 两个普通修订单仅内部备注不同 -> 同样外部结果：
  test_public_revisions_differing_only_in_note_get_identical_external_result
  与 test_two_stored_orders_differing_only_in_note_have_same_public_result。
- 内部复核留在有权限路径：受限规则只存在于 ReviewerPaymentOrderSchema 与
  AuthorizedReviewService；后者要求 reviewer 角色，否则抛
  PaymentAuthorizationError；公共路径的 schema/图/服务三重不含受限分支。
- 获权用户提交同样材料可查到准确负责字段：违约时 Marshmallow 错误树精确落在
  internal_note 或 contact.phone / contact.name（嵌套路径），结果携带
  rule_id 与 responsible_field，可经 graph.rule(...).responsible_field 回溯；
  见 test_authorized_violation_traces_to_exact_responsible_field 与
  test_end_to_end_pair_equivalence_and_authorized_trace。

## 运行方式

使用仓库自带虚拟环境（src 已通过 .pth 加入 sys.path）：

    .venv/bin/python -m pytest tests/test_payment_constraint_graph.py -q --confcutdir=tests

在当前受限沙箱中运行整个 tests/ 时同样需要 --confcutdir=tests（沙箱禁止
stat 工作区父目录，pytest 默认收集向上遍历会触发权限错误；普通环境无需该参数）。

运行演示（会打印对比并重新生成图目录）：

    .venv/bin/python examples/payment_constraint_demo.py

查询图：

    .venv/bin/python -m payment_constraints for-method offline_cash
    .venv/bin/python -m payment_constraints show INT-CASH-NOTE-PHONE-TAIL
    .venv/bin/python -m payment_constraints rules --access restricted
    .venv/bin/python -m payment_constraints export-json payment_constraint_graph.json

质量检查（仓库 ruff 配置，已为中文领域文件添加 RUF001/002/003 忽略）：

    ruff check src/payment_constraints tests/test_payment_constraint_graph.py examples/payment_constraint_demo.py
    ruff format --check src/payment_constraints tests/test_payment_constraint_graph.py examples/payment_constraint_demo.py

全量基线：.venv/bin/python -m pytest tests/ -q --confcutdir=tests
（当前 1216 passed，含新增 26 项。）

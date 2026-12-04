# ijson 投影契约检查报告 / Projection contract report

- 生成时间 Generated at: `2026-12-05T03:15:17+08:00`
- ijson 版本: `3.6.0`; Python: `3.12.13`
- 离线运行 Offline: `True`
- 本地可用后端 Available backends: `python`
- 本次核对后端 Checked backends: `python`
- 结论 Status: **PASS**

## 1. 契约矩阵：parse / items / kvitems 哪些语义保证一致

| API | 语义 Semantic | 结论 Status | 保证内容 | 依据 Basis | 证据 Evidence |
| --- | --- | --- | --- | --- | --- |
| parse | event tuple shape | guaranteed | 三元组 (prefix, event, value) 与 8 类事件名；所有后端输出相同的事件元组形状与事件词汇；prefix 由共享的 common.parse_basecoro 计算，yajl2_c 为 C 等价重写。 | src/ijson/common.py:parse_basecoro; src/ijson/backends/ext/_yajl2/parse_basecoro.c; 后端经 common.enrich_backend 装配 | tests/test_parse.py::test_parse; tests/test_projection_contract.py::test_contract_check_report_passes |
| parse | prefix dialect and document order | guaranteed | 点分前缀、数组元素固定为 item、根前缀为空串、事件按文档顺序；前缀规则是投影契约本身；oracle_parse_events 用独立 json 遍历复现同一规则并在检查中逐事件比对。 | README.rst prefix section; src/ijson/common.py:parse_basecoro | tests/test_projection_contract.py::test_oracle_parse_events_matches_golden; tests/test_base.py:JSON_PARSE_EVENTS |
| items | exact-prefix selection and object construction | guaranteed | 按前缀选中节点并增量构建完整 dict/list/标量；python/yajl2/yajl2_cffi/yajl 直接共用 common.items_basecoro 与 ObjectBuilder；yajl2_c 使用 C 版 items_basecoro，语义相同并由上游参数化测试覆盖。 | src/ijson/common.py:items_basecoro,ObjectBuilder; src/ijson/backends/ext/_yajl2/items_basecoro.c | tests/test_items.py::test_items; tests/test_projection_contract.py::test_contract_check_report_passes |
| kvitems | member (key, value) pairs | guaranteed | 前缀指向对象（含 item 通配的多个对象）时按文档顺序产出成员对；四个非 C 后端共用 common.kvitems_basecoro；yajl2_c 为 C 等价实现；oracle_kvitems 以 stdlib json 导航独立核对。 | src/ijson/common.py:kvitems_basecoro; src/ijson/backends/ext/_yajl2/kvitems_basecoro.c | tests/test_kvitems.py::test_kvitems; tests/test_projection_contract.py::test_contract_check_report_passes |
| parse/items/kvitems | number types under default use_float=False | guaranteed-with-evidence | 整数词法 → int；含 . / e / E 的词法 → decimal.Decimal(原始词法)；纯 Python 走 common.integer_or_decimal；ctypes yajl 回调显式调用同一函数；yajl2_c 的 number 回调按相同规则（含点/e 即 Decimal，否则 PyLong_FromString）实现。检查器对每个本地后端执行数字探针并写入报告。 | src/ijson/common.py:integer_or_decimal; src/ijson/backends/_yajl2_ctypes_common.py:29; src/ijson/backends/ext/_yajl2/basic_parse_basecoro.c:70 | tests/test_projection_contract.py::test_number_types_default_contract; report.number_evidence |
| parse/items/kvitems | number types with use_float=True | conditional | 可选浮点模式：python 整数仍为任意精度 int、小数为 float；yajl 系走 C long long/double（int64/float64，可能溢出）；该选项改变数字表示且跨后端不完全一致（capabilities.int64 因后端而异）；投影契约只承诺默认配置，use_float 探针仅记录本地观测值，生产后端应运行同一检查。 | README.rst options section; src/ijson/backends/ext/_yajl2/basic_parse_basecoro.c:210; src/ijson/common.py:integer_or_float | tests/test_projection_contract.py::test_number_types_use_float_observation; report.number_evidence |
| parse/items/kvitems | early termination / lazy pull | guaranteed-with-evidence | 消费方 break 或 close 后立即停止管线，不再读取源块，已产出结果不变；所有同步生成器都是拉取式：coros2gen 捕获 GeneratorExit 并关闭协程链，file_source 不再调用 read；计数读取器探针证明 close 期间零额外 read。 | src/ijson/utils.py:coros2gen; src/ijson/common.py:file_source | tests/test_projection_contract.py::test_early_stop_does_not_read_beyond_close; report.early_stop_evidence |
| path grammar | approved-path expressibility | guaranteed-with-check | 支持 $、点分键、[*]→item、引号括号键；数字下标与对象成员通配不在前缀方言内；检查器先编译批准路径；越界路径标记 unsupported 并不进入投影一致性结论，数组具体下标由差异标注器在报告中给出。 | README.rst prefix section; src/ijson/common.py:parse_basecoro | tests/test_projection_contract.py::test_approved_path_grammar_and_scope |
| all | malformed input and non-standard JSON | out-of-scope | 注释、多顶层值、前导零、截断 token 等错误类型/消息不在契约内；后端能力矩阵（BackendCapabilities）不同，异常类型与消息可能不同；契约检查只使用合法短夹具，生产环境如需这些特性应按 capabilities 单独核对。 | src/ijson/common.py:BackendCapabilities; src/ijson/backends/python.py:basic_parse_basecoro; README.rst capabilities section | tests/test_generators.py（非法/截断夹具）; tests/conftest.py 后端参数化 |

## 2. 批准路径核对 / Approved paths

| 批准路径 Raw | 规范形式 Canonical | ijson 前缀 | 支持 | 原因 |
| --- | --- | --- | --- | --- |
| $ | $ |  | yes |  |
| $.service | $.service | service | yes |  |
| $.items[*] | $.items[*] | items.item | yes |  |
| $.items[*].id | $.items[*].id | items.item.id | yes |  |
| $.items[*].score | $.items[*].score | items.item.score | yes |  |
| $.events[*].seq | $.events[*].seq | events.item.seq | yes |  |
| $.events[*].kind | $.events[*].kind | events.item.kind | yes |  |
| $.groups[*].name | $.groups[*].name | groups.item.name | yes |  |
| $.groups[*].members[*].id | $.groups[*].members[*].id | groups.item.members.item.id | yes |  |
| docs.item.meta.key | $.docs[*].meta.key | docs.item.meta.key | yes |  |

用例路径授权 / Case-path allowlist（False 表示该路径不在安全批准白名单内）:

| Case path | Canonical | ijson prefix | Supported | Approved |
| --- | --- | --- | --- | --- |
| $ | $ |  | True | True |
| $.service | $.service | service | True | True |
| $.items[*] | $.items[*] | items.item | True | True |
| $.items[*].id | $.items[*].id | items.item.id | True | True |
| $.items[*].score | $.items[*].score | items.item.score | True | True |
| $.events[*].seq | $.events[*].seq | events.item.seq | True | True |
| $.events[*].kind | $.events[*].kind | events.item.kind | True | True |
| $.groups[*].name | $.groups[*].name | groups.item.name | True | True |
| $.groups[*].members[*].id | $.groups[*].members[*].id | groups.item.members.item.id | True | True |
| docs.item.meta.key | $.docs[*].meta.key | docs.item.meta.key | True | True |

## 3. 投影一致性核对 / Projection checks

oracle_match 表示与 stdlib json 独立契约预言机一致；cross_backend_agreement 表示多个本地后端输出指纹一致（仅一个后端时为空）。

| Case | Side | API | Path | Backend | Oracle | Cross-backend | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| index_snapshot | document | parse | $ | python | True |  | ok |
| index_snapshot | document | items | $ | python | True |  | ok |
| index_snapshot | document | kvitems | $ | python | True |  | ok |
| index_snapshot | document | items | $.service | python | True |  | ok |
| index_snapshot | document | kvitems | $.service | python | True |  | ok |
| index_snapshot | document | items | $.items[*] | python | True |  | ok |
| index_snapshot | document | kvitems | $.items[*] | python | True |  | ok |
| index_snapshot | document | items | $.items[*].id | python | True |  | ok |
| index_snapshot | document | kvitems | $.items[*].id | python | True |  | ok |
| index_snapshot | document | items | $.items[*].score | python | True |  | ok |
| index_snapshot | document | kvitems | $.items[*].score | python | True |  | ok |
| index_snapshot | document | items | $.events[*].seq | python | True |  | ok |
| index_snapshot | document | kvitems | $.events[*].seq | python | True |  | ok |
| index_snapshot | document | items | $.events[*].kind | python | True |  | ok |
| index_snapshot | document | kvitems | $.events[*].kind | python | True |  | ok |
| index_snapshot | document | items | $.groups[*].name | python | True |  | ok |
| index_snapshot | document | kvitems | $.groups[*].name | python | True |  | ok |
| index_snapshot | document | items | $.groups[*].members[*].id | python | True |  | ok |
| index_snapshot | document | kvitems | $.groups[*].members[*].id | python | True |  | ok |
| index_snapshot | document | items | docs.item.meta.key | python | True |  | ok |
| index_snapshot | document | kvitems | docs.item.meta.key | python | True |  | ok |
| array_leaf_value_change | baseline | parse | $ | python | True |  | ok |
| array_leaf_value_change | baseline | items | $.items[*].score | python | True |  | ok |
| array_leaf_value_change | baseline | kvitems | $.items[*].score | python | True |  | ok |
| array_leaf_value_change | variant | parse | $ | python | True |  | ok |
| array_leaf_value_change | variant | items | $.items[*].score | python | True |  | ok |
| array_leaf_value_change | variant | kvitems | $.items[*].score | python | True |  | ok |
| array_leaf_type_change | baseline | parse | $ | python | True |  | ok |
| array_leaf_type_change | baseline | items | $.items[*].score | python | True |  | ok |
| array_leaf_type_change | baseline | kvitems | $.items[*].score | python | True |  | ok |
| array_leaf_type_change | variant | parse | $ | python | True |  | ok |
| array_leaf_type_change | variant | items | $.items[*].score | python | True |  | ok |
| array_leaf_type_change | variant | kvitems | $.items[*].score | python | True |  | ok |
| array_element_added | baseline | parse | $ | python | True |  | ok |
| array_element_added | baseline | items | $.items[*] | python | True |  | ok |
| array_element_added | baseline | kvitems | $.items[*] | python | True |  | ok |
| array_element_added | variant | parse | $ | python | True |  | ok |
| array_element_added | variant | items | $.items[*] | python | True |  | ok |
| array_element_added | variant | kvitems | $.items[*] | python | True |  | ok |
| nested_array_element_change | baseline | parse | $ | python | True |  | ok |
| nested_array_element_change | baseline | items | $.groups[*].members[*].id | python | True |  | ok |
| nested_array_element_change | baseline | kvitems | $.groups[*].members[*].id | python | True |  | ok |
| nested_array_element_change | variant | parse | $ | python | True |  | ok |
| nested_array_element_change | variant | items | $.groups[*].members[*].id | python | True |  | ok |
| nested_array_element_change | variant | kvitems | $.groups[*].members[*].id | python | True |  | ok |

## 4. 数字类型证据 / Number type evidence

With use_float=False (the default), integer lexemes map to int and lexemes containing . / e / E map to decimal.Decimal(raw lexeme), matching ijson.common.integer_or_decimal; use_float=True changes the mapping and is outside the cross-backend guarantee.

### backend=python use_float=False

| 词法 Lexeme | 实际类型 Type | 表示 Repr | 默认契约期望 | 默认契约 |
| --- | --- | --- | --- | --- |
| 0 | int | 0 | int | True |
| -7 | int | -7 | int | True |
| 42 | int | 42 | int | True |
| 10000000000 | int | 10000000000 | int | True |
| 0.5 | Decimal | Decimal('0.5') | Decimal | True |
| 1.0e+2 | Decimal | Decimal('1.0E+2') | Decimal | True |
| 1E-3 | Decimal | Decimal('0.001') | Decimal | True |

### backend=python use_float=True

| 词法 Lexeme | 实际类型 Type | 表示 Repr | 默认契约期望 | 默认契约 |
| --- | --- | --- | --- | --- |
| 0 | int | 0 | int |  |
| -7 | int | -7 | int |  |
| 42 | int | 42 | int |  |
| 10000000000 | int | 10000000000 | int |  |
| 0.5 | float | 0.5 | Decimal |  |
| 1.0e+2 | float | 100.0 | Decimal |  |
| 1E-3 | float | 0.001 | Decimal |  |

默认配置数字契约全部满足: **True**

## 5. 早停证据 / Early-stop evidence

ijson generators are pull-driven: breaking or calling close() tears down the coroutine pipeline without pulling more source chunks, so the counting reader must show zero read calls during/after close.

| Backend | API | Prefix | Stop after | Emitted | Reads at stop | Reads during close | Bytes remaining | OK |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| python | parse |  | 4 | 4 | 3 | 0 | 145 | True |
| python | items | events.item | 2 | 2 | 10 | 0 | 96 | True |
| python | kvitems | events.item | 2 | 2 | 6 | 0 | 124 | True |

## 6. 数组元素变化的事件归因 / Array-change event attribution

### case `array_leaf_value_change` — path `$.items[*].score` (prefix `items.item.score`, backend `python`)

差异总数 1；按事件类统计 {'number': 1}；按类型统计 {'value_changed': 1}。

- [value_changed] 归因事件类 **number** @ $.items[1].score — 同一路径 $.items[*].score 在位置 $.items[1].score（数组下标 1） 的 number 事件值发生变化：20 → 21；差异归因于 number 事件。

### case `array_leaf_type_change` — path `$.items[*].score` (prefix `items.item.score`, backend `python`)

差异总数 1；按事件类统计 {'number': 1}；按类型统计 {'event_class_changed': 1}。

- [event_class_changed] 归因事件类 **number -> string** @ $.items[1].score — 同一路径 $.items[*].score 在位置 $.items[1].score（数组下标 1） 的事件类不一致：基线为 number 事件，变体为 string 事件；差异来自 number 与 string 两类事件的替换。

### case `array_element_added` — path `$.items[*]` (prefix `items.item`, backend `python`)

差异总数 6；按事件类统计 {'end_map': 1, 'map_key': 2, 'number': 2, 'start_map': 1}；按类型统计 {'event_added': 6}。

- [event_added] 归因事件类 **start_map** @ $.items[2] — 变体在同一路径 $.items[*] 的位置 $.items[2]（数组下标 2） 新增 start_map 事件；差异来自新增的 start_map 事件。
- [event_added] 归因事件类 **map_key** @ $.items[2] — 变体在同一路径 $.items[*] 的位置 $.items[2]（数组下标 2） 新增 map_key 事件；差异来自新增的 map_key 事件。
- [event_added] 归因事件类 **number** @ $.items[2].id — 变体在同一路径 $.items[*] 的位置 $.items[2].id（数组下标 2） 新增 number 事件；差异来自新增的 number 事件。
- [event_added] 归因事件类 **map_key** @ $.items[2] — 变体在同一路径 $.items[*] 的位置 $.items[2]（数组下标 2） 新增 map_key 事件；差异来自新增的 map_key 事件。
- [event_added] 归因事件类 **number** @ $.items[2].score — 变体在同一路径 $.items[*] 的位置 $.items[2].score（数组下标 2） 新增 number 事件；差异来自新增的 number 事件。
- [event_added] 归因事件类 **end_map** @ $.items[2] — 变体在同一路径 $.items[*] 的位置 $.items[2]（数组下标 2） 新增 end_map 事件；差异来自新增的 end_map 事件。

### case `nested_array_element_change` — path `$.groups[*].members[*].id` (prefix `groups.item.members.item.id`, backend `python`)

差异总数 1；按事件类统计 {'number': 1}；按类型统计 {'value_changed': 1}。

- [value_changed] 归因事件类 **number** @ $.groups[1].members[1].id — 同一路径 $.groups[*].members[*].id 在位置 $.groups[1].members[1].id（数组下标 1） 的 number 事件值发生变化：12 → 99；差异归因于 number 事件。

## 7. 复现方式 / Reproduce

```bash
python -m ijson.projection_contract --paths tests/fixtures/projection_contract/approved_paths.json --cases tests/fixtures/projection_contract/contract_cases.json --report-json notes/projection_contract_report.json --report-md notes/projection_contract_report.md
```

生产环境安装了其他后端时，同一命令会自动发现并交叉比对；也可用 --backend yajl2_c 限定。整个检查离线运行，仅使用已安装后端与标准库。

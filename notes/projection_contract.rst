Projection contract checks
#########################

中文摘要
========

安全团队只把“已批准的 JSON 路径”白名单交给索引服务；业务在开发机
使用纯 Python 的 python 后端，生产环境可能使用另一个已经安装的后端
（例如 yajl2_c）。新增的 ijson.projection_contract 模块提供可离线
运行的投影契约检查，不访问网络、不依赖未安装的原生库：

* 把批准路径编译为 ijson 前缀方言（点分分段，数组元素固定为 item
  段），并标出方言无法表达的路径（数字下标、对象成员通配）；
* 在所有本地可导入的后端上运行 parse / items / kvitems，既做跨后端
  指纹比对，也与标准库 json 实现的独立契约预言机逐事件、逐结果核对；
* 对数字类型（默认 int / Decimal，以及 use_float=True 的观测差异）
  和早停（break/close 后不再读取源块）执行探针并把结果写入报告；
* 对同一条批准路径的两份短夹具（数组元素发生变化）做事件流对齐，
  报告把每处差异具体归因到事件类（如 number）和具体位置
  （如 $.items[1].score，含数组下标）。

本文件是契约的文字依据；可执行依据是 tests/test_projection_contract.py
与生成的 notes/projection_contract_report.json /
notes/projection_contract_report.md。

Quick start
===========

在仓库根目录运行（虚拟环境中的 Python 即可）::

    python -m ijson.projection_contract --paths tests/fixtures/projection_contract/approved_paths.json --cases tests/fixtures/projection_contract/contract_cases.json --report-json notes/projection_contract_report.json --report-md notes/projection_contract_report.md --strict

不带任何参数时，CLI 使用模块内置的短路径与短夹具运行同一套检查，
适合离线冒烟。常用选项：

* --paths FILE：批准路径 JSON，内容为字符串数组，或 {"paths": [...]}；
* --cases FILE：用例 JSON，内容为数组或 {"cases": [...]}；每个用例
  含 id、path（快照用例另有 paths 列表与 document，差异用例含
  baseline / variant）；
* --backend NAME：只核对指定后端，可重复；缺省自动发现
  ijson.ALL_BACKENDS 中所有可导入的后端（与 tests/conftest.py 的
  发现规则一致，缺少 yajl 原生依赖时跳过）；
* --report-json / --report-md：写出机器可读与人工可读报告；
* --strict：契约状态不是 pass 时以退出码 1 结束，便于接入 CI。

库入口为 ijson.projection_contract.run_contract_check，返回 JSON
安全的报告字典；diff_documents、parse_approved_path、
oracle_parse_events、collect_number_evidence、
collect_early_stop_evidence 均可单独使用。

检查同时执行白名单门禁：每个用例实际引用的路径（case.path 与
case.paths）都必须命中 --paths 批准集合（按原文或编译前缀匹配），
结果写入报告的 allowlist_checks 段与 summary.allowlist_ok；在
--strict 模式下，任何越权路径都会使契约状态变为 fail 并返回退出码 1。

Approved path grammar and support scope
=======================================

检查器接受两种路径写法，并统一编译为 ijson 运行时使用的前缀字符串：

* 原生 ijson 前缀：点分分段，字面量 item（或 *）表示数组元素，例如
  docs.item.meta.key；根前缀为空串；
* 小型 JSONPath 风格：可选前导 $，.name 成员，[*] 数组元素通配，
  ['a.b'] / ["a.b"] 引号括号键（可包含点号等字符），例如
  $.items[*].score 编译为 items.item.score。

超出 parse / items / kvitems 前缀匹配能力的写法会被标记为
supported=false 且不进入投影一致性结论：

* 数字下标 $.items[0].id：ijson 前缀把所有数组元素折叠成同一个 item
  段，前缀层面无法区分下标；投影应批准 [*]，具体下标由差异标注器在
  报告中给出；
* 对象成员通配 $.store.*：items / kvitems 只做精确前缀匹配，没有对象
  成员通配选择器；需要时应使用 parse 事件自行过滤；
* 空分段、未闭合括号等畸形路径直接判为不支持。

已知方言限制：ijson 前缀是点分拼接的字符串，名字本身含点号的成员
（如键 "a.b"）与嵌套 a -> b 会得到相同前缀串；这是 ijson 前缀方言
的固有歧义，检查器在差异报告中使用带真实键和下标的具体位置（注解器
直接重放事件流）来消除定位歧义。

Guarantee matrix
================

状态含义：guaranteed 表示由共享代码/等价实现保证并被仓库既有参数化
测试覆盖；guaranteed-with-evidence 表示契约结论由本检查器的可执行
探针与新增测试当场取证；conditional 表示仅在特定选项/后端能力下
成立；out-of-scope 表示不属于本次投影契约。

==================================  ==================================
Semantic                            Status
==================================  ==================================
parse 事件三元组形状与事件词汇      guaranteed
parse 前缀方言与文档顺序            guaranteed
items 精确前缀选择与对象构建         guaranteed
kvitems 成员 (key, value) 对         guaranteed
默认配置数字类型 int / Decimal      guaranteed-with-evidence
use_float=True 的数字表示           conditional
早停 / 拉取式惰性                    guaranteed-with-evidence
批准路径的可表达性                   guaranteed-with-check
畸形 JSON 与非标准扩展的错误语义    out-of-scope
==================================  ==================================

结构性依据（为什么跨后端应当一致）：

* python、yajl2（ctypes）、yajl2_cffi、yajl 四个后端只自带
  basic_parse_basecoro；parse_basecoro、items_basecoro、
  kvitems_basecoro 与 ObjectBuilder 都由 ijson.common.enrich_backend
  从 src/ijson/common.py 的 parse_basecoro（第 27 行）、
  ObjectBuilder（第 94 行）、items_basecoro（第 151 行）、
  kvitems_basecoro（第 175 行）注入，即四个后端逐字共用同一套前缀
  计算与投影装配代码；
* yajl2_c 的同名高层阶段在 C 中等价重写
  （src/ijson/backends/ext/_yajl2/parse_basecoro.c、
  items_basecoro.c、kvitems_basecoro.c），并由仓库
  tests/test_parse.py、tests/test_items.py、tests/test_kvitems.py
  通过 tests/conftest.py 对所有可导入后端参数化运行（CI 安装 yajl
  与编译扩展后覆盖）；
* 本检查器的 oracle_parse_events / oracle_items / oracle_kvitems 用
  标准库 json 独立复现同一前缀契约，短夹具上的每次投影都必须与预言机
  一致，跨后端时还要求输出指纹相同。

Number types: documented evidence
================================

默认配置（use_float=False）下，数字表示是跨后端一致的契约：

* 不含 . / e / E 的整数词法返回 int（任意精度，仍受
  sys.get_int_max_str_digits() 限制，超长时让 int() 的 ValueError
  原样抛出；仓库已有 test_parse_int_exceeding_max_str_digits 等测试）；
* 含 . / e / E 的词法返回 decimal.Decimal(原始词法字符串)，例如
  0.5 -> Decimal('0.5')，1.0e+2 -> Decimal('1.0E+2')。

代码依据：

* 纯 Python：src/ijson/common.py 第 202 行 integer_or_decimal，由
  src/ijson/backends/python.py 的 parse_value 选用；
* ctypes yajl 回调：src/ijson/backends/_yajl2_ctypes_common.py
  第 29 行的 number 回调直接调用 common.integer_or_decimal；
* C 扩展：src/ijson/backends/ext/_yajl2/basic_parse_basecoro.c
  第 70 行起的 number 回调注释明确“just like in the common module”，
  按同一规则判断是否含点/e，整数走 PyLong_FromString，小数走
  Decimal。

可执行证据：tests/test_projection_contract.py 的
test_number_types_default_contract 对 0、-7、42、10000000000、
0.5、1.0e+2、1E-3 逐个断言实际类型与值；collect_number_evidence
把每个后端、每种配置的观测类型与 repr 写入报告的 number_evidence
段。本次本地运行（Python 3.12.13、仅 python 后端）
default_contract_ok=true，见 notes/projection_contract_report.json。

use_float=True 是条件语义，不在跨后端保证范围内：纯 Python 后端的
integer_or_float 对整数仍返回任意精度 int、小数返回 float；yajl 系在
该模式下切换到 C 的 integer/double 回调（long long / double，即
int64/float64，超大数可能溢出），能力差异记录在
BackendCapabilities.int64 与 README 的 Capabilities/Options 一节。
检查器用 test_number_types_use_float_observation 固定本地观测，并在
报告中保留该探针，供生产后端运行时对照。

Early stopping: documented evidence
===================================

ijson 的同步 API 都是拉取式生成器：调用方 break 或显式
generator.close() 会在 ijson/utils.py 第 45 行 coros2gen 的
except GeneratorExit 中关闭整条协程链；数据源 file_source
（src/ijson/common.py 第 224 行）的 read 循环不会再被驱动。因此早停
后不应再发生任何源读取，且已产出的前 N 个结果与完整消费的前 N 项
完全相同。

可执行证据：test_early_stop_does_not_read_beyond_close 用
CountingReader（固定 7 字节分块并统计 read 调用）分别对 parse
（取 4 个事件）、items 与 kvitems（在 events.item 前缀下各取 2 个
结果）执行“取结果 -> 记录读数 -> close -> 再计数”，断言 close 期间
读取调用增量为 0、读取位置不变、夹具仍有未读字节（证明不是恰好读
完），并把截断结果与完整流的前 N 项逐一相等比较。
test_early_stop_evidence_probe_all_ok 与报告 early_stop_evidence 段
汇总探针结果，本次运行三行探针全部 ok=true。

Array-change diff attribution
=============================

当同一条批准路径对应两份短夹具、且数组元素发生变化时，
diff_documents 会：

1. 分别用指定后端运行 parse，得到带前缀的事件三元组；
2. 用 annotate_parse_events 重放事件栈，把折叠的 item 前缀还原为
   具体数组下标，生成如 $.items[1].score 的位置；
3. 按批准前缀裁剪出投影子树，用 difflib.SequenceMatcher 对
   (prefix, event) 签名做对齐（插入/删除块不会让后续元素级联错位）；
4. 对每处差异输出结构化记录：code
   （value_changed / event_class_changed / event_added /
   event_removed）、event_class（差异归因的事件类）、
   variant_event_class、prefix、location_path、array_index、两侧值
   的类型与 repr，以及一句中文归因 message。

随仓库附带的四个差异用例（见
tests/fixtures/projection_contract/contract_cases.json）覆盖：

* 叶子值变化：$.items[*].score 的第 2 个数组元素 20 -> 21，报告定位
  $.items[1].score 并归因 number 事件；
* 叶子类型变化：20 -> "twenty"，报告给出 number -> string 的事件类
  替换；
* 数组元素新增：$.items[*] 增加第 3 个元素，报告逐个列出新元素的
  start_map / map_key / number / end_map 事件，位置均带 [2] 下标；
* 嵌套数组变化：$.groups[*].members[*].id 中 12 -> 99，定位到
  $.groups[1].members[1].id。

CLI 与 Markdown 报告的实际输出片段（本地 python 后端）::

    diff case array_leaf_value_change path=$.items[*].score
    differences=1 classes={'number': 1}
      - [value_changed] 同一路径 $.items[*].score 在位置
        $.items[1].score（数组下标 1） 的 number 事件值发生变化：
        20 → 21；差异归因于 number 事件。

    - [event_class_changed] 归因事件类 number -> string
      @ $.items[1].score —— 基线为 number 事件，变体为 string 事件。

In production with another backend
===================================

在生产环境（或任何安装了 yajl2_c / yajl2_cffi / yajl2 的机器）检出
同一仓库后，运行同一条 CLI 命令即可：检查器会自动发现全部可导入
后端，对同一批夹具比较输出指纹，并在报告 backends_available /
backends_checked 中记录实际参与的后端；也可以用 --backend yajl2_c
只核对生产后端。检查器自身的后端发现不依赖 IJSON_BACKEND 环境变量
（该变量只影响 import ijson 的默认后端）。若某后端对合法夹具出现
预言机不一致或跨后端指纹分歧，--strict 会以退出码 1 失败，并在
JSON 报告的 checks 段给出不匹配细节。

不属于契约的部分
================

注释（allow_comments）、多顶层值（multiple_values）、前导零检测、截断
token 检测等非标准/容错行为由各后端 capabilities 决定（见
ijson.common.BackendCapabilities 与 README 的 Capabilities 一节；
python 后端不支持注释，yajl 旧后端能力更少），异常类型与消息也可能
不同。契约检查只使用合法、短小的标准 JSON 夹具；这些边界行为继续由
仓库原有测试套件覆盖。

Files
=====

* src/ijson/projection_contract.py：检查器、预言机、差异归因、证据
  探针、矩阵数据与 CLI；
* tests/test_projection_contract.py：21 个离线测试（仅依赖本地
  python 后端与短夹具，含子进程 CLI 测试与白名单门禁负例）；
* tests/fixtures/projection_contract/approved_paths.json：安全批准
  路径白名单样例；
* tests/fixtures/projection_contract/contract_cases.json：快照与
  数组元素变化短夹具；
* notes/projection_contract_report.json 与
  notes/projection_contract_report.md：一次本地运行的报告快照（可用
  上述命令随时再生成）。

# Python 后端安全题目

五道题均使用本地样本，无需 Docker 或外部服务。表内分级以设计难度为准。

## 1. 采集文件轮转后的事件计数取证

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/9980bb237e684e8eeb5ed7ef2d3fca9727f13054) · [上游项目](https://github.com/kisom/pypcapfile)

夜里那台采集机每隔一段时间就换一个 pcap 文件，旧文件的尾巴有时会跟着贴到新文件开头。事后数包时有人按原始字节去重，把中间真的重发也删掉了。请基于 pypcapfile 做一个离线核对入口，读取按采集顺序给出的文件、每处轮转允许重叠的最大记录数，以及可选的已签收交接长度。只有相邻文件的连续后缀和前缀可以作为轮转副本，同一个文件里的相同帧各自保留。候选交接要核对原始时间精度、长度与字节，不能拿截断记录凑出已证实的交接。没有已签收长度时，在全链可行交接组合上报告事件数上下界，上一处和下一处在中间文件上不得争用同一条记录。已签收材料和字节冲突时，把问题定位到相邻文件与记录号，其他独立段仍给结论。验收给三份短的内存抓包，让两处轮转单独看都能重叠，但不能同时取各自最大值。

所选基线实测 0.182 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q pcapfile/test/savefile_test.py pcapfile/test/linklayer_test.py
```

## 2. 事件流防护回归的分片随机测试

困难 · 模糊测试（Fuzzing） · 质量保障

[起始快照](https://github.com/bela1108/myspace/commit/8717c809d16ead7a9a599da4f4efc73d7f03f2c3) · [上游项目](https://github.com/ICRAR/ijson)

导入服务在收到整份样例时会隔离未登记的记录，换成分块推送也得守住这条线。想在 ijson 里加一套小而固定的生成式回归，测试里接一个内存收件器，用合成记录，收件器只接收祖先类别为 inbound 且自身 registered 为 true 的记录。拒绝原因按类别不符、登记字段缺失、登记未通过的顺序取首项。每条记录到对象结束才能投递，单个对象的判断不能借用同名兄弟对象的数据。用普通 Python 对完整对象按同样的书面规则算预期，再和 Python 后端的拉取、推送两种事件消费结果对照，另外核对拒绝原因和首次可见投递点。让固定种子同时决定文档形状和分片计划，至少覆盖 UTF-8 字符和对象边界附近的切点。测试规模给定上限，失败时对记录结构和切点做缩减，缩减后仍须保留同一类安全契约分歧。CI 看一条失败日志就应能重放那份短报文及切块位置。

所选基线实测 0.602 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_base.py tests/test_basic_parse.py tests/test_parse.py
```

## 3. 异常组进入审计日志前的脱敏检查

困难 · 漏洞利用与缓解 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/120e19b5baaec5c54199b9ffff474ff597ca9d93) · [上游项目](https://github.com/duo-labs/dlint)

一个批处理升级到 ExceptionGroup 后，日志里又出现了早就从普通异常里去掉的请求字段。问题集中在 except* 处理的异常子组被直接交给审计日志。请给 dlint 加一条可显式启用的静态检查，由调用方登记审计输出和脱敏摘要函数。它要在单个函数内核对直接输出的 except* 绑定、别名，以及由这个组做 subgroup 或 split 得到的派生组。调用登记的摘要函数后只把返回值当作已脱敏，原变量继续按原状态追踪。能明确识别的解包、分支合并、遮蔽和 except* 作用域结束都要算进去，无法追踪的调用结果可以给单独的未知结论。别执行被检查代码，flake8 的诊断落在日志实参位置。用假的错误对象验收一段先摘要后输出的代码，再验一段同一行传入摘要和原子组的代码，后者只能指中原子组那个参数。

所选基线实测 0.195 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_bad_eval_use.py tests/test_bad_exec_use.py tests/test_bad_input_use.py tests/test_bad_cryptography_module_attribute_use.py tests/test_bad_defusedxml_use.py
```

## 4. 两组补偿控制的评分归因

困难 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/66be86010b5fa0a00f0be117df0fddfe3861f004) · [上游项目](https://github.com/RedHatProductSecurity/cvss)

复核会上两位负责人都说自己的补偿控制能降 0.8 分，表格直接加起来减了 1.6 分。把措施一起带回环境向量算，结果未必如此。请在 cvss 上加一个离线评估入口，给一条 CVSS 3.1 向量、一个目标环境分和最多八项控制，每项控制可声明环境指标改写、前置项和排斥项。使用库已有的环境计算及取整，列出所有包含关系下最小、真正可把分数降到目标的组合，同时指出哪对控制因覆盖同一指标且取值不同而不可合用。前置关系有环、引用未知项或试图改基础指标时须给校验错误，报告中的向量在重新评分时应得到同一个结果。请带一个两个控制单用都不达标、一起达标的例子，再带一个单项降分加起来看似够了但一起仍超标的例子。保留每条达标记录的可重算向量，值班员要拿它去复核整改票。

所选基线实测 0.164 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_cvss3.py::TestCVSS3::test_severities tests/test_cvss3.py::TestCVSS3::test_environmental_vector tests/test_cvss3.py::TestCVSS3::test_parse_from_text_both_versions tests/test_cvss4.py::TestCVSS4::test_severity tests/test_cvss4.py::TestCVSS4::test_clean_vector_field_order
```

## 5. 按共同部署档位重算受影响服务数

地狱 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/4b61ef1ddf53dec82d00f646aeb75a226ec153f2) · [上游项目](https://github.com/CycloneDX/cyclonedx-python-lib)

同一份发行清单给几个服务共用。西区只会开老协议插件，另一档会统一换新实现，排查时有人把每个服务单独算出来的最坏情况加在了一起。请在 CycloneDX Python 库内做一个离线影响分析入口，输入 BOM、待查组件引用、服务对应的入口组件，以及一份小的部署选项表。选项组内恰选一项，组与组可以声明互斥和前置，依赖边可指定启用所需的选项。用 BOM 原有的无条件边，加上各个合法部署实际启用的边，求受影响服务集合的精确并集、交集及单个部署下数量的最小值和最大值。一个组件有几条路径仍只算一次，环内不可达的组件不能顺着环出现。悬空引用和无解的选项表单独报告。请用从 JSON 读回的小 BOM 加测试，其中三个服务分别可能受影响，但任何合法部署至多影响两个。我需要能拿着最大值那条部署组合和引用路径逐项对账。

所选基线实测 0.773 秒。

```sh
python -m pip install -e . pytest ddt
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_model_bom.py tests/test_output_json.py tests/test_deserialize_json.py
```

# Python 后端安全题库 · 25 题

8 道困难、17 道地狱，25 个不同机制，绑定 10 个 Python 项目快照。所有基线本机原生运行，无需 Docker 或外部服务。任务的主要交付是 Python 后端可调用的分析能力或离线验证项目。

## 题目索引

| 编号 | 题目 | 难度 | 场景 |
|---|---|---|---|
| 001 | [JDBC 查询形状与参数绑定的联合分析](prompts/ds20261130-myspace-py25-001.txt) | 地狱 | 漏洞利用与缓解 |
| 002 | [XML 工厂配置的对象级安全追踪](prompts/ds20261130-myspace-py25-002.txt) | 地狱 | 漏洞利用与缓解 |
| 003 | [Java 压缩包落盘的路径支配检查](prompts/ds20261130-myspace-py25-003.txt) | 地狱 | 漏洞利用与缓解 |
| 004 | [反序列化过滤器安装时序分析](prompts/ds20261130-myspace-py25-004.txt) | 地狱 | 漏洞利用与缓解 |
| 005 | [realloc 失败分支的堆对象生命期验证](prompts/ds20261130-myspace-py25-005.txt) | 地狱 | 内存破坏分析 |
| 006 | [可变参数格式串的类型与边界核验](prompts/ds20261130-myspace-py25-006.txt) | 地狱 | 内存破坏分析 |
| 007 | [对象大小与指针偏移的剩余容量证明](prompts/ds20261130-myspace-py25-007.txt) | 地狱 | 内存破坏分析 |
| 008 | [C 回调目标与危险能力的静态可达性](prompts/ds20261130-myspace-py25-008.txt) | 地狱 | 漏洞利用与缓解 |
| 009 | [TLS 客户端指纹的证物级重建与碰撞解释](prompts/ds20261130-myspace-py25-009.txt) | 地狱 | 数字取证 |
| 010 | [IPv6 扩展链解析的定向变异与缩减](prompts/ds20261130-myspace-py25-010.txt) | 困难 | 模糊测试（Fuzzing） |
| 011 | [DHCP option overload 的安全解码契约](prompts/ds20261130-myspace-py25-011.txt) | 困难 | 漏洞复现 |
| 012 | [删除文件的可恢复区间与重用竞争](prompts/ds20261130-myspace-py25-012.txt) | 困难 | 数字取证 |
| 013 | [FAT 簇链读取的图结构模糊测试](prompts/ds20261130-myspace-py25-013.txt) | 困难 | 模糊测试（Fuzzing） |
| 014 | [SQLite 回滚日志的只读崩溃视图](prompts/ds20261130-myspace-py25-014.txt) | 地狱 | 数字取证 |
| 015 | [SQLite 空闲块中残留记录的保守雕刻](prompts/ds20261130-myspace-py25-015.txt) | 地狱 | 数字取证 |
| 016 | [托管方法 IL 的栈一致性与异常流检查](prompts/ds20261130-myspace-py25-016.txt) | 地狱 | 二进制/固件逆向 |
| 017 | [托管资源集的哈希索引与解码差分](prompts/ds20261130-myspace-py25-017.txt) | 困难 | 模糊测试（Fuzzing） |
| 018 | [dyld 绑定字节码的只读解释与归因](prompts/ds20261130-myspace-py25-018.txt) | 地狱 | 二进制/固件逆向 |
| 019 | [导出 trie 的重导出与循环解释](prompts/ds20261130-myspace-py25-019.txt) | 地狱 | 二进制/固件逆向 |
| 020 | [签名 JSON 原始接收边界的歧义隔离](prompts/ds20261130-myspace-py25-020.txt) | 困难 | 漏洞利用与缓解 |
| 021 | [失败签署对共享对象的污染复现](prompts/ds20261130-myspace-py25-021.txt) | 地狱 | 漏洞利用与缓解 |
| 022 | [JCEKS 密封对象的被动结构检阅](prompts/ds20261130-myspace-py25-022.txt) | 困难 | 漏洞利用与缓解 |
| 023 | [BKS 完整性确认前的条目可见性约束](prompts/ds20261130-myspace-py25-023.txt) | 地狱 | 漏洞利用与缓解 |
| 024 | [VBA 压缩源码的只读取证映射](prompts/ds20261130-myspace-py25-024.txt) | 地狱 | 二进制/固件逆向 |
| 025 | [OLE 属性集的类型定向 fuzz 与异常隔离](prompts/ds20261130-myspace-py25-025.txt) | 困难 | 模糊测试（Fuzzing） |

## 固定起点与复现

请分别检出每个初始快照；题面汇总分支不作为任务代码起点。保留各上游 LICENSE 及声明。

### dnfile

[初始快照](https://github.com/bela1108/myspace/commit/7036201eac23134232950f04622378e307ba7180) · [上游](https://github.com/malwarefrank/dnfile) · MIT

基线耗时 0.141 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -q -o addopts= -p no:cacheprovider tests/test_ds_native_baseline.py tests/test_utils.py tests/test_codedindexes.py::test_coded_index_resolution_without_fixture
```

原上游部分二进制样本未随代码落地；本快照附有独立生成的安全内存夹具。执行上述基线，不将缺失样本计作任务失败。详见快照内 DS_BASELINE.md。

### pycparser

[初始快照](https://github.com/bela1108/myspace/commit/cb1f9fdd99d30e69fc0f407013861be2b32df369) · [上游](https://github.com/eliben/pycparser) · BSD-3-Clause

基线耗时 0.306 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_c_lexer.py tests/test_c_parser.py tests/test_c_ast.py
```

### dissect.database

[初始快照](https://github.com/bela1108/myspace/commit/af98bd9d2e0d398ed372b9c43da941e16452c872) · [上游](https://github.com/fox-it/dissect.database) · Apache-2.0

基线耗时 0.440 秒。

```sh
python -m pip install -e . pytest pycryptodome
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/ese/test_page.py tests/sqlite3/test_util.py
```

### dpkt

[初始快照](https://github.com/bela1108/myspace/commit/ab564f0dc949ede2b4d2d164468a8d1c1a5d078b) · [上游](https://github.com/kbandla/dpkt) · BSD-3-Clause

基线耗时 0.234 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -q -o addopts= dpkt/sip.py dpkt/rtp.py dpkt/pcap.py::test_pcap_endian
```

### pyjks

[初始快照](https://github.com/bela1108/myspace/commit/0789096770bfb5b0b1869ec7628dbe443e274052) · [上游](https://github.com/kurtbrose/pyjks) · MIT

基线耗时 0.286 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_jks.py -k 'not uber and not Twofish'
```

### python-signedjson

[初始快照](https://github.com/bela1108/myspace/commit/68f8ff3ef39b1dc62a4deb82ce6b97dfe830b1f8) · [上游](https://github.com/matrix-org/python-signedjson) · Apache-2.0

基线耗时 0.176 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests
```

### olefile

[初始快照](https://github.com/bela1108/myspace/commit/8fb8ad7b5624f7ca5c5adbe5e19adde83f5aea1f) · [上游](https://github.com/decalage2/olefile) · BSD-2-Clause

基线耗时 0.285 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -q tests/test_olefile.py
```

### javalang

[初始快照](https://github.com/bela1108/myspace/commit/47c8a3e439fd07e69a475256dd7bbfa32b7f25b6) · [上游](https://github.com/c2nes/javalang) · MIT

基线耗时 0.179 秒。

```sh
python -m pip install -e . pytest six
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q javalang/test/test_tokenizer.py javalang/test/test_util.py javalang/test/test_javadoc.py
```

### dissect.fat

[初始快照](https://github.com/bela1108/myspace/commit/97b4886119d6aca7e7feb66029f9c2dfcf9f0710) · [上游](https://github.com/fox-it/dissect.fat) · AGPL-3.0-or-later

基线耗时 0.240 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -q -o addopts= -p no:cacheprovider tests/test_ds_native_baseline.py tests/test_exceptions.py
```

原上游部分二进制样本未随代码落地；本快照附有独立生成的安全内存夹具。执行上述基线，不将缺失样本计作任务失败。详见快照内 DS_BASELINE.md。

### macholib

[初始快照](https://github.com/bela1108/myspace/commit/a568b2990f60a0462ed013f8ff44355ea86859fc) · [上游](https://github.com/python-package/macholib) · MIT

基线耗时 0.199 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q macholib_tests/test_MachO.py macholib_tests/test_MachOGraph.py macholib_tests/test_ptypes.py macholib_tests/test_SymbolTable.py
```

## 题面

### 001 JDBC 查询形状与参数绑定的联合分析

我们把 Java 代码送到 Python 审计后端时，现有 AST 只能告诉我们调用了 execute，解释不了用户输入究竟改变了 SQL 结构还是只进入绑定参数。请基于 javalang 做一个可调用的静态分析模块，输入同一源码目录中的 Java 8 文件及显式列出的请求输入、数据库入口和可信净化函数，返回带源码位置的注入风险路径。范围包括局部变量、StringBuilder、条件分支、同项目静态辅助方法及两层包装调用；PreparedStatement 的模板来源、参数编号、clearParameters、对象别名和 execute 时的绑定状态要一起分析，不能把出现 prepareStatement 当成整条路径安全。循环和递归采用有限摘要并显式返回未能证明的原因，外部方法和反射不得猜成净化，配置中的同名函数要按声明身份区分。测试中放入仅数据变化、动态列名、分支覆盖不全、清空后执行和跨文件包装这几类成对样例，既要找到危险路径，也要保住真正参数化的写法。后端输出必须能沿每条赋值和调用回到原文，所有样例在本机离线运行，不要求 Java 编译器或数据库。

### 002 XML 工厂配置的对象级安全追踪

有些 Java 服务在启动时设置过禁用外部实体，后来却换了工厂实例；按项目里是否出现安全配置搜索会直接漏报。需要在 javalang 上实现面向 Python 审计服务的 XXE 静态检查，针对 DocumentBuilderFactory、SAXParserFactory、XMLInputFactory 三类 API 建立明确的有限配置模型，并在文档中写清各类需要满足的防护条件。分析要沿赋值、别名、newInstance、实例派生及同仓库返回值传递，区分配置发生在创建解析器之前还是之后；分支、捕获配置异常后继续执行、重复覆盖以及调用方注入未知实例，都要影响到具体 parse 调用的判定。不要运行待审 Java，也不要访问实体地址，所有输入只用无害源码和符号化外部引用。诊断给出未成立的必要条件、相关工厂身份和最短可复查路径，并将确定风险、已证明防护、超出模型范围分开。请用三类工厂的交叉对照证明：配置另一个对象、吞掉异常和重设开关都不能借用安全结论，而被提前安全配置的派生实例不会被误报。

### 003 Java 压缩包落盘的路径支配检查

上传压缩包的审计结果里经常出现“调用过 normalize，所以没有 Zip Slip”，这个结论不够。请利用 javalang 为 Python 扫描后端补一个离线检查能力，围绕 ZipEntry.getName 到 Files.newOutputStream、Files.copy 和 FileOutputStream 的流转建立路径模型，追踪 resolve、normalize、toAbsolutePath、Path.startsWith 与字符串前缀比较的区别，并支持同一项目里的小型解包辅助函数。只有针对最终写入路径、同一目标根且在所有可达写入路径上先行成立的边界检查，才能作为防护证据；根路径或中间变量被重赋值、检查失败分支没有退出、检查的是旧对象，都需要给出具体反例路径。符号链接造成的磁盘竞态超出静态证明时要保留独立未决状态，不能凭词法检查宣称彻底安全。交付包括可嵌入 Python 服务的分析入口、受支持 Java 语法范围及小规模回归集，覆盖路径名共同前缀、父目录引用、绝对名称、包装函数和异常退出。验收时逐条解释安全与不安全样例的差异，不通过实际写出目录外文件来演示。

### 004 反序列化过滤器安装时序分析

安全复查想确认 ObjectInputStream.readObject 前的过滤器是否真的生效，而不是简单禁止所有反序列化。请在 javalang 中新增供 Python 后端调用的检查器，对方法参数中显式标注的不可信字节源追到流包装和读取，分别建模每流 setObjectInputFilter、显式传入的全局过滤策略和项目内构造辅助方法。过滤模式限定为精确类名、包通配、拒绝项及深度和数组长度上限，匹配顺序与最终未决结果必须写清；无法解析的自定义回调只报告未知。分析要能发现先 readObject 再安装过滤器、仅给另一实例安装、捕获安装异常后继续读取以及允许范围被后续覆盖的情形，不能将出现一个拒绝模式当成安全证明。把每个读取位置的来源、安装顺序、实际可接受类别和未能限制的维度作为结构化结果，不加载待审类，也不准备可执行 gadget。用普通 Java 8 源码构造过滤覆盖完整、不完整和外部策略缺失的对照，审计服务应当能稳定重放同一结论并指回对应声明。

### 005 realloc 失败分支的堆对象生命期验证

C 扩展审计里有一类问题只在 realloc 失败后出现：旧块还活着，但变量已经丢失，或者清理分支又释放了同一个对象。请以 pycparser 为基础做 Python 可调用的堆生命期分析器，支持已预处理单元中的 malloc、calloc、realloc、free，以及由配置声明的拥有、借用和转移接口。抽象状态要区分指针变量与分配对象，处理别名、返回、NULL 检查、覆盖赋值、共同清理标签和有限循环；realloc 成功与失败必须走不同状态，零大小由显式目标平台策略决定。针对 double free、释放后访问和因失败覆盖造成的确定泄漏输出各自的源码路径，未知外部调用或不支持的指针运算不得被默认为安全。无需执行或编译 C，测试用两层小函数和有限分支给出安全临时变量写法、直接覆盖、别名清理、转移后再释放等样例，并验证改变分支条件会改变可达结论。报告应包含对象创建点及首个违反生命期约束的位置，便于后端按证据去重。

### 006 可变参数格式串的类型与边界核验

请给基于 pycparser 的 C 安全审计补上 printf 家族检查。我们需要的不只是看到用户输入当格式串就告警，还要识别常量格式串与实参错配导致的越界读取或错误写入。提供 Python 接口接收预处理源码、目标数据模型和允许的函数包装声明，解析相邻字符串、转义、宽度与精度星号、位置参数、长度修饰符和百分号转义，把每次消耗的实参与格式要求对应起来，并应用 typedef 解析和默认参数提升。对 %n 的指针写入要求单独说明类型与来源；输入可能是多个常量时分别验证，格式来源不明时保留污点结论，不能用一个通用错误覆盖所有情况。支持范围以明确的 ISO C 格式子集为准，平台扩展须返回不支持而非随意猜测。回归集应有星号改变参数位置、同一位置被不兼容复用、char/float 提升、size_t 随平台变化、包装函数和真正匹配的负例。整个检查只能解析源码，验收依据是可核对的参数消费表和源码坐标，不运行危险格式串。

### 007 对象大小与指针偏移的剩余容量证明

我们在审计 C 请求处理代码时发现，只比较 memcpy 的长度和 malloc 参数会漏掉目标指针已经偏移的情况。请使用 pycparser 实现可集成到 Python 后端的边界分析，模型至少覆盖固定数组、结构体内数组、堆分配、数组到指针退化、常量或区间偏移以及 memcpy、memmove、strncpy 的写入范围。调用者显式给出整数宽度和入口参数区间，分析需保留对象起点、子对象边界、当前位置与剩余容量之间的关系，检查乘法、加法和有符号转换是否先产生溢出，不能借 Python 任意精度整数掩盖目标 C 语义。分支上的上下界只允许在被支配路径中使用；循环须提供可停止的摘要，无法收敛或无法判定别名时报告未知。交付一组不用编译器的源码回归，包含对象总大小够但剩余空间不够、相邻成员不能互借容量、先转换后校验以及真正受保护的拷贝。每个确定越界结果给出一组满足入口约束的数值见证，安全结论同时列出依赖的边界条件。

### 008 C 回调目标与危险能力的静态可达性

C 后端里禁止直接调用的危险操作，有时藏在回调表和结构体函数指针后面，按函数名搜索不足以发现。请以 pycparser 构建一个可由 Python 审计服务调用的静态检查模块，输入预处理源码和显式登记的危险函数身份，追踪函数指针赋值、取址、条件选择、静态数组索引及结构体回调字段，再计算间接调用可能到达的目标。支持同项目有限函数摘要和递归固定点，区分局部变量遮蔽、同名声明及不同结构体实例，不能把所有同名字段的目标合并后当确定事实。未知指针转换、外部写入和越界索引须产生有来源的未知边，预算耗尽与确实不可达也要分开。结果给出入口到危险调用的可复查链，并说明哪些边有具体赋值支撑、哪些只因保守近似而存在；不运行待审代码，也不使用编译器来代替分析。用只含占位函数的合成源码验证回调表改一项就只影响对应路径、条件已排除的危险目标不应误认成可达，以及外部改写后不能沿用旧的安全结论。

### 009 TLS 客户端指纹的证物级重建与碰撞解释

调查系统把 JA3 相同的连接当作同一个客户端，这会把不同样本混在一起。请基于 dpkt 为 Python 后端提供离线 ClientHello 指纹接口，明确采用的 JA3 字段和 GREASE 排除规则，同时保存未归约的版本、cipher、extension 次序、重复项及支持组证据，让调用者区分指纹相同、原始字段相同和真正无法判定。ClientHello 可跨 TLS record 和 TCP 片段，采集顺序不同、重传及缺口不能靠拼接出一个似是而非的握手；只在有唯一字节解释时给出完整指纹，存在重叠竞争时报告候选或拒绝。TLS 1.3 中 legacy_version 与 supported_versions 要分开说明，第二次 ClientHello 不覆盖第一次观察，禁止从指纹直接断言设备身份或恶意性。用小型合成 pcap 证明仅 GREASE 不同可归为同指纹、归约丢失的字段能造成可解释碰撞、缺片不能产生完整结果，并验证任何指纹字段都能回到包序号和字节区间。测试只处理本地抓包和无害握手数据，不建立 TLS 连接；输出默认不披露 SNI 等与指纹无关的内容。

### 010 IPv6 扩展链解析的定向变异与缩减

网络检测后端把同一 IPv6 字节串解释成了不同上层协议时，攻击流量就可能绕过规则。请围绕 dpkt 的 IPv6 扩展头处理建立一个离线定向 fuzz 回归项目，先写清受支持的扩展头长度、Next Header 迁移、分片位置和终止语义，再做独立的轻量参考解释器；参考端不能调用被测解析逻辑。生成器要同时覆盖合法链和只违反一个结构约束的链，含重复扩展头、未知头、AH 长度、非首片以及载荷截短，比较消费区间、最终协议与拒绝位置，不能只比较有没有抛异常。出现差异后，缩减器应保留造成差异的约束关系，输出可复现字节、随机种子和两侧解释；发现仓库缺陷则修复并加入定点回归。单次运行限定固定样本预算，禁止公网流量、抓包权限和第三方 fuzz 引擎。验收要证明分片或合法填充的变化不会制造伪差异，并留下至少一组由测试主动注入的解析错误用于验证整个发现和缩减链条。

### 011 DHCP option overload 的安全解码契约

DHCP 报文会把选项放进 file 或 sname 区域，检测后端如果只看主 options 就可能被两套解释绕过。请先用无害的内存报文复现 dpkt 当前在 option overload、重复长选项和区域终止上的实际行为，再补一个显式启用的严格解码接口，保留旧接口兼容。主选项对扩展区域的选择、pad/end、区域内长度和 RFC 3396 可拼接选项需要共同决定逻辑值，不能把任意同号选项都拼接，也不能递归地用扩展区域里的 overload 改写已确定布局。对客户端标识、消息类型等安全判定字段给出来源片段和冲突状态；截断、缺 end 或重复关键值不得在丢掉证据后退化成正常报文。设计自己的有限模型与分段测试，验证逻辑相同但分片不同的合法编码一致，冲突字段和越界长度被稳定区分。最终报告用精确字节位置说明修复前后的差别，整个复现不连接真实 DHCP 服务。

### 012 删除文件的可恢复区间与重用竞争

调查人员想从 FAT 镜像恢复被删除附件，但连续读够文件长度并不能证明字节属于原文件。请在 dissect.fat 中提供只读恢复接口，从已删除的短目录项及可匹配长名槽出发，分别保留尚存链、链已清除和簇被活动文件占用的证据；调用者可以提交有限的候选连续布局假设，但不得自动把假设当恢复事实。每个候选输出原目录槽、可确认内容区间、未知区间、与活动对象的竞争及名字不唯一的原因，禁止用零填充后只返回一个看似完整的文件。还要处理空文件、最后簇尾部、坏簇、目录项部分覆盖和多个删除项争用同一簇的情形，设置明确扫描预算且不能修改镜像。用程序生成的小镜像构造删除后未复用、部分复用和两套布局均可能的案例，检查换一个候选假设只改变相应推断。恢复输出和逐区间证明应能够分开读取，任何完整性声明都必须由实际保存的字节与目录证据支持。

### 013 FAT 簇链读取的图结构模糊测试

用于取证的 FAT 读取器即使没有抛异常，也可能在坏簇链上重复拼出一段内容。请给 dissect.fat 做离线的图结构 fuzz 回归，生成小型 FAT12、FAT16、FAT32 镜像时，独立保存簇分配图、目录文件长度和每簇特征字节，作为不调用仓库链遍历代码的参考模型。变异要同步处理 FAT12 共用字节的两个半字项，以及链环、跨文件复用、坏簇、提前结束、声明长度和分配长度不一致，明确哪些结果仍可作为部分证据读取。比较 get、chain、dataruns、open 及随机 seek/read 的字节来源和终止语义，捕获无进展循环、邻接条目被误改、错误后流位置污染等差异，不以不崩溃作为通过标准。缩减时必须保留触发问题的图关系和有效卷几何，输出最小镜像、操作序列及参考轨迹；发现缺陷后修复并补定点测试。固定生成预算即可在数秒内跑完，不挂载镜像、不依赖系统文件工具。用一处主动注入的链跳转错误检验发现能力，并留下正常碎片文件和边界 seek 的负例，确保测试不会要求一切连续存储。

### 014 SQLite 回滚日志的只读崩溃视图

现场收集的是 SQLite 主库和 rollback journal，不是 WAL，直接打开副本可能触发恢复并改变物证。请在 dissect.database 的 SQLite 读取层加入只读日志解释能力，解析分段 journal 头、扇区对齐、原始库页数、页号及校验字段，构造日志前像可支持的事务前视图，同时保留主库现场视图。文件锁和进程状态不在证据中时，不得仅凭 journal 存在就断言它是 hot 或断言哪一个视图已经提交；多文件事务相关声明要作为未证条件展示。处理尾段写入一半、重复页、页大小不一致、部分校验失败和日志声明截断库尾，缓存及页来源不能在两个视图之间混用。用临时目录中的标准库 sqlite3 制作小型正常库，再对复制件生成受控 journal 夹具，验证所有输入摘要前后不变。调用者应能对同一表同时获得两个视图及每个值的页来源，缺失的前像必须明确留下空缺，不能悄悄借用现场新页拼出伪历史。

### 015 SQLite 空闲块中残留记录的保守雕刻

删除操作留下的 SQLite 记录不是从 freelist 读一遍就能还原。请在 dissect.database 新增面向调查后端的残留雕刻 API，范围限定普通 rowid 表的叶页 freeblock、页内未分配区和显式提供的空闲页，分析变长整数、record header、serial type 与载荷长度在块头覆盖后还能约束出哪些候选。当前表 schema 只能作为有出处的候选解释，不能证明残留一定来自该表；UTF 编码、溢出页引用、被复用片段及不存在的 rowid 都应保留缺证状态，不自动补造原值。给每个候选返回物理范围、已知字段、未知字节和排除理由，并处理相互重叠的候选、预算耗尽及一个合法字节串支持多种记录布局的情况。验收用标准库生成的小库和手工独立标注的页夹具，必须既找到可证残片，又拒绝把填充和普通字符串直接宣布为完整删除记录。报告需能逐字段追溯实际字节，而活动表行读取的现有语义应继续成立。

### 016 托管方法 IL 的栈一致性与异常流检查

恶意样本分拣后端需要在不加载程序集的前提下区分正常 IL、结构异常和当前工具看不懂的指令。请在 dnfile 上实现有限但完整声明范围的 IL 验证模块，从 MethodDef 的 RVA 读取 tiny/fat 方法体，识别指令边界、分支目标、局部签名以及异常处理区域，至少覆盖常量、局部与参数、算术、条件跳转、调用、返回、leave 和异常终结相关指令。构建控制流后做栈高度与可判定类型的合流，调用签名和实例 this 的影响要从元数据解析，不能把 token 当任意固定栈效果。异常入口有自己的栈约定，leave 与普通 branch 不可互换；未支持的指令和无法解析的签名要返回范围受限状态，不伪装成验证通过。请用极小合成方法体和正常程序集样本交叉测试，覆盖跳进操作数、合流高度冲突、跨异常区域退出和合法循环，不运行 CLR。后端结果应给出方法身份、偏移和冲突路径，并限制图规模及迭代次数，避免分析样本本身拖垮工作进程。

### 017 托管资源集的哈希索引与解码差分

请把 dnfile 的 .resources 解析做成可离线复现的安全 fuzz 回归。被测对象是 ResourceSet 及其序列化字符串、资源名哈希索引和数据区，不要生成或反序列化可执行用户对象。写一个独立夹具生成器，覆盖 v1/v2 的基本安全类型、7-bit 长度、UTF 编码、同哈希不同名字、数据位置共享和尾部截短；再用独立的范围检查模型核对资源身份、读取跨度与拒绝原因，不能拿被测对象的结果生成期望值。合法重排不应凭空丢资源，哈希相等不能覆盖另一个名字，类型声明不能让读取越过资源集边界；发现不满足时修复解析器并保留最小字节回归。缩减需要保持哈希碰撞或索引引用等触发条件，固定种子和样本数即可完成，不引入 CLR、网络或大型样本库。最后用主动注入的一处索引错误证明测试能发现并缩减差异，报告区分有效空集、拒绝和预算耗尽，不能都返回空列表。

### 018 dyld 绑定字节码的只读解释与归因

分析 macOS 制品时，我们想知道导入名称最后会写到哪个绑定位置，单列 dylib 清单回答不了。请在 macholib 增加一个只读 dyld bind 解释接口，针对 LC_DYLD_INFO 及其 ONLY 变体中的普通、弱和 lazy 绑定流，明确支持经典 opcode 子集，处理 ULEB/SLEB、库序号、symbol、type、addend、段选择、地址推进及重复绑定。每条绑定必须关联所属架构切片、段内位置和原始操作码范围，库序号的特殊值与弱引用不能误记成某个普通 dylib。lazy 子程序的 DONE、流截断、整数过大、重复次数预算及落在零填充区的地址都需要独立解释；新格式 chained fixups 返回不支持，不要伪造已解析导入。测试只构造小 Mach-O 和字节流，不调用 dyld、不加载动态库，通过独立标注的绑定位置验证状态继承与重置。评审要能从一个具体导入沿操作码回查到目标位置，并确认一个坏切片不会污染其他切片已完成的分析。

### 019 导出 trie 的重导出与循环解释

有些 Mach-O 的公开名字只是一条重导出声明，符号表里没有可直接认领的实现。请为 macholib 做一个离线导出解析模块，读取经典 dyld export trie 或 LC_DYLD_EXPORTS_TRIE，正确分离边字符串、子节点偏移和终结载荷，区分常规地址、绝对地址、thread-local、重导出与 stub/resolver。允许调用者传入一个固定的小型本地镜像集合，按明确的库序号和导入名解析重导出链；缺镜像、多候选及循环都返回有路径的未决结果，不能拿同名符号随便接上。处理共享子节点、无效回边、空后缀、截短整数及同一名字的冲突时，既要阻止无限遍历，也不能把合法共享误判成环；按切片核对虚拟地址和文件可见性。请用合成 trie 与仓库正常夹具建立独立期望，验收包括本地实现、两级重导出、缺依赖和循环四种情况。整个后端只读字节，输出要保留每步终结节点的文件坐标，不依赖系统装载器给答案。

### 020 签名 JSON 原始接收边界的歧义隔离

Python 后端现在先 json.loads 再 verify_signed_json，重复成员被吞掉以后，我们已经无法解释收到了哪份签名对象。请为 python-signedjson 提供面向原始 UTF-8 请求体的新验证入口，在对象构建前保留并检查各层成员身份，对转义后同名、非法数字范围、非有限数、孤立代理字符和深度预算给出稳定拒绝，不擅自用 Unicode 归一化合并本来不同的键。沿用现有规范 JSON 签名语义，但把原文摘要、规范签名内容摘要、已验证的签名实体和未覆盖的 unsigned 区域明确分开；缺失、null 和空对象不可混作一种。成功时返回不与输入共享可变容器的验证结果，失败时不能产生可供下游误用的部分可信对象。用本地生成的测试签名验证语法重排可保持签名、转义同名必须拒绝、修改 unsigned 只影响未覆盖区、修改签名覆盖值会失败，并覆盖分块接收后同样的字节结论。旧字典接口保持兼容，交付的拒绝样例和摘要应足以复查歧义在进入业务处理前已被隔离。

### 021 失败签署对共享对象的污染复现

我们把同一个待签对象交给多个后端组件时，某个签名器抛异常后，旁边组件看到的 signatures 或 unsigned 可能已经变化。请先围绕 sign_json 的现有可变对象行为做可重复的失败注入，再设计兼容旧调用方式的安全签署入口，明确区分不可变签署快照和最终提交；签名计算、编码失败或显式取消都不得留下半修改状态。仅浅拷贝不够：嵌套签名字典可能被外部持有，签名回调也可能重入并修改调用方对象，必须定义可检测的冲突语义，避免用旧快照静默覆盖新内容；不要在不可信回调执行期间持有会导致重入死锁的全局锁。提供确定性测试，用可控签名替身安排两个交错操作、内部异常和对嵌套别名的写入，核对每一步可观察状态与最终签名覆盖内容。验证不依赖睡眠撞竞态，也不使用真实业务私钥；请说明旧接口保留的行为及新接口的保证边界，让接入方可以据此调整提交过程。

### 022 JCEKS 密封对象的被动结构检阅

安全接收服务需要查看 JCEKS 里 sealed key 的结构，却不能因为检查一个文件就实例化其中任意 Java 对象。请在 pyjks 增加明确的被动检阅模式，以受限的数据解析器读取该路径涉及的 Java 序列化记录、类描述、字段、数组及引用句柄，输出密封结构中算法、参数和密文字节的有界元数据，不执行 readObject，也不借 javaobj 的任意对象转换当安全边界。白名单必须落实到记录类型和预期字段关系，支持合法共享引用，同时识别环、句柄悬空、超长数组、异常类层次和额外尾随对象；资源预算按实际解析量累计。保留原有正常解密能力，但未知结构只能交给调用者显式选择旧路径，不能从被动模式自动回退。用内存生成的无害序列化图证明合法共享不被当成攻击、非白名单对象在任何实例化前被拒绝，并逐项给出来源偏移。全套测试只需 Python 和仓库依赖，不调用 JVM、不含可执行反序列化载荷。

### 023 BKS 完整性确认前的条目可见性约束

我们准备用 pyjks 在后端批量检查 BKS 文件，要求错误口令或被改动的库不能先触发条目解密、Java 对象解析或向调用者泄露半份目录。请核查 BKS v1/v2 的当前校验和解析次序，增加一个显式的验证优先入口：在有界读取盐、迭代参数和条目编码后，按版本完成存储完整性确认，只有确认成功才允许发布条目对象或执行可选的密钥解密。条目边界本身需要读取时，采用无副作用的结构扫描，不能把扫描结果缓存成已可信目录；KDF 参数、总字节和条目数量都要受调用方预算约束。要支持正常有共享证书链的库，区分格式拒绝、预算拒绝、口令或完整性失败及条目解密失败，外部错误中不泄露密文、口令或解密填充细节。测试用可计数的解析和解密替身证明篡改库绝不提前调用它们，并检查验证成功后的惰性读取、重复访问和中途取消不会串用另一份库的状态。兼容入口与安全入口各自的调用合同需要写进文档，验收只用本地小夹具完成。

### 024 VBA 压缩源码的只读取证映射

文档样本分拣后端只允许静态读取，希望从 OLE 里的 VBA 工程取出可证明来源的宏源码，不启动 Office，也不执行宏。请基于 olefile 增加 Python 调用入口，解析 MS-OVBA 压缩容器和 DIR 中与模块身份、代码页、源码起点有关的记录，按声明定位模块流并解压源码。压缩块中的原样与压缩形式、动态 token 位宽、复制窗口重叠和块内上限都要有独立边界检查，不能把截短输入解成一个看似完整的脚本。结果保留模块名与流名各自原始编码、声明及实际源码范围，并能将解压后的字符范围反向映射到压缩字节依赖；一个复制 token 可以依赖更早内容，映射不能只记录它自己的两个字节。工程声明缺模块、孤儿流、重复模块记录和未知代码页应分别报告，不声称已经判断宏是否恶意。用合成工程和手工标注的短压缩块验证重复复制、跨块边界和损坏记录，产物必须能逐模块离线读取并追溯到原 OLE 证物。

### 025 OLE 属性集的类型定向 fuzz 与异常隔离

请为 olefile 的属性集读取建立一套能进入 CI 的离线安全 fuzz 回归，重点是 getproperties、用户自定义属性和底层类型分派。不要随机堆字节，要先构造具有独立期望的 property set 夹具，再对节起点、属性偏移、VT_VECTOR 长度、字典代码页及字符串终止做单约束变异；合法同值重排和属性编号变化也应进入测试，避免只验证所有东西都被拒绝。参考检查器需独立计算每个属性可读区间和依赖，不调用被测解析器，比较越界读取、错误归属、静默丢项及异常后下一节能否继续；发现真实缺陷时修复，无法支持的类型保留原始范围而非猜值。缩减器要保存触发差异所必需的类型和偏移关系，提供种子、原样本、最小样本和两侧结果。限制每次样本数与读取预算，不依赖 Office、大型语料或在线服务；用一个主动注入的错误验证发现链条确实有效，同时证明故障节不会污染后续正常属性的代码页和解析位置。

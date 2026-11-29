# Python 后端安全题目

20 道防御性检测、数字取证与安全治理项目题。每题对应一个已固定并通过本机基线检查的仓库快照。

## 1. 同一份导出是否用了两套日期规则

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/8a0c69b31ca7a1f680e8cd9699b3980e0b9cb6e8) · [上游项目](https://github.com/log2timeline/dfdatetime)

旧案卷附了一张数字时间表，另一本签收册里只剩几条手工确认的日期。之前有人在每一行挑一个“看起来合理”的转换，混出了一张从未存在的时间线。请在 dfdatetime 增加一个离线整批核对入口，接原始数值、调用方声明的少量生产者配置，以及用记录号标出的已核实时间区间。每种配置明确选定库里的时间转换类和允许的精度，整张表只可采用同一种配置。根据已有签收证据排除不能同时满足的配置，剩多种时把每行共同能确定和值仍有歧义的部分分开。报告保留原值和转换后的精度，不能拿显示相同当逐项佐证。用两张短表测试，一张多条独立签收合起来才定得下一种解释，另一张逐行都能找到解释但没有任何配置适用于整表。后一张应列出能复查的矛盾记录编号。

所选基线实测 0.393 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/interface.py tests/serializer.py tests/time_elements.py tests/filetime.py
```

## 2. 同一 ETL 提供者的字段布局争议

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/d4f20f9aef4c4335684f2e67524ca074c8f46a8a) · [上游项目](https://github.com/fox-it/dissect.etl)

调查时先用系统自带的清单读 ETL，后来供应商补交了一版清单。提供者和事件号一样，导出的字段名也一样，可不少字段已经换了位置。请给 dissect.etl 做一个只读复核入口，接一段正常 ETL 记录和调用方给定的几版清单及其适用范围。分别记录每个候选解释实际用到的字节跨度、字段类型和清单出处。相同字段值若来自相同记录范围且编码语义一致，可标为共同确认；同值但取值范围不同、候选读过头和缺少适用范围分别报告。第一版清单给不出解释时仍保留其他版本的证据，原有单清单解析照常使用。用两个正常的短记录或解析替身复现位置相同、位置改变但值巧合相同、字段落在记录外三种情况。导出的“共同确认”栏我会按原字节逐项比对。

所选基线实测 0.541 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests
```

## 3. 多值列里的顺序变化与实质删除

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/af98bd9d2e0d398ed372b9c43da941e16452c872) · [上游项目](https://github.com/fox-it/dissect.database)

两份 ESE 证物里同一条机器登记的多值列都有几个相同条目，老报表一按序号对比，立刻说有人删了一项又新增一项。请用 dissect.database 的记录读取接口做只读对照，调用方给出两个版本已配对的记录和多值列名。保留值的存储次序、读取身份、正常化后的值和明确缺失的槽状态。在候选对应不唯一时给出共同能成立的变化及未决位置，按值比较只可证实数量变化，连续已读范围之外不可断定实质删除。显式空值和不可读项分开处理。用已解码记录替身加一个真实库读取回归，举一组纯重排和一组副本数下降的例子，插入一个未取得的位置后原先可证明的删除应降成待核实。复核人需要拿着表格回到两版记录的实际值序号。

所选基线实测 0.468 秒。

```sh
python -m pip install -e . pytest pycryptodome
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/ese/test_page.py tests/sqlite3/test_util.py
```

## 4. 短名重复占用下的改名取证

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/355d9c8ba146d5f05b59b84c6ebfaedd47873191) · [上游项目](https://github.com/fox-it/dissect.fat)

笔录说有人改过 U 盘上的工具名，证据里两份 FAT 目录导出只留下几段长文件名和几个短名。请在 dissect.fat 的只读视图里做一个前后对照。调用方会提供两次目录范围和能读到的文件内容摘要，分别记录短名槽和长名槽。只有目录归属一致且具有可核对内容证据的候选才可参与同一文件的匹配；一个文件有多个仍合理的匹配时保留候选，不可凭扫描顺序贴成一次改名。短名相同而可信内容摘要不同要写成位置被占用，不让之前的长名继续挂在新文件上。用小镜像或已解码目录替身设置一次可证改名、一次短名回收和一对同内容副本。导出需交代每个结论用到的目录槽，内容相同但无法确定改名对象的两份副本得留在待查项。

所选基线实测 0.327 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_exceptions.py
```

## 5. 转交崩溃证物时的线程可复查遮盖

地狱 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/584eaf518d8593c193e21c10c880d8729cd5d55e) · [上游项目](https://github.com/skelsec/minidump)

外部小组只拿到了排查一个崩溃线程的许可，dump 里另外两个线程却有部分地址落在同一片内存流里。希望 minidump 能生成一个只读的交接视图。按调用方批准的线程和必须遮盖的地址区间，分别在 ThreadList、MemoryList 和 Memory64 现有模型上定位材料。另一个未获准线程的栈声明和明确禁止区间都从可交接范围里扣除，任何覆盖同一地址的备用流也得遵守同一个决定。读取报告要区分被遮盖、有权限却缺页、两个来源字节不一致，派生输出遇到后两类保留缺口。请用人工构造的几个短区间核对边界与重复流，并且逐个检索获准可见的原地址。交出去的输出需要足够别人重做故障定位，也要让审阅方能复核哪些范围从未离开现场。

所选基线实测 0.056 秒。

```sh
python -m pip install -e .
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -c 'from io import BytesIO; from minidump.minidumpfile import MinidumpFile; import struct; f=MinidumpFile.parse_buff(BytesIO(struct.pack('"'"'<4sIIIIIQ'"'"', b'"'"'MDMP'"'"', 0xa793, 0, 32, 0, 0, 0))); assert f.directories == []'
```

## 6. 只公开快捷方式的目标位置类别

困难 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/9b0d80ed7e0cecd069ee417737be925faa267675) · [上游项目](https://github.com/Matmaus/LnkParse)

取证资料交给异地团队，只能告诉他们快捷方式指向本机、用户共享目录或归档卷，实际目录和环境变量值得留在内部。LnkParse3 导出的同一个目标可能散在名称、相对路径和几个扩展块里。请给它加一个显式的交接格式，用调用方提供的匿名类别表解释已知目录和环境标记。来自不同块的目标描述分别判断，冲突或无法归类时输出待查，不把详细位置放进公开结构或诊断文本。保留内部的来源编号和字段对应，分类结果可按编号复核。用相同公开类别但目录细节不同的两份正常样例验收，公开的内容字段逐项相同，把其中一份的额外块改成另一类别时，交接件应该只显示待查和内部回执编号。

所选基线实测 0.226 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_samples.py
```

## 7. 链接证物中的重复参数逐次挂证

困难 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/eec1ed928395b8c5f3ac6cd38fc740d39fabaaac) · [上游项目](https://github.com/obsidianforensics/unfurl)

合作方发来的记录写着“查询参数里的订单号已核对”，原链接里同名参数其实有两个，解码后还长得一样。请给 Unfurl 增加一个离线证物视图，输入原始链接和一份只引用参数名称及可选位置的注释清单。把解析出的每次参数出现和后续图节点对上，保留原文字符范围、出现顺序和用于导出的一份确定身份。百分号解码和加号处理之后可以显示相同值，但回看证据仍能点到确切那一处。没有位置的注释如果可指向多个出现位置，给出完整候选。拿几条合成链接验收重复键、空值和一层受支持的嵌套链接；内层要保留相对于各层输入的出处。把图重新导出后，我应能用两份相同的显示值找到两张不同的原文摘录。

所选基线实测 1.204 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q unfurl/tests/unit/test_url.py unfurl/tests/unit/test_safelinks.py
```

## 8. 审阅两个 Office 证物的嵌入对象移动

困难 · 数字取证 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/439c6ea5f7e766832b2719e1057baf103e48097d) · [上游项目](https://github.com/decalage2/oletools)

两版交接文件的正文看起来一样，嵌入的表格却从一个章节挪到了另一个章节，供应商说只是换位置。请用 oletools 的静态 Office 读取能力做一个取证对照入口，输入两份无宏 Office 材料，按所见目标引用和实际嵌入文档内容建立候选对应。成员路径、显示位置和内容分别报告，位置移动与内容新增必须能独立成立。同一内容在前后都出现多次时，允许提交无法唯一认领的候选；如果两个绝对不同的成员内容恰好同名，要单独列为替换可能。声称没有变化需要两侧范围都完整。用几个短的内存 OOXML 包复查，一组只迁移位置，一组多出相同内容的副本，一组采集不齐。内部审阅最终应该能看见该问哪一份材料的实际引用关系。

所选基线实测 1.088 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/oleid/test_basic.py tests/ftguess/test_basic.py
```

## 9. 用共同的部署事实比较两条风险向量

地狱 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/66be86010b5fa0a00f0be117df0fddfe3861f004) · [上游项目](https://github.com/RedHatProductSecurity/cvss)

排期表现在把 A 的最高可能分和 B 的最低可能分拿来比，实际两条确认单用的是同一组环境假设，根本不会出现这个组合。请在 cvss 增加一个可脚本调用的成对比较入口。输入两条已确认的 3.1 基础向量、少量允许的共同环境配置和各配置到两条向量环境字段的映射。字段可按服务有不同的映射，两侧须用同一个配置身份，分数用库里的环境分算法重新算。报告大于、等于和小于三个关系中哪些实际可出现，每个可出现的关系附一份配置和可重算向量。若一边缺映射或两侧都拒绝该配置，单列待核实或不适用，待核实的分支必须影响最终确定性。用一组单项分数区间重叠但顺序始终一致的样本，再用另一组切换共同配置就反转的样本。评审拿一条配置应能把顺序和两边的实际分数一起算回来。

所选基线实测 0.194 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_cvss3.py::TestCVSS3::test_severities tests/test_cvss3.py::TestCVSS3::test_environmental_vector tests/test_cvss3.py::TestCVSS3::test_parse_from_text_both_versions tests/test_cvss4.py::TestCVSS4::test_severity tests/test_cvss4.py::TestCVSS4::test_clean_vector_field_order
```

## 10. 在退役清单里追查 CPE 范围的剩余项

困难 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/91ae41899dcbdb492bed010090e41ee901863870) · [上游项目](https://github.com/nilp0inter/cpe)

设备团队交来一张退役清单，希望把对应漏洞公告都关掉。表里罩住了大半产品族，但一个被动备机还有恢复介质。请给 CPE 库加一个离线核对入口，接收有限的资产快照、完整的 CPE applicability 条件和带证据号的退役声明。退役按资产身份及已验证声明核销，仍可恢复的资产保留适用义务；缺字段时维持待核实。组合条件须在同台资产的组件集合上判定，另一台设备的组件不能凑过来。对已结案公告输出足以覆盖所有适用资产的一份最小退役证据集合，多个最小集合时按证据编号取一致结果。用少量资产测试同族跨版本、声明重叠、备机留存和盘点缺口。我需要在剩余清单里看到究竟是哪台设备或者哪类缺件让公告不能结案。

所选基线实测 0.227 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/unit/test_cpe2_3_uri_sparse.py tests/unit/test_cpe2_2.py
```

## 11. 关联告警导出时的用途内代号

地狱 · 顺带涉及上下游链路 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/a604cd61d918be62e593057b1d1893447a0fe28e) · [上游项目](https://github.com/SigmaHQ/pySigma)

夜班习惯从三条关联告警里认出同一个终端，给外部值守组共享时删掉了终端字段，他们反而把三条都当成不同机器。请基于 pySigma 已匹配的关联结果做一个离线导出入口，调用方给定案件、已批准用途和可以对外关联的实体字段。允许的同一实体在同一用途里使用稳定代号，同一实体跨案件或跨用途生成独立代号，原始字段与可直接跨域匹配的标识留在内部。根据导出批次和授权版次恢复中断，已发出的部分重导时结果一致，切换版次后的新导出按新作用域处理。用合成事件测试同一终端出现在两条关联告警、隐藏字段刚好同值以及导出中断三种情况。外部拿到片段可以认出哪两条属于一台机器，同时无法用代号把两份不同用途的报告拼起来。

所选基线实测 0.361 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_conditions.py tests/test_processing_tracking.py tests/test_correlations.py
```

## 12. 审计规则在双维护方交接时的失联点

困难 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/d332f4888b168b2f6903ea2365ab23b1fcf26c64) · [上游项目](https://github.com/plyara/plyara)

规则库分成了两组维护，双方都在自己的排班表上留了人，但一条对外告警规则同时引用两组的私有规则。上次交接时检测仍在跑，申请紧急修订却找不到有权确认下级规则的人。请在 Plyara 的解析结果上加一份离线交接核对。输入每条规则的授权团队、可代理关系及时间段，经静态可解析的规则引用计算每个对外规则什么时候能获得全部必要核准。多个值班人可以合力覆盖彼此独立的下级规则，权限须对各自规则和时间都成立；未知引用留在未确认项。环合并为一个待共同负责的范围，班表边界采用左闭右开。举个两个团队交替下班的短表，加入一条仅对部分下级有效的代理。输出用一行就能给值班员说清最早何时可以接回审批，以及空窗究竟缺哪一条规则的责任人。

所选基线实测 0.474 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_core.py tests/test_utils.py tests/test_issues.py tests/test_command_line.py
```

## 13. 从验收方反查缺少哪些构建证明

地狱 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/f75249c7f8a65ab2662f7a4d508fdda20a52226e) · [上游项目](https://github.com/in-toto/in-toto)

验收队现在拿到一批 in-toto 记录，旧脚本逐个列缺件。三家供应商发回补件候选后，发现有些查一次就能给多个下游复核，有些只能在原来的交付物上查。请基于现有 layout、artifact rules 与已验证 link 材料做一个离线补验计划入口。已记录为验证失败的规则保留失败，待补材料按调用方给的可复用范围、独占用途和复核成本求最低成本的可行计划。每个候选明确可以证明的规则和实际输入、产物摘要，范围未明的候选暂不可消缺；同成本并列时取排序稳定的一份，同时记录并列。用正常的小布局和虚构摘要验证便宜的单件拼起来反而更贵、缺一份独占材料以及明确失败三种情况。计划中每个动作都要能回指它负责补的具体规则与交付件。

所选基线实测 0.335 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/models/test_metadata.py tests/test_param_substitution.py tests/test_rulelib.py
```

## 14. 设备退网时保住密码资产的双轨覆盖

地狱 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/4b61ef1ddf53dec82d00f646aeb75a226ec153f2) · [上游项目](https://github.com/CycloneDX/cyclonedx-python-lib)

旧设备退网时，新部件已经登记为“就绪”，但其中两个注册项其实挂在同一个故障域。一旦按计划撤掉旧设备，两个用途就同时没有备份了。请在 CycloneDX Python 库上做个离线验收入口，读 BOM 的密码资产、调用方给的已证实际用途和故障域，以及不超过八个启用和撤除动作。每步应用后检查每个用途指定的不同故障域下限，同时允许个别用途规定某个步骤之前必须见到新版资产。排他动作、先决动作和重新启用都要依输入声明核对，遇到能力证据不够时保留待证。给出原计划第一个不满足的步骤；如果保持同样动作能换出一个可行顺序，附带逐步理由。测试用只带注册信息的小 BOM 和虚构设备，报告要能指出看似两个备份为什么只算一个故障域。

所选基线实测 1.049 秒。

```sh
python -m pip install -e . pytest ddt
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_model_bom.py tests/test_output_json.py tests/test_deserialize_json.py
```

## 15. 限制可外发内容里的样式披露范围

地狱 · 漏洞利用与缓解 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/1396b01d6ba115506a4cce64f5dd8567fe5cf1be) · [上游项目](https://github.com/mozilla/bleach)

公开说明页上有正文、公开脚注，还有一段只留给复核的文字。发布服务会先过 Bleach，目前只能按 CSS 属性名放行，复核员无法知道一段看似合法的样式最后影响了哪个公开块。想在现有 CSS 清洗上加一个可选的发布策略，用调用方标记的元素块和固定的受支持属性子集来判断最终效果。要求能解释普通声明与简写的作用范围、同块内覆盖的先后，以及继承只在声明明确允许的块里生效。遇到超出受支持子集的样式效果要移去相应声明并留下关联位置，其余独立声明继续保留。测试只用合成的样式化公开文本、脚注和禁止带样式的占位块。请从最终清洗后的标记逐个对照三个块，脚注样式继续能用，占位块保持发布策略指定的效果。

所选基线实测 0.513 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_clean.py tests/test_linkify.py
```

## 16. 附件标记在富文本清洗后的审批绑定

困难 · 漏洞利用与缓解 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/e2bfc5bad05d8ff68faff1a9725bd4ec1e0e31e5) · [上游项目](https://github.com/feincms/html-sanitizer)

编辑器会在富文本里放附件占位符，审批端给每个占位符各发一个登记号。清洗有时会合并段落，发布侧却还按清洗前的位置填附件。我想在 html-sanitizer 加一个供后端使用的核对入口，调用方给出本次批准的登记号及所属内容块，先用已有清洗流程处理内容，再验证输出里存活的占位符是否仍属于获准块。块身份须由调用方提供的可信边界建立，正文属性只作为候选。碰到同一批准号对应两个可能位置、清洗后原位置不存在或归属发生变化时，只冻结涉事块的附件交付，报告原因并让其余块照常出结果。用离线的普通段落、行内标记和两个附件测试，验收时交换两块出现的次序，附件仍得挂在获批的那一块。

所选基线实测 0.220 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q html_sanitizer/tests.py
```

## 17. 防止安全读取入口串用证物来源

困难 · 模糊测试（Fuzzing） · 质量保障

[起始快照](https://github.com/bela1108/myspace/commit/75ecfa3d8c1c62be3167b40321c34e81c551c9a5) · [上游项目](https://github.com/tiran/defusedxml)

XML 证物送进接收器时会附一个显示文件名，真正获批的是提交时已经打开的只读句柄。想在 defusedxml 加一套短而固定的生成式回归，用内存来源注册表给 SAX 和 ElementTree 喂普通 XML。测试种子决定名称复用、合成读块计划，以及什么时候让同一个显示名称改指另一个内存文档；接收器的测试适配层仍应继续读原句柄。独立记录实际的读取来源与文档内容，验证报告里的来源标识只指向一个获批句柄，并分别核对提前关闭和下一份文档。测试不得使用实际文件系统重定向或外部服务。加入一个刻意按名称重新获取来源的内存替身，失败时给出种子和首次切换来源的读取序号。最后两份同名的正常报告应该各自对得上完整、独立的原始输入。

所选基线实测 0.122 秒。

```sh
python -m pip install -e .
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m unittest -q tests.TestDefusedElementTree tests.TestDefusedMinidom tests.TestDefusedMinidomWithParser tests.TestDefusedPulldom tests.TestDefusedSax tests.TestDefusedLxml tests.TestXmlRpc
```

## 18. 下线镜像目录后的批准链接追溯

困难 · 安全风控与治理策略 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/ba8a91affd0da0853d2dc44e01024d9a59e40816) · [上游项目](https://github.com/python-hyper/rfc3986)

档案站回收一个旧镜像，审阅员手里只有已经签过的页面地址和几份镜像迁移清单。想在 rfc3986 做一个离线核对入口，给原地址、目标地址、审核日期和已确认的前缀迁移记录，算原先的批准能否沿证词带到当前地址。URI 解析和正规化走库里的入口，前缀应按路径段而不是显示字符做比较，只有迁移记录声明的查询处理规则能改变查询。沿链要保留每一步的适用范围，碰到循环、时间断点或两个不同终点时分别留下证词。无相关迁移记录的分支标作未证实。测试用虚构域名和普通目录，摆出一条可传递批准的两跳链和一条分歧链。对后一条，我要拿到第一个需要补签的目录范围。

所选基线实测 0.375 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_parseresult.py tests/test_validators.py tests/test_normalizers.py tests/test_iri.py
```

## 19. 不同部门的隔离指令落实到同一制品

地狱 · 顺带涉及上下游链路 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/1d0a2120456dfc39fd07fbd21756e5898f014c29) · [上游项目](https://github.com/h2non/filetype.py)

同一段文件内容在两个部门各落了一份，交接台希望用一次复核把两条隔离任务一起关掉。实际一条是内容审核，另一条还要复核制品怎么封装。请基于 filetype.py 做个后端调拨判断入口，用固定文件的类型匹配结果和独立接收回执，逐项核对内容级审核、载体级审核和两类回执的负责方。类型标签只供选择必需审核项，载体重新打包后即使内容摘要相同仍得重新认领该项；内容许可可以在调用方明确允许的范围内复用。一个部门从两个系统转交的同一回执只算一次。用普通归档文件的内存样本或类型匹配替身演示一种可合法复用和一种需要补载体证明的情况。调拨结果要能回答具体缺内容审批，还是缺对这份实际封装件的同意。

所选基线实测 0.169 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_match.py tests/test_utils.py tests/test_types.py tests/test_filetype.py tests/test_helpers.py
```

## 20. 合成 C 代码的清理责任静态核对

地狱 · 漏洞利用与缓解 · 功能开发

[起始快照](https://github.com/bela1108/myspace/commit/cb1f9fdd99d30e69fc0f407013861be2b32df369) · [上游项目](https://github.com/eliben/pycparser)

安全评审想查一批生成的 C 辅助函数，比较头疼的是局部暂存缓冲区在某些提前返回时忘了清掉。请在 pycparser 上做一个只针对测试中显式登记的缓冲区和清除函数的静态核对器，使用现有 C AST，不编译输入。覆盖函数内的有限条件分支、同一函数的公共清理标签、局部变量遮蔽和通过直接别名访问。只有能确定清除操作关联到同一个暂存区才确认已清理，库外调用或无法处理的流转返回待核实。每个可达退出点分别附上解析位置及决定路径，已有解析 API 继续可用。测试代码只用占位缓冲区、固定函数名和普通控制流。放一个早退、一个跳到清理标签和一个清除了同名局部变量的例子，报告里能逐条对上哪一次退出还欠清理。

所选基线实测 0.370 秒。

```sh
python -m pip install -e . pytest
PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 PYTHONPATH=src:python:. python -m pytest -o addopts= -p no:cacheprovider -q tests/test_c_lexer.py tests/test_c_parser.py tests/test_c_ast.py
```

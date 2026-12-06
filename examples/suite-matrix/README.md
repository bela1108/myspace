# 套件矩阵裁决示例：互斥 extras 与单点豁免

这个目录是一个可离线运行的完整场景，对应任务描述中的事故模型：

- 软件 atlas-mesh 提供两套互斥的 Python extras：accel（GPU 数据面）与
  lite（CPU 控制面），二者在 suite-matrix.toml 的同一个
  exclusive_groups 中声明为互斥组合。
- 同一个物理包 edge-mesh==1.8.0 同时出现在两套环境里，但用途独立：
  在 accel 组合中承担 gpu-dataplane（GPU 张量帧转发），在 lite
  组合中承担 cpu-control-plane（CPU 邻居通告路由）。
- 同一条漏洞记录 ADV-ATLAS-2026-007（别名 CVE-2026-51824，影响
  edge-mesh >=1.0,<1.9）被放入两个互斥环境的离线顾问库
  advisories.json，因此两套组合都会产生发现。
- 风险豁免 waiver-accel.toml 只签批了 atlas-mesh:accel 这一个组合
  （scope 精确指向 suite_id，并列出漏洞 ID 与别名）。

事故根因是：综合发布人把两份并列报告合并阅读，误以为同一张豁免覆盖了两套
出货组合。本示例用 pip_audit._suite 在 pip-audit 的三个阶段之间保留可
复核的套件边界，并按组合分别裁决。

## 三个阶段的边界

1. 目录依赖：pyproject.toml 的 project.optional-dependencies 声明
   accel/lite 及其需求；加载器会校验矩阵所选 extra 确实在目录中声明，
   并把需求串写入报告的 boundary.directory_dependency。
2. 环境解析：environments/accel.toml 与 environments/lite.toml 是每个
   组合各自的已解析环境清单（包版本 + 构建环境描述）。accel 的构建环境
   可识别（CPython 3.12.13 / linux-x86_64）；lite 来自集群交接清单，
   implementation/python/platform 均无法识别，会被标记为 unrecognized
   并列出原因。
3. 签批输出：waiver-accel.toml 是签批文件；裁决结果同时输出完整报告
   （report.json / report.md）与紧凑签批记录 signoff.json，逐条给出
   每个组合的决定。

## 运行

在仓库根目录执行（仓库自带虚拟环境已安装 pip-audit 依赖）：

    ./.venv/bin/pip-audit-suite --matrix examples/suite-matrix/suite-matrix.toml --advisories examples/suite-matrix/advisories.json --waiver examples/suite-matrix/waiver-accel.toml --format markdown --output examples/suite-matrix/report.md --approval-output examples/suite-matrix/signoff.json

也可以用模块方式运行：

    ./.venv/bin/python -m pip_audit._suite_cli --matrix examples/suite-matrix/suite-matrix.toml --advisories examples/suite-matrix/advisories.json --waiver examples/suite-matrix/waiver-accel.toml

退出码约定：所有组合放行返回 0；任一组合被阻断返回 1；清单/签批文件
本身有误返回 2。本场景的预期退出码是 1。

不加 --waiver 时两套组合都会把同一漏洞判为 open；加
--allow-unrecognized-environment 时，无法识别的构建环境仍会在报告中
呈现，但不再单独阻断（漏洞仍会阻断）。

## 预期结果（已由 test/test_suite.py 固化）

- 命令退出码为 1，gate.status 为 fail。
- gate.approved_suite_ids 仅含 atlas-mesh:accel；gate.blocked_suite_ids
  仅含 atlas-mesh:lite。
- accel 组合里 edge-mesh 的发现 disposition 为 waived，waiver_id 为
  WAIVER-ATLAS-2026-007，decision 为 pass，release_eligible 为 true。
- lite 组合里同一条漏洞 disposition 为 open；同时存在
  unrecognized build environment 阻断；decision 为 fail。
- vulnerability_summary 只有一条合并漏洞 ADV-ATLAS-2026-007（别名
  CVE-2026-51824），description 是跨套件归并后的说明；其 eligibility
  映射中 accel 为 waived:WAIVER-ATLAS-2026-007，lite 为 open。
  这体现了“汇总可归并漏洞说明，但不得归并放行资格”。
- signoff.json 的 combinations 逐组合给出 release_eligible 以及
  waived/open 的漏洞 ID，发布人应以此为准，而不是把并列报告拼成一张
  总放行单。

重新生成随附的参考产物：

    ./.venv/bin/pip-audit-suite --matrix examples/suite-matrix/suite-matrix.toml --advisories examples/suite-matrix/advisories.json --waiver examples/suite-matrix/waiver-accel.toml --format json --output examples/suite-matrix/report.json --approval-output examples/suite-matrix/signoff.json
    ./.venv/bin/pip-audit-suite --matrix examples/suite-matrix/suite-matrix.toml --advisories examples/suite-matrix/advisories.json --waiver examples/suite-matrix/waiver-accel.toml --format markdown --output examples/suite-matrix/report.md

## 程序化使用

    from pip_audit._suite import (
        load_matrix,
        load_waiver,
        OfflineAdvisoryService,
        SuiteMatrixAdjudicator,
        render_json,
    )

    matrix = load_matrix("examples/suite-matrix/suite-matrix.toml")
    waiver = load_waiver("examples/suite-matrix/waiver-accel.toml")
    service = OfflineAdvisoryService.from_file("examples/suite-matrix/advisories.json")
    report = SuiteMatrixAdjudicator(service).adjudicate(matrix, waiver)
    print(report.gate.status, report.gate.approved_suite_ids, report.gate.blocked_suite_ids)
    print(render_json(report))

## 与 pip-audit 解析链路的关系

本示例的环境清单是离线、可复核的已解析产物，形状对应 pip 的 dry-run
report 与 pip-audit VirtualEnv 的解析结果。目录阶段直接复用
pip_audit 读取 pyproject extras 的约定；裁决阶段复用 pip_audit 的
Auditor 与 VulnerabilityService 接口（OfflineAdvisoryService 是其
离线实现），因此别名归并、漏洞数据结构与既有 pip-audit 完全一致。
需要在线解析某个组合时，可复用 pip_audit._virtual_env.VirtualEnv 或
pip_audit._dependency_source.PyProjectSource 的解析链路，把每个组合
选中的 extras 解析为包列表，再写入同样的 environment manifest；
裁决层只依赖 SuiteSpec.packages 与 BuildEnvironment，不关心解析来源。

## 测试

    ./.venv/bin/python -m pytest test/test_suite.py -q --confcutdir=test

测试全部离线，覆盖：两套互斥组合的分别裁决、同一物理包的独立用途、
同一漏洞记录双环境命中、豁免只覆盖指定组合（suite_id 与 combination
两种定位）、过期豁免、未知 scope 报错、无法识别构建环境的呈现与阻断
开关、跨套件描述归并而资格不归并、CLI 退出码与 JSON/Markdown 产物。

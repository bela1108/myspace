# YAML 防护配置签审往返检查报告

- 工单编号：`DS20261202-MYSPACE-PY130-049`
- 检查主题：YAML 防护配置已审批语义签审往返检查
- 选定目标 loader：`yaml.SafeLoader`
- 选定 dump 链路：`yaml.SafeDumper`（PyYAML 默认参数，未改普通 dump 风格）
- 检查方式：resolver 隐式规则 + representer 标签 + emitter 样式决策三层留证，dump 前对象与目标 loader 读回对象逐路径比较

## 一、签审结论

- 样本 A（裸写 `on`）：**不通过**。最短业务路径 `guard.feature_toggle` 的类型由 `str`（'on'） 变为 `bool`（True），命中 **DELIV-RULE-YAML-01 字符串令牌不得被 YAML 1.1 隐式布尔解析改写**。
- 样本 B（引号 `'on'`）：**通过**。`guard.feature_toggle` 读回为 `str`（`'on'`），与已审批字符串语义一致。
- 默认生产链路 `safe→safe`：**通过**；本基线 SafeDumper 对歧义字符串按 resolver implicit 结果自动加单引号，默认 dump 文本见运行 3。
- 解析规则不对齐演练（`empty-resolver` Dumper：SafeRepresenter + 空隐式表 → `safe` Loader）：**复现同一 str→bool 漂移**，证明风险来自 resolver 规则选择而非检查器改写。
- YAML 1.2 对照 loader：同一份样本 A 在 `yaml12` profile 下为**通过**（裸 `on` 不再命中布尔词，读回 `str`）；工单选定的交付闸口是 `safe`（YAML 1.1 表），因此样本 A 仍按 `DELIV-RULE-YAML-01` 驳回——规则选择决定判定结果。

### 工单显示用最短业务路径与类型

| 运行 | 最短业务路径 | 类型变化 | 交付规则 | 差异类别 |
| --- | --- | --- | --- | --- |
| 样本 A | `guard.feature_toggle` | str → bool | DELIV-RULE-YAML-01 | type-change |
| 跨 profile 演练 | `guard.feature_toggle` | str → bool | DELIV-RULE-YAML-01 | type-change |
| 标签演练 | `guard.feature_toggle` | 异常：ConstructorError | DELIV-RULE-YAML-03 | load-error |
| 复合键(safe) | `[('route', 'v1')]` | 异常：ConstructorError | DELIV-RULE-YAML-04 | load-error |
| 复合键(safe) | `[('route', 'v1')]` | tuple → list(unhashable) | DELIV-RULE-YAML-04 | composite-key |

## 二、两份肉眼很像的 YAML 交选定 loader 实测

两份文件仅差一对引号，业务结构完全相同；选定 loader 为 `yaml.SafeLoader`。

**样本 A：`examples/yaml_signoff/guard-toggle-plain.yaml`**

```yaml
# 交付候选 A：guard-config 的裸标量写法
# 与候选 B 肉眼几乎一致，唯一实质差异是 feature_toggle 缺少引号。
# 交选定的 yaml.SafeLoader（YAML 1.1 隐式 resolver）后，on 被解析为布尔 true。
guard:
  policy_name: default-guard
  feature_toggle: on
  mode: strict
  max_rules: 128
  regions:
    - cn-east-1
    - cn-north-1
```

**样本 B：`examples/yaml_signoff/guard-toggle-quoted.yaml`**

```yaml
# 交付候选 B：guard-config 的引号标量写法
# 与候选 A 肉眼几乎一致；feature_toggle: 'on' 显式保留已审批的字符串语义。
# 交选定的 yaml.SafeLoader 后，读回仍是字符串 'on'。
guard:
  policy_name: default-guard
  feature_toggle: 'on'
  mode: strict
  max_rules: 128
  regions:
    - cn-east-1
    - cn-north-1
```

| 样本 | 原始标量 | 解析标签 | 标量样式 | 读回类型 | 读回对象摘要 | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| 样本 A | on | !!bool | plain | bool | {'guard': {'policy_name': 'default-guard', 'feature_toggle': True, 'mode': 'strict', 'max_rules': 128, 'regions': ['cn-… | 语义漂移 |
| 样本 B | on | !!str | single-quoted | str | {'guard': {'policy_name': 'default-guard', 'feature_toggle': 'on', 'mode': 'strict', 'max_rules': 128, 'regions': ['cn-… | 与已审批一致 |

## 三、字符串变布尔涉及的交付规则（具体解释）

**规则编号：`DELIV-RULE-YAML-01` — 字符串令牌不得被 YAML 1.1 隐式布尔解析改写**

已审批的字符串标量（取值 on/off/yes/no/true/false 及其大小写变体）若以裸标量交付，目标 loader 的 Resolver 会按 YAML 1.1 隐式布尔规则将其解析为 tag:yaml.org,2002:bool，SafeConstructor 再构造为 Python bool；于是 dump 前对象中的 str 语义在读回对象中变成 bool。

完整触发链（本仓库源码锚点）：

1. `lib/yaml/resolver.py:170` 为 `tag:yaml.org,2002:bool` 注册 YAML 1.1 正则，候选词显式包含 `on|On|ON`，首字符桶为 `list('yYnNtTfFoO')`，所以 `on` 进入 `'o'` 桶。
2. `lib/yaml/resolver.py:143` `BaseResolver.resolve` 取 `value[0]` 桶并按注册顺序用 `regexp.match(value)`，`on` 命中布尔正则，返回 `!!bool` 标签。
3. `lib/yaml/constructor.py:438` 把 `!!bool` 绑定到 `SafeConstructor.construct_yaml_bool`；`lib/yaml/constructor.py:227` 的 `bool_values['on'] = True`，于是读回 Python `bool(True)`。
4. 引号样本 B 的标量样式为 `single-quoted`，parser 不按隐式规则解析标签，composer 得到 `!!str`，读回仍是字符串 `'on'`。

选定 SafeLoader 对裸标量 `on` 的实跑解析轨迹：

| 候选标签 | 正则 | 匹配 |
| --- | --- | --- |
| !!bool | ^(?:yes\|Yes\|YES\|no\|No\|NO \|true\|True\|TRUE\|false\|False\|FALSE \|on\|On\|ON\|off\|Off\|OFF)$ | ✅ 命中 |

- 首字符桶：`o`；首个命中标签：`!!bool`；命中正则：`^(?:yes|Yes|YES|no|No|NO |true|True|TRUE|false|False|FALSE |on|On|ON|off|Off|OFF)$`

交付规则处置要求：交付 YAML 中对该类令牌使用引号（'on' / "on"）或显式 !!str 标签；签审时以目标 loader 实际读回类型为准，禁止仅凭肉眼一致放行。

## 四、可选链路往返矩阵（resolver/representer/emitter 留证）

| # | 场景 | Dumper → Loader | 状态 | 差异数 | 命中规则 |
| --- | --- | --- | --- | --- | --- |
| 运行 1 | 裸标量 on 交 safe 读回 | — → safe | 驳回 | 1 | DELIV-RULE-YAML-01 |
| 运行 2 | 引号标量 'on' 交 safe 读回 | — → safe | 通过 | 0 | — |
| 运行 3 | 已审批对象默认签审链路 safe Dumper → safe Loader | safe → safe | 通过 | 0 | — |
| 运行 4 | 解析规则不对齐演练 empty-resolver Dumper（SafeRepresenter + 空隐式表）→ safe Loader | empty-resolver → safe | 驳回 | 1 | DELIV-RULE-YAML-01 |
| 运行 5 | 自定义标签 !guard/token 在 safe Loader 下 | — → safe | 驳回 | 1 | DELIV-RULE-YAML-03 |
| 运行 6 | tuple 键经 safe Dumper → safe Loader | safe → safe | 驳回 | 2 | DELIV-RULE-YAML-04 |
| 运行 7 | tuple 键经 unsafe Dumper → Loader（!!python/tuple） | unsafe → unsafe | 通过 | 0 | — |
| 运行 8 | 样本 A 交 yaml12 Loader（YAML 1.2 布尔规则不含 on/off） | — → yaml12 | 通过 | 0 | — |

### 运行 1：样本 A guard-toggle-plain.yaml：裸标量 on 交 safe 读回

状态：**驳回**；loader=`safe`

| 业务路径 | 位置 | 类型(dump前→读回) | 交付规则 | 说明 |
| --- | --- | --- | --- | --- |
| `guard.feature_toggle` | value | str → bool | 字符串令牌不得被 YAML 1.1 隐式布尔解析改写 | 标量类型漂移：dump 前 str 'on' → 目标 loader 读回 bool True |

### 运行 2：样本 B guard-toggle-quoted.yaml：引号标量 'on' 交 safe 读回

状态：**通过**；loader=`safe`

### 运行 3：已审批对象默认签审链路 safe Dumper → safe Loader

状态：**通过**；loader=`safe`；dumper=`safe`

实际 dump 文本（默认风格，未干预）：

```yaml
guard:
  feature_toggle: 'on'
  max_rules: 128
  mode: strict
  policy_name: default-guard
  regions:
  - cn-east-1
  - cn-north-1
```

emitter 样式决策（与 resolver implicit 联动）：

| 标量 | 位置 | representer 标签 | implicit 标志 | 请求样式 | 最终样式 |
| --- | --- | --- | --- | --- | --- |
| on | value | !!str | [False, True] | 默认 | single-quoted |

### 运行 4：解析规则不对齐演练 empty-resolver Dumper（SafeRepresenter + 空隐式表）→ safe Loader

状态：**驳回**；loader=`safe`；dumper=`empty-resolver`

实际 dump 文本（默认风格，未干预）：

```yaml
guard:
  feature_toggle: on
  max_rules: !!int '128'
  mode: strict
  policy_name: default-guard
  regions:
  - cn-east-1
  - cn-north-1
```

emitter 样式决策（与 resolver implicit 联动）：

| 标量 | 位置 | representer 标签 | implicit 标志 | 请求样式 | 最终样式 |
| --- | --- | --- | --- | --- | --- |
| on | value | !!str | [True, True] | 默认 | plain |

| 业务路径 | 位置 | 类型(dump前→读回) | 交付规则 | 说明 |
| --- | --- | --- | --- | --- |
| `guard.feature_toggle` | value | str → bool | 字符串令牌不得被 YAML 1.1 隐式布尔解析改写 | 标量类型漂移：dump 前 str 'on' → 目标 loader 读回 bool True |

### 运行 5：标签差异演练：自定义标签 !guard/token 在 safe Loader 下

状态：**驳回**；loader=`safe`

| 业务路径 | 位置 | 类型(dump前→读回) | 交付规则 | 说明 |
| --- | --- | --- | --- | --- |
| `guard.feature_toggle` | value | — → — | 显式/自定义标签必须有目标 loader 构造器白名单 | ConstructorError: could not determine a constructor for the tag '!guard/token' |

异常留痕：

```text
stage: load
type: ConstructorError
message: could not determine a constructor for the tag '!guard/token'
mark: line 2, column 19

File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 143, in construct_mapping
    value = self.construct_object(value_node, deep=deep)
            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 100, in construct_object
    data = constructor(self, node)
           ^^^^^^^^^^^^^^^^^^^^^^^
  File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 430, in construct_undefined
    raise ConstructorError(None, None,
yaml.constructor.ConstructorError: could not determine a constructor for the tag '!guard/token'
  in "<file>", line 2, column 19
```

### 运行 6：复合键演练：tuple 键经 safe Dumper → safe Loader

状态：**驳回**；loader=`safe`；dumper=`safe`

实际 dump 文本（默认风格，未干预）：

```yaml
? - route
  - v1
: deny
```

| 业务路径 | 位置 | 类型(dump前→读回) | 交付规则 | 说明 |
| --- | --- | --- | --- | --- |
| `[('route', 'v1')]` | value | — → — | 复合键（tuple/序列/映射键）往返不等价或不可哈希 | ConstructorError: found unhashable key |
| `[('route', 'v1')]` | key | tuple → list(unhashable) | 复合键（tuple/序列/映射键）往返不等价或不可哈希 | 复合键在该可选链路中无法等价往返：元组/序列键经 SafeRepresenter 输出为 !!seq 复杂键，目标安全 loader 构造出不可哈希的 list 键（或键类型漂移）。 |

异常留痕：

```text
stage: load
type: ConstructorError
message: found unhashable key
mark: line 1, column 3

File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 416, in construct_yaml_map
    value = self.construct_mapping(node)
            ^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 221, in construct_mapping
    return super().construct_mapping(node, deep=deep)
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/Users/bill/领域专项项目/state/myspace-queue-20261203.Y1Q3JRnR/workspaces/ds20261202-myspace-py130-049/lib/yaml/constructor.py", line 141, in construct_mapping
    raise ConstructorError("while constructing a mapping", node.start_mark,
yaml.constructor.ConstructorError: while constructing a mapping
  in "<file>", line 1, column 1
found unhashable key
  in "<file>", line 1, column 3
```

### 运行 7：复合键对照：tuple 键经 unsafe Dumper → Loader（!!python/tuple）

状态：**通过**；loader=`unsafe`；dumper=`unsafe`

实际 dump 文本（默认风格，未干预）：

```yaml
? !!python/tuple
- route
- v1
: deny
```

### 运行 8：对照链路：样本 A 交 yaml12 Loader（YAML 1.2 布尔规则不含 on/off）

状态：**通过**；loader=`yaml12`

## 五、标量解析族实测（选定 SafeLoader，裸标量）

| 裸标量 | 解析标签 | 样式 | 读回 Python 类型 | 读回值 | 命中规则标签 |
| --- | --- | --- | --- | --- | --- |
| on | !!bool | plain | bool | True | !!bool |
| off | !!bool | plain | bool | False | !!bool |
| yes | !!bool | plain | bool | True | !!bool |
| no | !!bool | plain | bool | False | !!bool |
| true | !!bool | plain | bool | True | !!bool |
| false | !!bool | plain | bool | False | !!bool |
| ON | !!bool | plain | bool | True | !!bool |
| Yes | !!bool | plain | bool | True | !!bool |
| 123 | !!int | plain | int | 123 | !!int |
| 012 | !!int | plain | int | 10 | !!int |
| 1.5 | !!float | plain | float | 1.5 | !!float |
| 2026-12-03 | !!timestamp | plain | date | datetime.date(2026, 12, 3) | !!timestamp |
| ~ | !!null | plain | NoneType | None | !!null |
| null | !!null | plain | NoneType | None | !!null |

## 六、交付规则目录

- `DELIV-RULE-YAML-01`（blocker）**字符串令牌不得被 YAML 1.1 隐式布尔解析改写**
  - 规则要点：已审批的字符串标量（取值 on/off/yes/no/true/false 及其大小写变体）若以裸标量交付，目标 loader 的 Resolver 会按 YAML 1.1 隐式布尔规则将其解析为 tag:yaml.org,2002:bool，SafeConstructor 再构造为 Python bool；于是 dump 前对象中的 str 语义在读回对象中变成 bool。
  - 源码锚点：`lib/yaml/resolver.py:170` Resolver.add_implicit_resolver(bool); `lib/yaml/resolver.py:143` BaseResolver.resolve; `lib/yaml/constructor.py:227` SafeConstructor.bool_values; `lib/yaml/constructor.py:236` SafeConstructor.construct_yaml_bool; `lib/yaml/constructor.py:438` SafeConstructor.add_constructor(!!bool)
- `DELIV-RULE-YAML-02`（blocker）**同族标量隐式解析（整数/浮点/空值/时间戳/合并键）**
  - 规则要点：数字形态、~ / null、日期时间以及 '<<' 合并键同样命中 PyYAML 的 YAML 1.1 隐式 resolver 表，裸写的字符串可能分别变成 int/float/None/datetime 或触发 merge 展开。
  - 源码锚点：`lib/yaml/resolver.py:177` float implicit resolver; `lib/yaml/resolver.py:186` int implicit resolver; `lib/yaml/resolver.py:200` null implicit resolver; `lib/yaml/resolver.py:207` timestamp implicit resolver; `lib/yaml/resolver.py:195` merge implicit resolver
- `DELIV-RULE-YAML-03`（blocker）**显式/自定义标签必须有目标 loader 构造器白名单**
  - 规则要点：显式标签（含 !guard/... 等自定义标签与 !!python/... 标签）在目标 loader 中找不到已注册构造器时，构造阶段抛出 ConstructorError（could not determine a constructor for the tag）；标签差异必须作为真实差异保留，不能静默退化为字符串。
  - 源码锚点：`lib/yaml/constructor.py:429` SafeConstructor.construct_undefined; `lib/yaml/constructor.py:79` BaseConstructor.construct_object
- `DELIV-RULE-YAML-04`（blocker）**复合键（tuple/序列/映射键）往返不等价或不可哈希**
  - 规则要点：SafeRepresenter 把 tuple 按普通 !!seq 输出（representer.py:254），复杂键以 YAML 复杂键语法 emitted；SafeLoader 把序列键构造为 list，BaseConstructor.construct_mapping 检测到不可哈希键即抛 ConstructorError: found unhashable key。即使不报错，tuple 键也会漂移为 list 键，业务路径不再等价。
  - 源码锚点：`lib/yaml/constructor.py:140` BaseConstructor.construct_mapping; `lib/yaml/representer.py:254` SafeRepresenter tuple registration; `lib/yaml/representer.py:285` Representer.represent_tuple; `lib/yaml/emitter.py:494` Emitter.choose_scalar_style
- `DELIV-RULE-YAML-05`（blocker）**无法往返时必须保留异常原因与位置**
  - 规则要点：dump 或 load 阶段抛出的任何异常都不得被检查器吞掉；需记录阶段、异常类型、消息、YAML 标记行列与必要的回溯尾部，作为工单驳回依据。
  - 源码锚点：`lib/yaml/error.py:1` YAMLError / MarkedYAMLError
- `DELIV-RULE-YAML-06`（warning）**Dumper 与目标 Loader 的解析规则必须按签审选择对齐**
  - 规则要点：Serializer 用 Dumper 自身的 Resolver 计算 ScalarEvent.implicit（serializer.py:86-90），Emitter 据此决定能否裸写（emitter.py:499-512）；因此 dumper 的隐式解析表与目标 loader 的解析表若不同（如 BaseDumper 空表 vs SafeLoader YAML 1.1 表），同一份对象会产出裸标量并在目标侧改型。
  - 源码锚点：`lib/yaml/serializer.py:86` Serializer.serialize_node; `lib/yaml/emitter.py:499` Emitter.choose_scalar_style; `lib/yaml/resolver.py:12` BaseResolver.yaml_implicit_resolvers
- `DELIV-RULE-YAML-07`（info）**检查器不改普通 dump 风格（库默认引用行为留档）**
  - 规则要点：本检查器始终以 PyYAML 默认参数调用 dump，不强制 default_style、不注入引号 representer、不修改 emitter；在当前 7.0.0.dev0 基线中，SafeDumper 经 implicit 检测会对 'on'/'yes'/'123' 等歧义字符串选择单引号输出，这是 PyYAML 自身行为而非检查器改写。
  - 源码锚点：`lib/yaml/representer.py:147` SafeRepresenter.represent_str; `lib/yaml/serializer.py:86` implicit flags drive quoting

## 七、复现命令

```bash
python -m yaml_signoff ticket --fixtures-dir examples/yaml_signoff --loader safe --dumper safe --out-json examples/yaml_signoff/roundtrip_report.json --out-md examples/yaml_signoff/SIGNOFF_REPORT.md
```
```bash
python -m yaml_signoff pair examples/yaml_signoff/guard-toggle-plain.yaml examples/yaml_signoff/guard-toggle-quoted.yaml --loader safe --approved examples/yaml_signoff/approved-guard-config.yaml
```
```bash
python -m yaml_signoff check examples/yaml_signoff/approved-guard-config.yaml --dumper safe --loader safe
```

## 八、签审处置建议

1. 工单交付采用样本 B 的引号写法（或对业务字符串显式 `!!str`），禁止把 `on/off/yes/no/true/false` 等令牌以裸标量交付给 SafeLoader。
2. 将 `python -m yaml_signoff ticket --gate` 纳入发布工单签审卡点：任一 blocker 差异（类型漂移、未知标签、复合键不可往返、异常）不得放行。
3. 生产链路固定 `SafeDumper→SafeLoader`；若部署侧 resolver 规则可能变更（YAML 1.1/1.2、自定义隐式表、libyaml），必须重跑 profile 矩阵并留档。
4. 自定义标签随工单提供目标 loader 构造器；复合业务键改用标量字符串键或显式 `!!python/tuple` 受信链路。

> 检查器是只读附加工具，未修改 lib/yaml 中 resolver/representer/emitter 的任何默认行为，也未强制引号或其他 dump 风格。
> 运行环境 PyYAML 7.0.0.dev0，libyaml C 扩展=False；当前报告由纯 Python 链路生成。
> 所有结论均来自同一次实跑的 dump 文本、节点标签/样式与读回对象。

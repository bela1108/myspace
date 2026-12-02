"""Delivery-rule catalog for the release-ticket sign-off.

Each rule ties a observed round-trip difference to the exact PyYAML
mechanism (resolver table, constructor, representer or emitter) that
produces it.  The rule ids are the stable identifiers shown on the ticket.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SourceAnchor:
    file: str
    line: int
    symbol: str = ""
    excerpt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"file": self.file, "line": self.line,
                "symbol": self.symbol, "excerpt": self.excerpt}


@dataclass(frozen=True)
class DeliveryRule:
    rule_id: str
    title: str
    category: str
    severity: str
    statement: str
    guidance: str
    anchors: tuple[SourceAnchor, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "statement": self.statement,
            "guidance": self.guidance,
            "anchors": [a.to_dict() for a in self.anchors],
        }


RULE_BOOL_STRING = DeliveryRule(
    rule_id="DELIV-RULE-YAML-01",
    title="字符串令牌不得被 YAML 1.1 隐式布尔解析改写",
    category="scalar-string",
    severity="blocker",
    statement=(
        "已审批的字符串标量（取值 on/off/yes/no/true/false 及其大小写变体）"
        "若以裸标量交付，目标 loader 的 Resolver 会按 YAML 1.1 隐式布尔规则"
        "将其解析为 tag:yaml.org,2002:bool，SafeConstructor 再构造为 Python bool；"
        "于是 dump 前对象中的 str 语义在读回对象中变成 bool。"
    ),
    guidance=(
        "交付 YAML 中对该类令牌使用引号（'on' / \"on\"）或显式 !!str 标签；"
        "签审时以目标 loader 实际读回类型为准，禁止仅凭肉眼一致放行。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/resolver.py", 170, "Resolver.add_implicit_resolver(bool)",
                     "'tag:yaml.org,2002:bool', re.compile(r'''^(?:yes|Yes|YES|no|No|NO"
                     " |true|True|TRUE|false|False|FALSE |on|On|ON|off|Off|OFF)$''', re.X),"
                     " list('yYnNtTfFoO')"),
        SourceAnchor("lib/yaml/resolver.py", 143, "BaseResolver.resolve",
                     "for tag, regexp in resolvers + wildcard_resolvers:"
                     " if regexp.match(value): return tag"),
        SourceAnchor("lib/yaml/constructor.py", 227, "SafeConstructor.bool_values",
                     "bool_values = {'yes': True, 'no': False, 'true': True,"
                     " 'false': False, 'on': True, 'off': False}"),
        SourceAnchor("lib/yaml/constructor.py", 236, "SafeConstructor.construct_yaml_bool",
                     "value = self.construct_scalar(node);"
                     " return self.bool_values[value.lower()]"),
        SourceAnchor("lib/yaml/constructor.py", 438, "SafeConstructor.add_constructor(!!bool)",
                     "SafeConstructor.add_constructor('tag:yaml.org,2002:bool',"
                     " SafeConstructor.construct_yaml_bool)"),
    ),
)

RULE_SCALAR_FAMILY = DeliveryRule(
    rule_id="DELIV-RULE-YAML-02",
    title="同族标量隐式解析（整数/浮点/空值/时间戳/合并键）",
    category="scalar-family",
    severity="blocker",
    statement=(
        "数字形态、~ / null、日期时间以及 '<<' 合并键同样命中 PyYAML 的 YAML 1.1"
        " 隐式 resolver 表，裸写的字符串可能分别变成 int/float/None/datetime 或"
        "触发 merge 展开。"
    ),
    guidance=(
        "凡业务类型为字符串的形似标量，统一加引号或 !!str；"
        "用本检查的 scalar_table 逐令牌核对目标 loader 读回类型。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/resolver.py", 177, "float implicit resolver", "..."),
        SourceAnchor("lib/yaml/resolver.py", 186, "int implicit resolver", "..."),
        SourceAnchor("lib/yaml/resolver.py", 200, "null implicit resolver", "..."),
        SourceAnchor("lib/yaml/resolver.py", 207, "timestamp implicit resolver", "..."),
        SourceAnchor("lib/yaml/resolver.py", 195, "merge implicit resolver", "..."),
    ),
)

RULE_EXPLICIT_TAG = DeliveryRule(
    rule_id="DELIV-RULE-YAML-03",
    title="显式/自定义标签必须有目标 loader 构造器白名单",
    category="tag",
    severity="blocker",
    statement=(
        "显式标签（含 !guard/... 等自定义标签与 !!python/... 标签）在目标 loader"
        " 中找不到已注册构造器时，构造阶段抛出 ConstructorError"
        "（could not determine a constructor for the tag）；标签差异必须作为真实"
        "差异保留，不能静默退化为字符串。"
    ),
    guidance=(
        "工单交付的标签集合必须与选定 loader 的构造器注册表对齐；"
        "安全链路优先使用标准 !!str/!!bool 等标签，自定义标签需随工单提供构造器。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/constructor.py", 429, "SafeConstructor.construct_undefined",
                     "raise ConstructorError(None, None,"
                     " 'could not determine a constructor for the tag %r' % node.tag,"
                     " node.start_mark)"),
        SourceAnchor("lib/yaml/constructor.py", 79, "BaseConstructor.construct_object",
                     "tag 分派：yaml_constructors -> yaml_multi_constructors"
                     " -> 节点类型默认构造"),
    ),
)

RULE_COMPOSITE_KEY = DeliveryRule(
    rule_id="DELIV-RULE-YAML-04",
    title="复合键（tuple/序列/映射键）往返不等价或不可哈希",
    category="composite-key",
    severity="blocker",
    statement=(
        "SafeRepresenter 把 tuple 按普通 !!seq 输出（representer.py:254），"
        "复杂键以 YAML 复杂键语法 emitted；SafeLoader 把序列键构造为 list，"
        "BaseConstructor.construct_mapping 检测到不可哈希键即抛"
        " ConstructorError: found unhashable key。即使不报错，tuple 键也会"
        "漂移为 list 键，业务路径不再等价。"
    ),
    guidance=(
        "防护配置的业务键使用标量字符串；确需复合键时改用带 !!python/tuple"
        " 的受信 Dumper/Loader 链路，或把复合键编码为字符串/单字段映射。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/constructor.py", 140, "BaseConstructor.construct_mapping",
                     "if not isinstance(key, collections.abc.Hashable):"
                     " raise ConstructorError(..., 'found unhashable key', ...)"),
        SourceAnchor("lib/yaml/representer.py", 254, "SafeRepresenter tuple registration",
                     "SafeRepresenter.add_representer(tuple,"
                     " SafeRepresenter.represent_list)  # 输出 !!seq"),
        SourceAnchor("lib/yaml/representer.py", 285, "Representer.represent_tuple",
                     "return self.represent_sequence('tag:yaml.org,2002:python/tuple', data)"),
        SourceAnchor("lib/yaml/emitter.py", 494, "Emitter.choose_scalar_style",
                     "复杂键/标量样式选择与 implicit 标志共同决定裸写或引号"),
    ),
)

RULE_EXCEPTION_TRACE = DeliveryRule(
    rule_id="DELIV-RULE-YAML-05",
    title="无法往返时必须保留异常原因与位置",
    category="pipeline-exception",
    severity="blocker",
    statement=(
        "dump 或 load 阶段抛出的任何异常都不得被检查器吞掉；需记录阶段、"
        "异常类型、消息、YAML 标记行列与必要的回溯尾部，作为工单驳回依据。"
    ),
    guidance=(
        "检查结果以 error  finding 保留原始异常；工单报告引用异常类型与首条消息，"
        "修复后重跑同一可选链路直至 approved。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/error.py", 1, "YAMLError / MarkedYAMLError",
                     "所有 PyYAML 错误携带 context/problem 与 mark"),
    ),
)

RULE_PROFILE_ALIGNMENT = DeliveryRule(
    rule_id="DELIV-RULE-YAML-06",
    title="Dumper 与目标 Loader 的解析规则必须按签审选择对齐",
    category="resolver-profile",
    severity="warning",
    statement=(
        "Serializer 用 Dumper 自身的 Resolver 计算 ScalarEvent.implicit"
        "（serializer.py:86-90），Emitter 据此决定能否裸写"
        "（emitter.py:499-512）；因此 dumper 的隐式解析表与目标 loader 的"
        "解析表若不同（如 BaseDumper 空表 vs SafeLoader YAML 1.1 表），"
        "同一份对象会产出裸标量并在目标侧改型。"
    ),
    guidance=(
        "签审时显式选择 dumper/loader  profile 组合；工单生产链路固定"
        "SafeDumper→SafeLoader，并对跨 profile 演练结果留档。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/serializer.py", 86, "Serializer.serialize_node",
                     "detected_tag = self.resolve(ScalarNode, node.value, (True, False))"
                     " ... implicit = (node.tag == detected_tag, ...)"),
        SourceAnchor("lib/yaml/emitter.py", 499, "Emitter.choose_scalar_style",
                     "if not self.event.style and self.event.implicit[0]: ... return ''"),
        SourceAnchor("lib/yaml/resolver.py", 12, "BaseResolver.yaml_implicit_resolvers",
                     "各 Loader/Dumper 通过 MRO 绑定不同 Resolver 表"),
    ),
)

RULE_DEFAULT_STYLE = DeliveryRule(
    rule_id="DELIV-RULE-YAML-07",
    title="检查器不改普通 dump 风格（库默认引用行为留档）",
    category="dump-style",
    severity="info",
    statement=(
        "本检查器始终以 PyYAML 默认参数调用 dump，不强制 default_style、"
        "不注入引号 representer、不修改 emitter；在当前 7.0.0.dev0 基线中，"
        "SafeDumper 经 implicit 检测会对 'on'/'yes'/'123' 等歧义字符串选择"
        "单引号输出，这是 PyYAML 自身行为而非检查器改写。"
    ),
    guidance=(
        "报告同时给出实际 emitted YAML 与 emitter 样式决策，"
        "确保差异可追溯到 resolver/representer/emitter 三层。"
    ),
    anchors=(
        SourceAnchor("lib/yaml/representer.py", 147, "SafeRepresenter.represent_str",
                     "return self.represent_scalar('tag:yaml.org,2002:str', data)"),
        SourceAnchor("lib/yaml/serializer.py", 86, "implicit flags drive quoting", "..."),
    ),
)

DELIVERY_RULES: dict[str, DeliveryRule] = {
    rule.rule_id: rule
    for rule in (
        RULE_BOOL_STRING,
        RULE_SCALAR_FAMILY,
        RULE_EXPLICIT_TAG,
        RULE_COMPOSITE_KEY,
        RULE_EXCEPTION_TRACE,
        RULE_PROFILE_ALIGNMENT,
        RULE_DEFAULT_STYLE,
    )
}

#: YAML 1.1 implicit tag -> delivery rule used by the comparator.
TAG_RULE_MAP: dict[str, str] = {
    "tag:yaml.org,2002:bool": RULE_BOOL_STRING.rule_id,
    "tag:yaml.org,2002:int": RULE_SCALAR_FAMILY.rule_id,
    "tag:yaml.org,2002:float": RULE_SCALAR_FAMILY.rule_id,
    "tag:yaml.org,2002:null": RULE_SCALAR_FAMILY.rule_id,
    "tag:yaml.org,2002:timestamp": RULE_SCALAR_FAMILY.rule_id,
    "tag:yaml.org,2002:merge": RULE_SCALAR_FAMILY.rule_id,
}

BOOL_WORDS = {"yes", "Yes", "YES", "no", "No", "NO",
              "true", "True", "TRUE", "false", "False", "FALSE",
              "on", "On", "ON", "off", "Off", "OFF"}


def get_rule(rule_id: str | None) -> DeliveryRule | None:
    if not rule_id:
        return None
    return DELIVERY_RULES.get(rule_id)


def rule_payload(rule_id: str | None) -> dict[str, Any]:
    rule = get_rule(rule_id)
    return rule.to_dict() if rule is not None else {}

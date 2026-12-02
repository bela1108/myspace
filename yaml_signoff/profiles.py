"""Selectable PyYAML loader/dumper profiles.

A profile is a named combination of the PyYAML components the audit cares
about: the Resolver table (implicit scalar rules), the Representer
(Python -> YAML tags/styles) and the Emitter/Serializer (actual text),
plus the target Constructor (YAML -> Python types).  Names are shortcuts;
any dotted class path (``pkg.mod.Cls``) is accepted as well.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from typing import Any

import yaml


@dataclass(frozen=True)
class Profile:
    key: str
    component: str  # "loader" | "dumper"
    dotted: str
    label: str
    description: str
    available: bool = True
    unavailable_reason: str = ""

    def resolve(self) -> type:
        return resolve_class(self.dotted)


def _csafe_available() -> bool:
    return bool(getattr(yaml, "__with_libyaml__", False)) and hasattr(
        yaml, "CSafeLoader")


LOADER_PROFILES: dict[str, Profile] = {
    "base": Profile(
        "base", "loader", "yaml.BaseLoader",
        "BaseLoader",
        "绑定空的 BaseResolver：裸标量默认全部解析为 !!str，"
        "BaseConstructor 仅做结构构造；用于对照“无 YAML 1.1 隐式类型”基线。"),
    "safe": Profile(
        "safe", "loader", "yaml.SafeLoader",
        "SafeLoader（工单选定目标 loader）",
        "Resolver 的 YAML 1.1 隐式表（含 on/off/yes/no 布尔词）+ SafeConstructor；"
        "不构造任意 Python 对象，适合不可信防护配置。"),
    "full": Profile(
        "full", "loader", "yaml.FullLoader",
        "FullLoader",
        "标准 YAML 标签加少量 Python 标签构造器；安全面大于 SafeLoader。"),
    "unsafe": Profile(
        "unsafe", "loader", "yaml.Loader",
        "Loader / UnsafeLoader",
        "完整 Constructor（含 !!python/tuple 等任意标签）；仅用于受信往返对照，"
        "可复现 tuple 复合键等价往返。"),
    "csafe": Profile(
        "csafe", "loader", "yaml.CSafeLoader",
        "CSafeLoader（libyaml C 解析）",
        "libyaml 驱动的 SafeLoader 等价物；本环境未编译 _yaml 时不可选。",
        available=_csafe_available(),
        unavailable_reason="libyaml C 扩展未构建（yaml.__with_libyaml__ is False）"),
}

DUMPER_PROFILES: dict[str, Profile] = {
    "base": Profile(
        "base", "dumper", "yaml.BaseDumper",
        "BaseDumper",
        "Emitter+Serializer+BaseRepresenter+BaseResolver（空隐式表）；"
        "其 implicit 检测把歧义字符串视为可裸写，用于制造解析规则不对齐。"),
    "safe": Profile(
        "safe", "dumper", "yaml.SafeDumper",
        "SafeDumper（工单选定 dump 链路）",
        "SafeRepresenter + Resolver；默认参数即 PyYAML 普通 dump 风格，"
        "当前基线会对歧义标量按 implicit 结果加引号。"),
    "unsafe": Profile(
        "unsafe", "dumper", "yaml.Dumper",
        "Dumper",
        "完整 Representer + Resolver；为 tuple 输出 !!python/tuple，"
        "与 yaml.Loader 配对可保留复合键类型。"),
}

#: Dump options are deliberately empty by default: we never alter the
#: ordinary PyYAML dump style.  CLI overrides are opt-in and recorded.
DEFAULT_DUMP_OPTIONS: dict[str, Any] = {}


def resolve_dotted(spec: str) -> type:
    """Resolve a dotted ``module.Attr`` class path."""
    if "." not in spec:
        raise KeyError(f"unknown profile {spec!r}; use a registered key or a "
                       "dotted class path")
    module_name, _, attr = spec.rpartition(".")
    module = importlib.import_module(module_name)
    cls = getattr(module, attr)
    if not isinstance(cls, type):
        raise TypeError(f"{spec} is not a class")
    return cls


def _resolve_for(spec: str, registry: dict[str, Profile]) -> type:
    if spec in registry:
        profile = registry[spec]
        if not profile.available:
            raise ValueError(
                f"profile {spec!r} unavailable: {profile.unavailable_reason}")
        return profile.resolve()
    return resolve_dotted(spec)


def resolve_loader(spec: str) -> type:
    """Resolve a loader profile key (loader registry wins for shared names)."""
    return _resolve_for(spec, LOADER_PROFILES)


def resolve_dumper(spec: str) -> type:
    """Resolve a dumper profile key (dumper registry wins for shared names)."""
    return _resolve_for(spec, DUMPER_PROFILES)


def resolve_class(spec: str) -> type:
    """Backwards-compatible resolver: try loader then dumper then dotted."""
    if spec in LOADER_PROFILES:
        return resolve_loader(spec)
    if spec in DUMPER_PROFILES:
        return resolve_dumper(spec)
    return resolve_dotted(spec)


def profile_label(component: str, spec: str) -> str:
    registry = LOADER_PROFILES if component == "loader" else DUMPER_PROFILES
    profile = registry.get(spec)
    return profile.label if profile else spec


def profiles_overview() -> list[dict[str, Any]]:
    rows = []
    for component, registry in (("loader", LOADER_PROFILES),
                                ("dumper", DUMPER_PROFILES)):
        for key, profile in registry.items():
            rows.append({
                "component": component,
                "key": key,
                "class": profile.dotted,
                "label": profile.label,
                "description": profile.description,
                "available": profile.available,
                "unavailable_reason": profile.unavailable_reason,
            })
    return rows


# ---------------------------------------------------------------------------
# Extra selectable profiles: isolate the resolver variable and add a YAML 1.2
# Core-style loader so rule changes can be compared directly.
# ---------------------------------------------------------------------------

import re as _re
from yaml import composer as _composer
from yaml import constructor as _constructor
from yaml import parser as _parser
from yaml import reader as _reader
from yaml import scanner as _scanner
from yaml.emitter import Emitter as _Emitter
from yaml.representer import SafeRepresenter as _SafeRepresenter
from yaml.resolver import BaseResolver as _BaseResolver
from yaml.serializer import Serializer as _Serializer


class EmptyImplicitResolverSafeDumper(_Emitter, _Serializer,
                                       _SafeRepresenter, _BaseResolver):
    """Safe representer/emitter with an empty implicit resolver table."""

    def __init__(self, stream, default_style=None, default_flow_style=False,
                 canonical=None, indent=None, width=None,
                 allow_unicode=None, line_break=None, encoding=None,
                 explicit_start=None, explicit_end=None, version=None,
                 tags=None, sort_keys=True):
        _Emitter.__init__(self, stream, canonical=canonical, indent=indent,
                          width=width, allow_unicode=allow_unicode,
                          line_break=line_break)
        _Serializer.__init__(self, encoding=encoding,
                             explicit_start=explicit_start,
                             explicit_end=explicit_end,
                             version=version, tags=tags)
        _SafeRepresenter.__init__(self, default_style=default_style,
                                  default_flow_style=default_flow_style,
                                  sort_keys=sort_keys)
        _BaseResolver.__init__(self)


class Yaml12Resolver(_BaseResolver):
    """YAML 1.2 Core-style implicit table (no on/off/yes/no bool words)."""


Yaml12Resolver.add_implicit_resolver(
    "tag:yaml.org,2002:bool",
    _re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"),
    list("tTfF"))
Yaml12Resolver.add_implicit_resolver(
    "tag:yaml.org,2002:null",
    _re.compile(r"^(?:~|null|Null|NULL|)$"),
    ["~", "n", "N", ""])
Yaml12Resolver.add_implicit_resolver(
    "tag:yaml.org,2002:int",
    _re.compile(r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)"
                r"|[-+]?0x[0-9a-fA-F_]+)$"),
    list("-+0123456789"))
Yaml12Resolver.add_implicit_resolver(
    "tag:yaml.org,2002:float",
    _re.compile(r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?"
                r"|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?"
                r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"),
    list("-+0123456789."))


class Yaml12SafeLoader(_reader.Reader, _scanner.Scanner, _parser.Parser,
                        _composer.Composer, _constructor.SafeConstructor,
                        Yaml12Resolver):
    """Safe construction with the YAML 1.2 Core scalar resolution table."""

    def __init__(self, stream):
        _reader.Reader.__init__(self, stream)
        _scanner.Scanner.__init__(self)
        _parser.Parser.__init__(self)
        _composer.Composer.__init__(self)
        _constructor.SafeConstructor.__init__(self)
        Yaml12Resolver.__init__(self)


DUMPER_PROFILES["empty-resolver"] = Profile(
    "empty-resolver", "dumper",
    "yaml_signoff.profiles.EmptyImplicitResolverSafeDumper",
    "SafeDumper 表示层 + BaseResolver 空隐式表",
    "隔离 resolver 变量：implicit 检测把歧义字符串视为可裸写，"
    "交给 YAML 1.1 SafeLoader 即复现 str→bool。")

LOADER_PROFILES["yaml12"] = Profile(
    "yaml12", "loader", "yaml_signoff.profiles.Yaml12SafeLoader",
    "Yaml12SafeLoader（YAML 1.2 核心解析）",
    "布尔仅 true/false（不含 on/off/yes/no）；对照解析规则改变后的类型差异。")

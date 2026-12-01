"""受控小样：基于 pycparser 的作用域感知审计配对分析。

背景：审计标记 AUDIT(x) 只对"同一声明"在其作用域内有效。维护者改动块
结构（例如引入内层同名声明）后，文本上相同的检查可能绑定到另一个声明，
使某些赋值逃逸出原有检查的覆盖范围。

本小样演示：
  1. 基本配对：AUDIT 标记与到达它的实际赋值节点配对（含成员赋值、
     if/else 简单合流）；
  2. 正常重命名：一致重命名后分析结论（签名）保持不变；
  3. 内部同名声明（遮蔽）：展示检查绑定的漂移，并定位原检查覆盖不到
     的赋值位置。
"""
from __future__ import annotations

from dataclasses import dataclass

from pycparser import c_ast, c_parser

AUDIT_FUNC = "AUDIT"


@dataclass(frozen=True)
class Symbol:
    name: str
    uid: int
    decl_line: int

    def __str__(self) -> str:
        return f"{self.name}#{self.uid}(声明于 L{self.decl_line})"


@dataclass(frozen=True)
class DefSite:
    idx: int
    uid: int            # 基变量声明的 uid
    path: str           # 成员路径，如 ".lo"；标量为 ""
    line: int
    text: str
    is_decl: bool = False

    @property
    def label(self) -> str:
        suffix = " [声明, 未初始化]" if self.is_decl else ""
        return f"L{self.line} '{self.text}'{suffix}"


@dataclass(frozen=True)
class Audit:
    line: int
    arg: str
    uid: int
    path: str
    reaching: tuple[int, ...]


class Analyzer:
    """单趟、作用域感知的到达定义分析（只覆盖受控小样需要的语句）。"""

    def __init__(self, source: str, filename: str):
        self.source = source
        self.src_lines = source.splitlines()
        self.filename = filename
        self.symbols: list[Symbol] = []
        self.defs: list[DefSite] = []
        self.audits: list[Audit] = []
        self.warnings: list[str] = []

    def run(self) -> "Analyzer":
        ast = c_parser.CParser().parse(self.source, self.filename)
        for node in ast.ext:
            if isinstance(node, c_ast.FuncDef):
                self._exec_function(node)
        return self

    # -- 作用域 ------------------------------------------------------
    @staticmethod
    def _lookup(env: list[dict[str, Symbol]], name: str) -> Symbol | None:
        for scope in reversed(env):
            if name in scope:
                return scope[name]
        return None

    # -- 语句执行 ----------------------------------------------------
    def _exec_function(self, node: c_ast.FuncDef) -> None:
        env: list[dict[str, Symbol]] = [{}]
        state: dict[str, set[int]] = {}
        params = node.decl.type.args
        if params:
            for p in params.params:
                if isinstance(p, c_ast.Decl) and p.name:
                    self._declare(env, p, state)
        self._exec_stmt(node.body, env, state)

    def _exec_stmt(self, node, env, state) -> None:
        if node is None:
            return
        if isinstance(node, c_ast.Decl):
            self._declare(env, node, state)
        elif isinstance(node, c_ast.Compound):
            env.append({})
            for item in node.block_items or []:
                self._exec_stmt(item, env, state)
            env.pop()
        elif isinstance(node, c_ast.Assignment):
            self._apply_def(node.lvalue, node.coord.line, env, state)
        elif isinstance(node, c_ast.UnaryOp) and node.op in ("p++", "p--", "++", "--"):
            self._apply_def(node.expr, node.coord.line, env, state)
        elif isinstance(node, c_ast.If):
            pre = {k: set(v) for k, v in state.items()}
            then_st = {k: set(v) for k, v in pre.items()}
            self._exec_stmt(node.iftrue, env, then_st)
            else_st = {k: set(v) for k, v in pre.items()}
            self._exec_stmt(node.iffalse, env, else_st)
            state.clear()
            for key in then_st.keys() | else_st.keys():
                # 简单合流：两个分支的到达定义取并集
                state[key] = then_st.get(key, set()) | else_st.get(key, set())
        elif isinstance(node, c_ast.While):
            body_st = {k: set(v) for k, v in state.items()}
            self._exec_stmt(node.stmt, env, body_st)
            for key, defs in body_st.items():
                # 循环体可能执行 0 次：与前置状态合流
                state.setdefault(key, set()).update(defs)
        elif isinstance(node, c_ast.FuncCall) and self._call_name(node) == AUDIT_FUNC:
            self._record_audit(node, env, state)
        elif isinstance(node, (c_ast.Return, c_ast.Break, c_ast.Continue,
                               c_ast.FuncCall, c_ast.EmptyStatement)):
            pass
        else:
            line = node.coord.line if node.coord else "?"
            self.warnings.append(f"L{line}: 未处理的语句 {type(node).__name__}，已跳过")

    def _declare(self, env, node: c_ast.Decl, state) -> None:
        sym = Symbol(node.name, len(self.symbols),
                     node.coord.line if node.coord else 0)
        self.symbols.append(sym)
        env[-1][node.name] = sym
        idx = self._add_def(sym.uid, "", sym.decl_line, is_decl=node.init is None)
        state[f"{sym.name}#{sym.uid}"] = {idx}

    def _apply_def(self, lvalue, line, env, state) -> None:
        try:
            uid, path, key = self._resolve_lvalue(lvalue, env)
        except ValueError as exc:
            self.warnings.append(f"L{line}: {exc}")
            return
        idx = self._add_def(uid, path, line)
        state[key] = {idx}  # 强更新：杀掉该键的旧定义

    # -- 左值解析 ----------------------------------------------------
    def _resolve_lvalue(self, node, env) -> tuple[int, str, str]:
        """返回 (基变量 uid, 成员路径, 状态键)。"""
        if isinstance(node, c_ast.ID):
            sym = self._lookup(env, node.name)
            if sym is None:
                self.warnings.append(
                    f"L{node.coord.line}: 未解析的名字 {node.name}")
                return -1, "", f"{node.name}#?"
            return sym.uid, "", f"{sym.name}#{sym.uid}"
        if isinstance(node, c_ast.StructRef):
            uid, path, key = self._resolve_lvalue(node.name, env)
            sep = "." if node.type == "." else "->"
            return uid, path + sep + node.field.name, key + sep + node.field.name
        if isinstance(node, c_ast.ArrayRef):
            uid, path, key = self._resolve_lvalue(node.name, env)
            sub = node.subscript
            text = sub.value if isinstance(sub, c_ast.Constant) else "?"
            return uid, f"{path}[{text}]", f"{key}[{text}]"
        raise ValueError(f"不支持的左值形式: {type(node).__name__}")

    # -- 记录 --------------------------------------------------------
    def _add_def(self, uid: int, path: str, line: int, is_decl: bool = False) -> int:
        idx = len(self.defs)
        text = self.src_lines[line - 1].strip() if 1 <= line <= len(self.src_lines) else ""
        self.defs.append(DefSite(idx, uid, path, line, text, is_decl))
        return idx

    def _record_audit(self, node, env, state) -> None:
        arg_node = node.args.exprs[0] if node.args else None
        uid, path, key = self._resolve_lvalue(arg_node, env)
        arg = (self.symbols[uid].name + path) if uid >= 0 else "?"
        self.audits.append(Audit(node.coord.line, arg, uid, path,
                                 tuple(sorted(state.get(key, ())))))

    @staticmethod
    def _call_name(node: c_ast.FuncCall) -> str | None:
        return node.name.name if isinstance(node.name, c_ast.ID) else None


# ---------------------------------------------------------------- 报告

def format_report(an: Analyzer, title: str) -> str:
    out = [f"=== {title} ==="]
    for w in an.warnings:
        out.append(f"  [warn] {w}")
    for i, a in enumerate(an.audits, 1):
        bind = f"绑定 {an.symbols[a.uid]}" if a.uid >= 0 else "绑定 <未解析>"
        out.append(f"  A{i} L{a.line} AUDIT({a.arg})  {bind}")
        if a.reaching:
            for j in a.reaching:
                out.append(f"      <- {an.defs[j].label}")
        else:
            out.append("      <- (无到达定义)")
    covered = set().union(*(set(a.reaching) for a in an.audits)) if an.audits else set()
    gaps = [d for d in an.defs if not d.is_decl and d.idx not in covered]
    if gaps:
        out.append("  未被任何检查覆盖的赋值:")
        for d in gaps:
            out.append(f"      {d.label}")
    else:
        out.append("  覆盖: 所有赋值均被至少一个检查覆盖")
    return "\n".join(out)


def signature(an: Analyzer):
    """与变量名无关的结构签名：行号 + 声明 uid + 成员路径。"""
    aud = tuple(
        (a.line, a.uid, a.path,
         tuple(sorted((an.defs[j].line, an.defs[j].uid, an.defs[j].path)
                      for j in a.reaching)))
        for a in an.audits
    )
    covered = set().union(*(set(a.reaching) for a in an.audits)) if an.audits else set()
    gaps = tuple(sorted(
        (d.line, d.uid, d.path)
        for d in an.defs if not d.is_decl and d.idx not in covered
    ))
    return aud, gaps


def uncovered_by(an: Analyzer, uid: int) -> list[DefSite]:
    """未被绑定到指定声明的任何检查覆盖到的赋值。"""
    covered = set().union(*(set(a.reaching) for a in an.audits if a.uid == uid))
    return [d for d in an.defs if not d.is_decl and d.idx not in covered]


# ---------------------------------------------------------------- 样例

CASE_BASIC = r"""
void basic(void) {
    int x;
    x = 1;
    AUDIT(x);
    if (x > 0) {
        x = 2;
    } else {
        x = 3;
    }
    AUDIT(x);
}
"""

CASE_MEMBER = r"""
struct Pair { int lo; int hi; };

void member(void) {
    struct Pair p;
    p.lo = 1;
    p.hi = 2;
    AUDIT(p.lo);
}
"""

# 与 CASE_BASIC 逐行同构，仅 x 一致重命名为 count
CASE_RENAMED = r"""
void basic(void) {
    int count;
    count = 1;
    AUDIT(count);
    if (count > 0) {
        count = 2;
    } else {
        count = 3;
    }
    AUDIT(count);
}
"""

CASE_V1 = r"""
void f(void) {
    int x;
    x = 1;
    AUDIT(x);
    x = 2;
    AUDIT(x);
}
"""

# 维护者加了内层块和同名声明，没有补检查
CASE_V2A = r"""
void f(void) {
    int x;
    x = 1;
    AUDIT(x);
    {
        int x;
        x = 99;
    }
    x = 2;
    AUDIT(x);
}
"""

# 维护者在块内也写了文本相同的 AUDIT(x)，但它绑定到内层声明
CASE_V2B = r"""
void f(void) {
    int x;
    x = 1;
    AUDIT(x);
    {
        int x;
        x = 99;
        AUDIT(x);
    }
    x = 2;
    AUDIT(x);
}
"""


def main() -> None:
    # 1. 基本配对 + if/else 简单合流
    an_basic = Analyzer(CASE_BASIC, "basic.c").run()
    print(format_report(an_basic, "样例1: 基本赋值 + if/else 简单合流"))
    a1, a2 = an_basic.audits
    texts = lambda a: sorted(an_basic.defs[j].text for j in a.reaching)
    assert texts(a1) == ["x = 1;"], "A1 应只到达 x = 1"
    assert texts(a2) == ["x = 2;", "x = 3;"], "A2 应到达两个分支的赋值（合流）"

    # 2. 成员赋值：检查 p.lo 不受 p.hi 干扰
    an_member = Analyzer(CASE_MEMBER, "member.c").run()
    print()
    print(format_report(an_member, "样例2: 成员赋值"))
    (am,) = an_member.audits
    assert [an_member.defs[j].text for j in am.reaching] == ["p.lo = 1;"], \
        "AUDIT(p.lo) 应只到达 p.lo = 1"

    # 3. 正常重命名：结论（结构签名）保持不变
    an_renamed = Analyzer(CASE_RENAMED, "renamed.c").run()
    same = signature(an_basic) == signature(an_renamed)
    print()
    print("=== 样例3: 一致重命名 x -> count ===")
    print(f"  结构签名一致: {'OK（结论保持）' if same else 'FAIL'}")
    assert same, "一致重命名不应改变分析结论"

    # 4. 遮蔽：维护者改块结构之后
    an_v1 = Analyzer(CASE_V1, "v1.c").run()
    print()
    print(format_report(an_v1, "样例4a: 改动前 v1"))
    assert not uncovered_by(an_v1, 0), "v1 中所有赋值都应被覆盖"

    an_v2a = Analyzer(CASE_V2A, "v2a.c").run()
    print()
    print(format_report(an_v2a, "样例4b: v2a 维护者加了内层同名块，未补检查"))
    gaps = uncovered_by(an_v2a, 0)
    assert [d.text for d in gaps] == ["x = 99;"], "v2a 应定位到 x = 99 未被覆盖"

    an_v2b = Analyzer(CASE_V2B, "v2b.c").run()
    print()
    print(format_report(an_v2b, "样例4c: v2b 块内补了文本相同的 AUDIT(x)"))
    inner = an_v2b.audits[1]
    assert inner.uid != 0, "块内 AUDIT(x) 应绑定到内层声明 x#1"
    print(f"  注意: A2 文本仍是 AUDIT(x)，但绑定到 "
          f"{an_v2b.symbols[inner.uid]}，而非外层 x#0")
    gaps = uncovered_by(an_v2b, 0)
    print("  原检查（绑定外层 x#0）覆盖不到的赋值:")
    for d in gaps:
        print(f"      {d.label}")
    assert [d.text for d in gaps] == ["x = 99;"], "x = 99 应逃逸出原检查的覆盖"

    print()
    print("全部自检通过。")


if __name__ == "__main__":
    main()

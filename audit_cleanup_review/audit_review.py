#!/usr/bin/env python3
"""
限定过程的 C 清理回调静态审查器。

审查对象：临时审计缓冲（由 malloc/calloc/... 分配的指针）的清理责任。
审查范围（“限定过程”）：
    * 以单个函数过程为单位做过程内路径分析；
    * 枚举函数的每个出口（每个 return 与函数末尾），在出口处统计该路径上
      可证明的清理动作；
    * 清理动作只认三类证据：直接 free、可证明的释放包装函数、结构体登记
      回调的字段调用；
    * 回调计数必须同时满足“明示回调合同”（源码中的
      AUDIT_CLEANUP_CONTRACT 注释，或被调函数体内可证明的 free）与
      “可证明字段绑定”（本过程内把字段显式绑定到具名函数）；
    * 间接调用目标不可解析、字段绑定来自调用方/未知调用/分支合并歧义、
      或遇到本工具不建模的控制流时，出口判定为 INSUFFICIENT_EVIDENCE
      （缺证），绝不猜测零/一/多次。

判定口径：
    ZERO_CLEANUP            路径上没有任何针对该缓冲的清理（疑似泄漏）
    EXACTLY_ONE             路径上恰有一次可证明清理
    MULTIPLE_CLEANUP        路径上有两次及以上清理（疑似重复释放）
    INSUFFICIENT_EVIDENCE  存在不可证明目标/条件路径，证据不足
    NOT_OWNED               分配失败守卫出口，此时缓冲未取得所有权

输入只要求是普通 C 源码（配合仓库自带 fake_libc_include 预处理），
不需要任何额外标注或测试桩。
"""

from __future__ import annotations

import argparse
import copy
import itertools
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pycparser import c_ast, c_generator, c_parser, preprocess_file  # noqa: E402

CONTRACT_MARKER = "AUDIT_CLEANUP_CONTRACT"
FAKE_INCLUDE = REPO_ROOT / "utils" / "fake_libc_include"
BT = chr(96)
FENCE = BT * 3

ALLOCATOR_NAMES = {"malloc", "calloc", "realloc", "aligned_alloc", "strdup", "strndup"}
CONTEXT_FIELD_HINTS = {"buf", "buffer", "ctx", "context", "cookie", "data", "ptr"}

VERDICT_META = {
    "ZERO_CLEANUP": {"zh": "零次清理", "severity": "error"},
    "EXACTLY_ONE": {"zh": "恰一次清理", "severity": "ok"},
    "MULTIPLE_CLEANUP": {"zh": "多次清理", "severity": "error"},
    "INSUFFICIENT_EVIDENCE": {"zh": "缺证", "severity": "unknown"},
    "NOT_OWNED": {"zh": "分配失败出口", "severity": "info"},
}

EVENT_SEQ = itertools.count(1)
COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
MEMBER_REF_RE = re.compile(r"([A-Za-z_]\w*)(?:\.|->)([A-Za-z_]\w*)")


def unwrap_node(node):
    """Strip transparent casts so call/assignment analysis sees the core."""
    while isinstance(node, c_ast.Cast):
        node = node.expr
    return node


def iter_nodes(node):
    """Yield every AST node reachable from node (defensive recursion)."""
    if not isinstance(node, c_ast.Node):
        return
    yield node
    for _, child in node.children():
        yield from iter_nodes(child)


def extract_contracts(raw_text):
    """Find normal-source comments carrying the explicit callback contract."""
    contracts = []
    for match in COMMENT_RE.finditer(raw_text):
        comment = match.group(0)
        if CONTRACT_MARKER not in comment:
            continue
        marker_offset = comment.find(CONTRACT_MARKER)
        marker_line = raw_text.count("\n", 0, match.start() + marker_offset) + 1
        refs = sorted({(base, field) for base, field in MEMBER_REF_RE.findall(comment)})
        tags = sorted(set(re.findall(r"\bstruct\s+([A-Za-z_]\w*)", comment)))
        contracts.append(
            {
                "line": marker_line,
                "text": comment.strip(),
                "refs": [{"base": base, "field": field} for base, field in refs],
                "tags": tags,
            }
        )
    return contracts


def strip_c_comments(text):
    """Replace C/C++ comments with spaces while preserving line layout.

    pycparser's lexer rejects comments outright and expects preprocessed
    text; some platform cpp drivers retain line comments. Newlines inside
    comments are preserved so line markers and coordinates stay aligned,
    and string/char literals are respected.
    """
    out = []
    index = 0
    state = "code"
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                out.append("  ")
                state = "line_comment"
                index += 2
                continue
            if char == "/" and nxt == "*":
                out.append("  ")
                state = "block_comment"
                index += 2
                continue
            if char == '"':
                state = "string"
            elif char == "'":
                state = "char"
            out.append(char)
            index += 1
            continue
        if state == "line_comment":
            out.append("\n" if char == "\n" else " ")
            if char == "\n":
                state = "code"
            index += 1
            continue
        if state == "block_comment":
            if char == "*" and nxt == "/":
                out.append("  ")
                state = "code"
                index += 2
                continue
            out.append("\n" if char == "\n" else " ")
            index += 1
            continue
        if state in ("string", "char"):
            quote = '"' if state == "string" else "'"
            out.append(char)
            if char == "\\" and index + 1 < len(text):
                out.append(text[index + 1])
                index += 2
                continue
            if char == quote:
                state = "code"
            index += 1
            continue
    return "".join(out)


def find_matching_brace_line(raw_text, open_line, open_col):
    """Return the 1-based line of the brace matching the opener location."""
    lines = raw_text.splitlines(keepends=True)
    offset = sum(len(line) for line in lines[: open_line - 1]) + (open_col - 1)
    depth = 0
    index = offset
    state = "code"
    while index < len(raw_text):
        char = raw_text[index]
        nxt = raw_text[index + 1] if index + 1 < len(raw_text) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                state = "line_comment"
                index += 2
                continue
            if char == "/" and nxt == "*":
                state = "block_comment"
                index += 2
                continue
            if char == '"':
                state = "string"
            elif char == "'":
                state = "char"
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return raw_text.count("\n", 0, index) + 1
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                state = "code"
                index += 2
                continue
        elif state == "string":
            if char == "\\":
                index += 2
                continue
            if char == '"':
                state = "code"
        elif state == "char":
            if char == "\\":
                index += 2
                continue
            if char == "'":
                state = "code"
        index += 1
    return open_line


class PathState:
    """Path-local evidence accumulated while walking one syntactic path."""

    def __init__(self):
        self.buffers = {}
        self.struct_tags = {}
        self.bindings = {}
        self.events = []
        self.may_events = []
        self.guards = []
        self.limitations = []

    def fork(self):
        return copy.deepcopy(self)


def merge_path_states(states):
    """Merge continuing branch states with conservative binding rules."""
    merged = PathState()
    for state in states:
        merged.buffers.update(copy.deepcopy(state.buffers))
        merged.struct_tags.update(copy.deepcopy(state.struct_tags))
        for limitation in state.limitations:
            if limitation not in merged.limitations:
                merged.limitations.append(limitation)

    keys = set()
    for state in states:
        keys.update(state.bindings.keys())
    for key in sorted(keys):
        records = [state.bindings[key] for state in states if key in state.bindings]
        if len(records) == len(states) and all(record == records[0] for record in records):
            merged.bindings[key] = copy.deepcopy(records[0])
            continue
        candidates = [
            f"{record.get('kind')}:{record.get('target') or record.get('reason', '?')}"
            for record in records
        ]
        merged.bindings[key] = {
            "kind": "ambiguous",
            "loc": records[0].get("loc"),
            "candidates": candidates,
        }

    event_maps = [{event["eid"]: event for event in state.events} for state in states]
    common_ids = set(event_maps[0])
    for event_map in event_maps[1:]:
        common_ids &= set(event_map)
    for eid, event in event_maps[0].items():
        if eid in common_ids:
            merged.events.append(copy.deepcopy(event))
    for event_map in event_maps:
        for eid, event in event_map.items():
            if eid not in common_ids:
                conditional = copy.deepcopy(event)
                conditional["conditional"] = True
                merged.may_events.append(conditional)
    for state in states:
        for event in state.may_events:
            merged.may_events.append(copy.deepcopy(event))
    return merged


class FileReview:
    """Review one translation unit and produce per-exit diagnostics."""

    def __init__(self, source_path):
        self.path = Path(source_path)
        self.file_label = self.path.name
        self.raw_text = self.path.read_text(encoding="utf-8", errors="replace")
        preprocessed = preprocess_file(
            str(self.path),
            cpp_path="cpp",
            cpp_args=["-nostdinc", f"-I{FAKE_INCLUDE}"],
        )
        preprocessed = strip_c_comments(preprocessed)
        self.ast = c_parser.CParser().parse(preprocessed, filename=self.file_label)
        self.generator = c_generator.CGenerator()
        self.contracts = extract_contracts(self.raw_text)
        self.func_defs = {}
        self.func_decl_names = set()
        self.struct_defs = {}
        self.diagnostics = []
        self.reviewed_functions = []
        self._index_translation_unit()

    def _index_translation_unit(self):
        for node in self.ast.ext:
            if isinstance(node, c_ast.FuncDef):
                self.func_defs[node.decl.name] = node
            elif isinstance(node, c_ast.Decl):
                if isinstance(node.type, c_ast.FuncDecl):
                    self.func_decl_names.add(node.name)
                struct = self._find_struct(node.type)
                if struct is not None and struct.name and struct.decls:
                    self.struct_defs[struct.name] = struct
        for node in iter_nodes(self.ast):
            if isinstance(node, c_ast.Struct) and node.name and node.decls:
                self.struct_defs.setdefault(node.name, node)

    @staticmethod
    def _find_struct(type_node):
        current = type_node
        seen = 0
        while current is not None and seen < 8:
            if isinstance(current, c_ast.Struct):
                return current
            current = getattr(current, "type", None)
            seen += 1
        return None

    def expr_text(self, node):
        if node is None:
            return ""
        try:
            return self.generator.visit(node).strip()
        except Exception:
            return type(node).__name__

    @staticmethod
    def source_loc(coord):
        if coord is None:
            return "unknown"
        return f"{coord.line}:{coord.column}"

    def located(self, coord):
        return f"{self.file_label}:{self.source_loc(coord)}"

    def review(self):
        for func_name, func_def in self.func_defs.items():
            if not self._function_allocates_buffer(func_def):
                continue
            records = self._analyze_function(func_def)
            for record in records:
                self.diagnostics.append(self._classify_exit(record, func_name))
            self.reviewed_functions.append(func_name)
        return self.diagnostics

    def _function_allocates_buffer(self, func_def):
        for node in iter_nodes(func_def.body):
            if isinstance(node, c_ast.FuncCall):
                callee = unwrap_node(node.name)
                if isinstance(callee, c_ast.ID) and callee.name in ALLOCATOR_NAMES:
                    return True
        return False

    def _analyze_function(self, func_def):
        state = PathState()
        func_type = func_def.decl.type
        if isinstance(func_type, c_ast.FuncDecl) and func_type.args is not None:
            for param in func_type.args.params:
                if isinstance(param, c_ast.Decl) and param.name:
                    tag = self._struct_tag_of_type(param.type)
                    if tag:
                        state.struct_tags[param.name] = tag
        records = []
        self._walk_compound(func_def.body, state, records)
        if not self._compound_terminates(func_def.body):
            open_coord = func_def.body.coord
            end_line = find_matching_brace_line(
                self.raw_text, open_coord.line, open_coord.column
            ) if open_coord is not None else 0
            records.append(self._make_exit_record("function-end", end_line, 1, state))
        return records

    def _struct_tag_of_type(self, type_node):
        struct = self._find_struct(type_node)
        return struct.name if struct is not None else None

    def _make_exit_record(self, exit_kind, line, col, state):
        return {
            "exit_kind": exit_kind,
            "line": line,
            "col": col,
            "loc": f"{self.file_label}:{line}:{col}",
            "events": copy.deepcopy(state.events),
            "may_events": copy.deepcopy(state.may_events),
            "guards": list(state.guards),
            "limitations": list(state.limitations),
        }

    def _record_return(self, return_node, state, records):
        coord = return_node.coord
        line = coord.line if coord is not None else 0
        col = coord.column if coord is not None else 0
        records.append(self._make_exit_record("return", line, col, state))

    def _compound_terminates(self, compound):
        items = getattr(compound, "block_items", None) or []
        if not items:
            return False
        return self._statement_terminates(items[-1])

    def _statement_terminates(self, stmt):
        if isinstance(stmt, c_ast.Return):
            return True
        if isinstance(stmt, c_ast.Compound):
            return self._compound_terminates(stmt)
        if isinstance(stmt, c_ast.If):
            return (
                stmt.iffalse is not None
                and self._statement_terminates(stmt.iftrue)
                and self._statement_terminates(stmt.iffalse)
            )
        return False

    def _walk_compound(self, compound, state, records):
        for item in getattr(compound, "block_items", None) or []:
            terminated = self._walk_statement(item, state, records)
            if terminated:
                break
        return False

    def _walk_statement(self, stmt, state, records):
        if isinstance(stmt, c_ast.Return):
            self._record_return(stmt, state, records)
            return True
        if isinstance(stmt, c_ast.Compound):
            self._walk_compound(stmt, state, records)
            return self._compound_terminates(stmt)
        if isinstance(stmt, c_ast.Decl):
            self._handle_decl(stmt, state)
            return False
        if isinstance(stmt, c_ast.Assignment):
            self._handle_assignment(stmt, state)
            return False
        if isinstance(stmt, c_ast.FuncCall):
            self._classify_cleanup_call(stmt, state)
            return False
        if isinstance(stmt, c_ast.Cast):
            inner = unwrap_node(stmt)
            if isinstance(inner, c_ast.FuncCall):
                self._classify_cleanup_call(inner, state)
            return False
        if isinstance(stmt, c_ast.If):
            return self._walk_if(stmt, state, records)
        if isinstance(stmt, (c_ast.For, c_ast.While, c_ast.DoWhile)):
            state.limitations.append(
                f"{type(stmt).__name__} 循环不在限定过程建模子集内，清理次数不可证明"
            )
            body = getattr(stmt, "stmt", None)
            if body is not None:
                self._walk_statement(body, state, records)
            return False
        if isinstance(stmt, c_ast.Switch):
            state.limitations.append("Switch 分支不在限定过程建模子集内，清理次数不可证明")
            if stmt.stmt is not None:
                self._walk_statement(stmt.stmt, state, records)
            return False
        if isinstance(stmt, c_ast.Goto):
            state.limitations.append("goto 跳转可能绕过或重复清理，次数不可证明")
            return False
        if isinstance(stmt, c_ast.Label) and stmt.stmt is not None:
            return self._walk_statement(stmt.stmt, state, records)
        return False

    def _walk_if(self, node, state, records):
        guard_var = self._null_guard_variable(node.cond, state)
        then_state = state.fork()
        if guard_var is not None:
            then_state.guards.append(
                f"{guard_var} 为空指针守卫（条件 @ {self.located(node.coord)}）"
            )
        then_terminates = self._walk_statement(node.iftrue, then_state, records)

        else_state = None
        else_terminates = False
        if node.iffalse is not None:
            else_state = state.fork()
            else_terminates = self._walk_statement(node.iffalse, else_state, records)

        continuing = []
        if not then_terminates:
            continuing.append(then_state)
        if node.iffalse is not None:
            if not else_terminates:
                continuing.append(else_state)
        else:
            continuing.append(state)

        if continuing:
            merged = merge_path_states(continuing)
            state.__dict__.clear()
            state.__dict__.update(merged.__dict__)

        return then_terminates and node.iffalse is not None and else_terminates

    def _null_guard_variable(self, cond, state):
        cond = unwrap_node(cond)
        if isinstance(cond, c_ast.UnaryOp) and cond.op == "!":
            inner = unwrap_node(cond.expr)
            if isinstance(inner, c_ast.ID) and inner.name in state.buffers:
                return inner.name
        if isinstance(cond, c_ast.BinaryOp) and cond.op in ("==", "!="):
            for left, right in ((cond.left, cond.right), (cond.right, cond.left)):
                left = unwrap_node(left)
                right = unwrap_node(right)
                if (
                    isinstance(left, c_ast.ID)
                    and left.name in state.buffers
                    and self._is_null_literal(right)
                ):
                    return left.name
        return None

    @staticmethod
    def _is_null_literal(node):
        if isinstance(node, c_ast.Constant):
            return node.value in {"0", "0L", "0LL", "0u", "0U"}
        if isinstance(node, c_ast.ID) and node.name == "NULL":
            return True
        return False

    def _handle_decl(self, decl, state):
        tag = self._struct_tag_of_type(decl.type)
        if decl.name and tag:
            state.struct_tags[decl.name] = tag
        if decl.init is None:
            return
        init = decl.init
        if isinstance(init, c_ast.InitList):
            for item in init.exprs or []:
                if isinstance(item, c_ast.NamedInitializer):
                    field_name = self._designator_name(item.name)
                    if decl.name and field_name:
                        binding = self._binding_from_rvalue(
                            item.expr, field_name, item.coord, state
                        )
                        state.bindings[(decl.name, field_name)] = binding
            return
        if decl.name and self._is_alloc_call(init):
            state.buffers[decl.name] = {
                "loc": self.located(init.coord),
                "expr": self.expr_text(init),
            }

    @staticmethod
    def _designator_name(name_nodes):
        if not name_nodes:
            return None
        first = name_nodes[0]
        if isinstance(first, c_ast.ID):
            return first.name
        return None

    def _handle_assignment(self, assignment, state):
        lvalue = assignment.lvalue
        if isinstance(lvalue, c_ast.StructRef):
            base = lvalue.name
            if not isinstance(base, c_ast.ID):
                return
            field = lvalue.field.name if isinstance(lvalue.field, c_ast.ID) else None
            if field is None:
                return
            state.bindings[(base.name, field)] = self._binding_from_rvalue(
                assignment.rvalue, field, assignment.coord, state
            )
            return
        if isinstance(lvalue, c_ast.ID) and self._is_alloc_call(assignment.rvalue):
            state.buffers[lvalue.name] = {
                "loc": self.located(assignment.coord),
                "expr": self.expr_text(assignment.rvalue),
            }

    def _binding_from_rvalue(self, rvalue, field, coord, state):
        rvalue = unwrap_node(rvalue)
        loc = self.located(coord)
        rtext = self.expr_text(rvalue)
        if (
            field in CONTEXT_FIELD_HINTS
            and isinstance(rvalue, c_ast.ID)
            and rvalue.name in state.buffers
        ):
            return {"kind": "buf", "target": rvalue.name, "loc": loc}
        if isinstance(rvalue, c_ast.ID):
            if rvalue.name in self.func_defs or rvalue.name in self.func_decl_names:
                return {"kind": "fn", "target": rvalue.name, "loc": loc, "rhs": rtext}
            return {
                "kind": "unknown",
                "reason": f"右值标识符 {rvalue.name!r} 不是本翻译单元可见的函数名",
                "loc": loc,
                "rhs": rtext,
            }
        if isinstance(rvalue, c_ast.FuncCall):
            return {
                "kind": "unknown",
                "reason": f"字段由调用表达式 [{rtext}] 赋值，返回的函数目标无法证明",
                "loc": loc,
                "rhs": rtext,
            }
        return {
            "kind": "unknown",
            "reason": f"字段右值 [{rtext}] 不是可证明的函数引用",
            "loc": loc,
            "rhs": rtext,
        }

    @staticmethod
    def _is_alloc_call(node):
        node = unwrap_node(node)
        return (
            isinstance(node, c_ast.FuncCall)
            and isinstance(node.name, c_ast.ID)
            and node.name.name in ALLOCATOR_NAMES
        )

    @staticmethod
    def _call_args(call):
        if call.args is None:
            return []
        return list(call.args.exprs or [])

    def _event_base(self, kind, status, callee, call, target, reason, evidence):
        coord = call.coord
        return {
            "eid": next(EVENT_SEQ),
            "kind": kind,
            "status": status,
            "callee": callee,
            "loc": self.located(coord),
            "line": coord.line if coord is not None else 0,
            "col": coord.column if coord is not None else 0,
            "target": target,
            "reason": reason,
            "evidence": evidence,
        }

    def _classify_cleanup_call(self, call, state):
        callee = unwrap_node(call.name)
        args = self._call_args(call)
        if isinstance(callee, c_ast.ID) and callee.name == "free":
            target = self._resolve_buffer_ref(args[0], state) if args else None
            if target is None:
                return
            state.events.append(
                self._event_base(
                    "manual_free",
                    "proven",
                    "free",
                    call,
                    target,
                    None,
                    [
                        f"直接调用 free({self.expr_text(args[0])})，释放已登记缓冲 「{target}」"
                        f"（{self.located(call.coord)}）"
                    ],
                )
            )
            return

        if isinstance(callee, c_ast.ID):
            proof = self._release_proof(callee.name)
            if proof is not None and args:
                target = self._resolve_buffer_ref(args[0], state)
                if target is not None:
                    state.events.append(
                        self._event_base(
                            "manual_wrapper",
                            "proven",
                            callee.name,
                            call,
                            target,
                            None,
                            [
                                f"直接调用释放包装 {callee.name}({self.expr_text(args[0])})"
                                f"（{self.located(call.coord)}）",
                                f"包装函数 {callee.name} 体内 {proof['free_loc']} "
                                f"对参数 「{proof['param']}」 调用 free，释放语义可证明",
                            ],
                        )
                    )
            return

        if isinstance(callee, c_ast.StructRef):
            self._classify_field_call(call, callee, args, state)

    def _classify_field_call(self, call, sref, args, state):
        base_node = sref.name
        field_node = sref.field
        field = field_node.name if isinstance(field_node, c_ast.ID) else str(field_node)
        arrow = sref.type
        base_key = base_node.name if isinstance(base_node, c_ast.ID) else None
        arg0 = args[0] if args else None
        target = self._resolve_buffer_ref(arg0, state)
        tag = state.struct_tags.get(base_key) if base_key else None
        binding = state.bindings.get((base_key, field)) if base_key else None
        call_loc = self.located(call.coord)
        callee_text = f"{base_key or '?'}{arrow}{field}"

        def append_unknown(reason, evidence):
            state.events.append(
                self._event_base(
                    "indirect_unknown", "unknown", callee_text, call, target, reason, evidence
                )
            )

        contract = self._contract_for(tag, field)
        if contract is not None:
            contract_note = (
                f"存在明示回调合同 {CONTRACT_MARKER}（注释标记行 {contract['line']}），"
                f"声明 {tag or 'struct'}.{field} 负责恰好一次释放"
            )
        else:
            contract_note = None

        if base_key is None:
            append_unknown(
                f"回调经复杂基表达式 [{self.expr_text(base_node)}] 调用，无法确定结构体实例绑定",
                [f"间接调用位置 {call_loc}"],
            )
            return

        if binding is None:
            evidence = [f"字段调用 {callee_text}(...) 位于 {call_loc}"]
            if contract_note:
                evidence.append(contract_note)
            evidence.append(
                f"本过程内没有 {callee_text} = 具名函数 的可证明绑定；"
                "结构体实例若由调用方传入，字段目标在本翻译单元内未知"
            )
            append_unknown(
                f"字段 「{callee_text}」 在本过程内无可证明绑定，间接目标未知",
                evidence,
            )
            return

        if binding["kind"] == "unknown":
            evidence = [
                f"字段绑定位置 {binding.get('loc')}：右值 {binding.get('rhs', '')}",
                binding["reason"],
                f"调用位置 {call_loc}",
            ]
            if contract_note:
                evidence.append(contract_note)
            append_unknown(
                f"字段 「{callee_text}」 绑定到不可证明目标：{binding['reason']}",
                evidence,
            )
            return

        if binding["kind"] == "ambiguous":
            evidence = [
                f"分支合并后字段 「{callee_text}」 绑定歧义："
                + "；".join(binding.get("candidates", [])),
                f"调用位置 {call_loc}",
            ]
            if contract_note:
                evidence.append(contract_note)
            append_unknown(
                f"未知目标分支：「{callee_text}」 在不同分支绑定到不同目标，"
                "合并后无法证明唯一回调",
                evidence,
            )
            return

        if binding["kind"] != "fn":
            append_unknown(
                f"字段 「{callee_text}」 的绑定类型为 {binding['kind']}，不是回调函数",
                [f"调用位置 {call_loc}"],
            )
            return

        target_fn = binding["target"]
        proof = self._release_proof(target_fn)
        chain = [f"可证明字段绑定：{callee_text} = {target_fn}（{binding.get('loc')}）"]
        if target_fn in self.func_defs:
            chain.append(
                f"回调实现 {target_fn} 定义于 {self.located(self.func_defs[target_fn].coord)}"
            )
        if proof is not None:
            chain.append(
                f"回调体内 {proof['free_loc']} 对参数 「{proof['param']}」 调用 free，"
                "释放语义可证明"
            )
        if contract_note:
            chain.append(contract_note)

        if target is None:
            append_unknown(
                "回调实参无法绑定到已登记的审计缓冲变量，清理对象不可证明",
                chain + [f"调用位置 {call_loc}"],
            )
            return

        if proof is None and contract is None:
            append_unknown(
                f"字段虽绑定到具名函数 {target_fn}，但该函数体无可证明 free，"
                f"且源码中没有 {CONTRACT_MARKER} 明示合同",
                chain + [f"调用位置 {call_loc}"],
            )
            return

        state.events.append(
            self._event_base(
                "delegated", "proven", callee_text, call, target, None, chain
            )
        )

    def _resolve_buffer_ref(self, expr, state):
        expr = unwrap_node(expr)
        if isinstance(expr, c_ast.ID):
            return expr.name if expr.name in state.buffers else None
        if isinstance(expr, c_ast.StructRef):
            base = expr.name
            field = expr.field.name if isinstance(expr.field, c_ast.ID) else None
            if isinstance(base, c_ast.ID) and field is not None:
                binding = state.bindings.get((base.name, field))
                if binding is not None and binding["kind"] == "buf":
                    return binding["target"]
        return None

    def _contract_for(self, tag, field):
        for contract in self.contracts:
            pair_match = any(
                ref["base"] == tag and ref["field"] == field for ref in contract["refs"]
            )
            text_match = (
                (tag is None or tag in contract["text"])
                and re.search(r"\b" + re.escape(field) + r"\b", contract["text"]) is not None
            )
            if pair_match or text_match:
                return contract
        return None

    def _release_proof(self, func_name):
        func_def = self.func_defs.get(func_name)
        if func_def is None:
            return None
        param_names = set()
        func_type = func_def.decl.type
        if isinstance(func_type, c_ast.FuncDecl) and func_type.args is not None:
            for param in func_type.args.params:
                if isinstance(param, c_ast.Decl) and param.name:
                    param_names.add(param.name)
        for node in iter_nodes(func_def.body):
            if not (
                isinstance(node, c_ast.FuncCall)
                and isinstance(node.name, c_ast.ID)
                and node.name.name == "free"
            ):
                continue
            args = self._call_args(node)
            if not args:
                continue
            arg = unwrap_node(args[0])
            if isinstance(arg, c_ast.ID):
                return {
                    "param": arg.name,
                    "free_loc": self.located(node.coord),
                    "direct_param": arg.name in param_names,
                }
            return {
                "param": self.expr_text(args[0]),
                "free_loc": self.located(node.coord),
                "direct_param": False,
            }
        return None

    def _classify_exit(self, record, func_name):
        events = record["events"]
        unknown_events = [event for event in events if event["status"] == "unknown"]
        proven_events = [event for event in events if event["status"] == "proven"]
        reasons = list(record["limitations"])

        if record["may_events"]:
            reasons.append("条件分支中存在可能执行的清理动作，该出口的清理次数不能静态确定")

        if unknown_events or reasons:
            verdict = "INSUFFICIENT_EVIDENCE"
            count = None
            for event in unknown_events:
                if event.get("reason"):
                    reasons.append(f"[{event['loc']}] {event['reason']}")
        else:
            count = len(proven_events)
            if count == 0:
                verdict = "NOT_OWNED" if record["guards"] else "ZERO_CLEANUP"
            elif count == 1:
                verdict = "EXACTLY_ONE"
            else:
                verdict = "MULTIPLE_CLEANUP"

        evidence = []
        for event in events:
            evidence.extend(event.get("evidence", []))
        for event in record["may_events"]:
            evidence.extend(event.get("evidence", []))

        headline = self._headline(verdict, record, proven_events, unknown_events)
        meta = VERDICT_META[verdict]
        return {
            "file": self.file_label,
            "path": str(self.path),
            "line": record["line"],
            "col": record["col"],
            "loc": record["loc"],
            "function": func_name,
            "exit_kind": record["exit_kind"],
            "verdict": verdict,
            "verdict_zh": meta["zh"],
            "severity": meta["severity"],
            "cleanup_count": len(proven_events) if verdict != "INSUFFICIENT_EVIDENCE" else None,
            "headline": headline,
            "reasons": reasons,
            "evidence": evidence,
            "events": events,
        }

    def _headline(self, verdict, record, proven_events, unknown_events):
        exit_label = f"{record['exit_kind']}@{record['loc']}"
        if verdict == "EXACTLY_ONE":
            event = proven_events[0]
            mechanism = {
                "manual_free": f"人工 free({event.get('target')})",
                "manual_wrapper": f"人工释放包装 {event.get('callee')}",
                "delegated": f"委托回调 {event.get('callee')}",
            }.get(event["kind"], event["kind"])
            return f"{exit_label}：恰一次清理 — {mechanism}，证据链闭合"
        if verdict == "MULTIPLE_CLEANUP":
            chain = " + ".join(event["loc"] for event in proven_events)
            return f"{exit_label}：{len(proven_events)} 次清理（{chain}），同一缓冲被重复释放"
        if verdict == "ZERO_CLEANUP":
            return f"{exit_label}：路径上零次清理，审计缓冲在该出口泄漏"
        if verdict == "NOT_OWNED":
            return f"{exit_label}：分配失败守卫出口，缓冲未取得所有权，无需清理"
        reason = unknown_events[0]["reason"] if unknown_events else "控制流超出建模子集"
        return f"{exit_label}：缺证 — {reason}"


def review_paths(source_paths):
    files = []
    diagnostics = []
    for source in source_paths:
        try:
            review = FileReview(source)
            review.review()
        except Exception as exc:
            files.append(
                {
                    "path": str(Path(source).resolve()),
                    "file": Path(source).name,
                    "contracts": [],
                    "functions_reviewed": [],
                    "diagnostics": [],
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            continue
        files.append(
            {
                "path": str(Path(source).resolve()),
                "file": review.file_label,
                "contracts": review.contracts,
                "functions_reviewed": review.reviewed_functions,
                "diagnostics": review.diagnostics,
            }
        )
        diagnostics.extend(review.diagnostics)
    by_verdict = {code: 0 for code in VERDICT_META}
    for diagnostic in diagnostics:
        by_verdict[diagnostic["verdict"]] += 1
    return {
        "tool": "audit_review.py",
        "scope": "procedure-local bounded evidence review",
        "contract_marker": CONTRACT_MARKER,
        "files": files,
        "summary": {"total_exits": len(diagnostics), "by_verdict": by_verdict},
    }


def render_text_report(result):
    lines = []
    for file_result in result["files"]:
        if file_result.get("error"):
            lines.append(f"ERROR {file_result['file']}: {file_result['error']}")
            continue
        lines.append(f"== {file_result['file']} ==")
        for contract in file_result["contracts"]:
            first_line = contract["text"].splitlines()[0][:80]
            refs = ",".join(f"{ref['base']}.{ref['field']}" for ref in contract["refs"])
            lines.append(f"  contract@{contract['line']} refs={refs}  {first_line}")
        for diag in file_result["diagnostics"]:
            count = diag["cleanup_count"]
            count_text = "?" if count is None else str(count)
            lines.append(
                f"DIAG {diag['loc']} [{diag['verdict']}] func={diag['function']} "
                f"exit={diag['exit_kind']} count={count_text} :: {diag['headline']}"
            )
            for reason in diag["reasons"]:
                lines.append(f"    reason: {reason}")
    summary = result["summary"]
    counts = " ".join(f"{code}={summary['by_verdict'][code]}" for code in VERDICT_META)
    lines.append(f"SUMMARY {counts} total={summary['total_exits']}")
    return "\n".join(lines)


def md_escape(cell):
    return str(cell).replace("|", "\\|").replace("\n", "<br>")


def render_markdown(result):
    lines = [
        "# 临时审计缓冲清理回调：限定过程 C 静态审查报告",
        "",
        f"- 审查器：{BT}audit_cleanup_review/audit_review.py{BT}（基于仓库内 pycparser AST）",
        f"- 回调合同标记：{BT}{CONTRACT_MARKER}{BT}（普通源码注释，无额外标注）",
        "- 证据规则：明示合同 + 可证明字段绑定 + 回调体内 free 证据；",
        "  目标不可证明时一律判定 INSUFFICIENT_EVIDENCE（缺证）",
        "",
        "## 判定口径",
        "",
        "| 判定 | 含义 | 级别 |",
        "| --- | --- | --- |",
    ]
    for code, meta in VERDICT_META.items():
        lines.append(f"| {BT}{code}{BT} | {meta['zh']} | {meta['severity']} |")
    lines += ["", "## 汇总", "", "| 判定 | 出口数 |", "| --- | --- |"]
    for code, count in result["summary"]["by_verdict"].items():
        lines.append(f"| {BT}{code}{BT} | {count} |")
    lines.append(f"| **合计** | **{result['summary']['total_exits']}** |")

    for file_result in result["files"]:
        lines += ["", f"## 样本 {BT}{file_result['file']}{BT}", ""]
        if file_result.get("error"):
            lines.append(f"> 该文件处理失败，未产出诊断：{file_result['error']}")
            lines.append("")
            continue
        if file_result["contracts"]:
            lines.append("明示回调合同（源码注释摘录）：")
            lines.append("")
            for contract in file_result["contracts"]:
                excerpt = "\n".join(contract["text"].splitlines()[:6])
                lines.append(f"{FENCE}c\n{excerpt}\n{FENCE}")
        reviewed = (BT + ", " + BT).join(file_result["functions_reviewed"])
        lines.append(f"审查过程：{BT}{reviewed}{BT}")
        lines.append("")
        lines.append("| 出口位置 | 出口类型 | 判定 | 清理次数 | 诊断与证据链 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for diag in file_result["diagnostics"]:
            evidence = list(diag["evidence"])
            for reason in diag["reasons"]:
                if reason not in evidence:
                    evidence.append(f"原因：{reason}")
            detail = diag["headline"]
            if evidence:
                detail += "<br>" + "<br>".join(f"- {item}" for item in evidence)
            count = diag["cleanup_count"]
            count_text = "缺证" if count is None else str(count)
            location_cell = md_escape(f"{BT}{diag['loc']}{BT}")
            verdict_cell = f"{BT}{diag['verdict']}{BT} {diag['verdict_zh']}"
            lines.append(
                "| "
                + location_cell
                + " | " + diag["exit_kind"]
                + " | " + verdict_cell
                + " | " + count_text
                + " | " + md_escape(detail)
                + " |"
            )
        lines.append("")
    lines += [
        "## 复现方式",
        "",
        FENCE + "sh",
        "cd audit_cleanup_review",
        "./run_review.sh",
        "# 或：../.venv/bin/python audit_review.py samples/*.c --md review_report.md --json review_result.json",
        FENCE,
        "",
    ]
    return "\n".join(lines)


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        description="限定过程的 C 审计缓冲清理回调静态审查器",
    )
    parser.add_argument("sources", nargs="+", help="待审查的普通 C 源文件")
    parser.add_argument("--json", dest="json_out", help="把结构化结果写入 JSON 文件")
    parser.add_argument("--md", dest="md_out", help="把 Markdown 报告写入文件")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="存在 ZERO/MULTIPLE/INSUFFICIENT 诊断时以非零码退出",
    )
    args = parser.parse_args(argv)

    result = review_paths(args.sources)
    print(render_text_report(result))

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(result), encoding="utf-8")

    if any(file_result.get("error") for file_result in result["files"]):
        return 2

    if args.strict and any(
        diag["verdict"] in {"ZERO_CLEANUP", "MULTIPLE_CLEANUP", "INSUFFICIENT_EVIDENCE"}
        for file_result in result["files"]
        for diag in file_result["diagnostics"]
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

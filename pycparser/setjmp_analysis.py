"""Read-only analysis of local state across setjmp/longjmp transfers.

The analyzer does not rewrite C AST nodes. Modified non-volatile automatic
variables are reported as stale after a jump back, while volatile or static
state remains stable. Control transfers that this syntactic analysis cannot
model are reported separately as unknown.
"""

from dataclasses import dataclass

from . import c_ast
from .c_parser import CParser


CHECKPOINT_CALLS = frozenset({"setjmp", "_setjmp", "__sigsetjmp"})
NON_LOCAL_RETURN_CALLS = frozenset({"longjmp", "_longjmp", "__longjmp", "siglongjmp"})
MUTATING_UNARY_OPS = frozenset({"++", "--", "p++", "p--"})


@dataclass(frozen=True)
class SourcePosition:
    file: str | None
    line: int | None
    column: int | None

    @classmethod
    def from_node(cls, node: c_ast.Node) -> "SourcePosition":
        coord = node.coord
        if coord is None:
            return cls(None, None, None)
        return cls(coord.file, coord.line, coord.column)


@dataclass(frozen=True)
class LocalVariable:
    name: str
    volatile: bool
    static: bool
    automatic: bool
    declaration: c_ast.Decl

    @property
    def stable(self) -> bool:
        return self.volatile or self.static


@dataclass(frozen=True)
class Checkpoint:
    function: str
    environment: str
    call: c_ast.FuncCall
    position: SourcePosition
    handler: c_ast.Node | None


@dataclass(frozen=True)
class NonLocalReturn:
    function: str
    environment: str | None
    call: c_ast.FuncCall
    position: SourcePosition
    checkpoint: Checkpoint | None


@dataclass(frozen=True)
class VariableState:
    variable: LocalVariable
    checkpoint: Checkpoint
    jump: NonLocalReturn
    modifications: tuple[c_ast.Node, ...]
    state: str
    reason: str


@dataclass(frozen=True)
class UnknownTransfer:
    function: str
    node: c_ast.Node
    position: SourcePosition
    reason: str


@dataclass(frozen=True)
class AnalysisResult:
    checkpoints: tuple[Checkpoint, ...]
    jumps: tuple[NonLocalReturn, ...]
    stale_variables: tuple[VariableState, ...]
    stable_variables: tuple[VariableState, ...]
    unknown_transfers: tuple[UnknownTransfer, ...]

    @property
    def untrusted_variables(self) -> tuple[str, ...]:
        return tuple(item.variable.name for item in self.stale_variables)


def analyze_c_source(source: str, filename: str = "<source>") -> AnalysisResult:
    return analyze_ast(CParser().parse(source, filename))


def analyze_ast(ast: c_ast.FileAST) -> AnalysisResult:
    checkpoints = []
    jumps = []
    stale_variables = []
    stable_variables = []
    unknown_transfers = []

    function_pointer_typedefs = frozenset(
        {
            node.name
            for node in ast.ext
            if isinstance(node, c_ast.Typedef) and _contains_function_pointer(node.type)
        }
    )

    for function in (node for node in ast.ext if isinstance(node, c_ast.FuncDef)):
        analyzer = _FunctionAnalyzer(function, function_pointer_typedefs)
        checkpoints.extend(analyzer.checkpoints)
        jumps.extend(analyzer.jumps)
        stale_variables.extend(analyzer.stale_variables)
        stable_variables.extend(analyzer.stable_variables)
        unknown_transfers.extend(analyzer.unknown_transfers)

    return AnalysisResult(
        tuple(checkpoints),
        tuple(jumps),
        tuple(stale_variables),
        tuple(stable_variables),
        tuple(unknown_transfers),
    )


class _FunctionAnalyzer:
    def __init__(
        self, function: c_ast.FuncDef, function_pointer_typedefs: frozenset[str]
    ):
        self.function = _function_name(function)
        self.order, self.parents = _collect_nodes(function)
        self.indices = {node: index for index, node in enumerate(self.order)}
        self.locals = self._collect_locals(function)
        self.aliases = self._collect_aliases()
        self.function_pointer_names = self._collect_function_pointer_names(
            function, function_pointer_typedefs
        )
        self.checkpoints = []
        self.jumps = []
        self.unknown_transfers = []

        self._collect_transfers(function)
        self.stale_variables, self.stable_variables = self._classify_variables()

    def _collect_locals(self, function: c_ast.FuncDef) -> dict[str, LocalVariable]:
        locals_ = {}
        for decl in function.param_decls or []:
            if decl.name and isinstance(
                decl.type, (c_ast.TypeDecl, c_ast.PtrDecl, c_ast.ArrayDecl)
            ):
                locals_[decl.name] = _local_variable(decl)
        for node in self.order:
            if not isinstance(node, c_ast.Decl) or not node.name:
                continue
            if not isinstance(
                node.type, (c_ast.TypeDecl, c_ast.PtrDecl, c_ast.ArrayDecl)
            ):
                continue
            locals_[node.name] = _local_variable(node)
        return locals_

    def _collect_aliases(self) -> dict[str, str]:
        aliases = {}
        for node in self.order:
            if isinstance(node, c_ast.Decl) and node.name and node.init is not None:
                target = _address_taken_local(node.init)
                if target is not None and target in self.locals:
                    aliases[node.name] = target
            elif isinstance(node, c_ast.Assignment):
                target = _address_taken_local(node.rvalue)
                alias = _root_identifier(node.lvalue)
                if target is not None and alias is not None and target in self.locals:
                    aliases[alias] = target
        return aliases

    def _collect_transfers(self, function: c_ast.FuncDef) -> None:
        checkpoint_by_env: dict[str, Checkpoint] = {}

        for node in self.order:
            if isinstance(node, c_ast.Goto):
                self._unknown(node, f"unsupported goto transfer to label {node.name!r}")
                continue

            if not isinstance(node, c_ast.FuncCall):
                continue

            call_name = _direct_call_name(node)
            if call_name is None or call_name in self.function_pointer_names:
                self._unknown(
                    node, "indirect function call may perform a non-local return"
                )
                self._collect_address_arguments(node)
                continue

            if call_name in CHECKPOINT_CALLS:
                environment = _single_id_argument(node)
                if environment is None:
                    self._unknown(node, f"unsupported {call_name} environment argument")
                    continue
                if environment in checkpoint_by_env:
                    self._unknown(
                        node,
                        f"multiple checkpoints for environment {environment!r}",
                    )
                    continue
                checkpoint = Checkpoint(
                    function=self.function,
                    environment=environment,
                    call=node,
                    position=SourcePosition.from_node(node),
                    handler=self._error_handler(node),
                )
                self.checkpoints.append(checkpoint)
                checkpoint_by_env[environment] = checkpoint
                continue

            if call_name in NON_LOCAL_RETURN_CALLS:
                environment = _first_id_argument(node)
                checkpoint = (
                    checkpoint_by_env.get(environment)
                    if environment is not None
                    else None
                )
                jump = NonLocalReturn(
                    function=self.function,
                    environment=environment,
                    call=node,
                    position=SourcePosition.from_node(node),
                    checkpoint=checkpoint,
                )
                self.jumps.append(jump)
                if environment is None:
                    self._unknown(node, f"unsupported {call_name} environment argument")
                elif checkpoint is None:
                    self._unknown(
                        node, f"no visible checkpoint for environment {environment!r}"
                    )
                continue

            self._collect_address_arguments(node)

    def _classify_variables(self) -> tuple[list[VariableState], list[VariableState]]:
        stale = []
        stable = []

        for jump in self.jumps:
            checkpoint = jump.checkpoint
            if checkpoint is None or checkpoint.handler is None:
                if checkpoint is not None and checkpoint.handler is None:
                    self._unknown(
                        checkpoint.call,
                        "checkpoint is not in a supported error-handling condition",
                    )
                continue

            start = self.indices[checkpoint.call]
            end = self.indices[jump.call]
            if any(
                start < self.indices[unknown.node] < end
                for unknown in self.unknown_transfers
                if unknown.function == self.function and unknown.node in self.indices
            ):
                continue

            for node in self.order[start:end]:
                target = _dereferenced_alias_target(node, self.aliases)
                if target is not None and target in self.locals:
                    self._unknown(
                        node,
                        f"automatic variable {target!r} may be modified through a pointer alias",
                    )
            if any(
                start < self.indices[unknown.node] < end
                for unknown in self.unknown_transfers
                if unknown.function == self.function and unknown.node in self.indices
            ):
                continue

            for node in self.order:
                if not isinstance(node, c_ast.Decl) or node.name not in self.locals:
                    continue
                variable = self.locals[node.name]
                if variable.automatic and start < self.indices[node] < end:
                    self._unknown(
                        node,
                        (
                            f"automatic variable {node.name!r} is declared after the"
                            " checkpoint and has no value after a jump back"
                        ),
                    )
            if any(
                start < self.indices[unknown.node] < end
                for unknown in self.unknown_transfers
                if unknown.function == self.function and unknown.node in self.indices
            ):
                continue

            handler_reads = _collect_reads(checkpoint.handler)
            modifications = {}
            for node in self.order:
                name = _modified_local(node)
                if name is None or name not in self.locals:
                    continue
                if start < self.indices[node] < end:
                    modifications.setdefault(name, []).append(node)

            for name, nodes in modifications.items():
                if name not in handler_reads:
                    continue
                variable = self.locals[name]
                state = VariableState(
                    variable=variable,
                    checkpoint=checkpoint,
                    jump=jump,
                    modifications=tuple(nodes),
                    state="stable" if variable.stable else "stale",
                    reason=_stable_reason(variable),
                )
                if variable.stable:
                    stable.append(state)
                else:
                    stale.append(state)

        return stale, stable

    def _error_handler(self, call: c_ast.FuncCall) -> c_ast.Node | None:
        parent = self.parents.get(call)
        while parent is not None:
            if isinstance(parent, c_ast.If) and _contains(parent.cond, call):
                return parent.iftrue
            if isinstance(
                parent, (c_ast.While, c_ast.DoWhile, c_ast.For)
            ) and _contains(getattr(parent, "cond", None), call):
                return parent.stmt
            parent = self.parents.get(parent)
        return None

    def _collect_address_arguments(self, call: c_ast.FuncCall) -> None:
        for argument in _call_arguments(call):
            name = _address_taken_local(argument)
            if name is None and isinstance(argument, c_ast.ID):
                name = self.aliases.get(argument.name)
            if name is not None and name in self.locals:
                self._unknown(
                    call,
                    f"call may modify automatic variable {name!r} through its address",
                )

    def _unknown(self, node: c_ast.Node, reason: str) -> None:
        unknown = UnknownTransfer(
            function=self.function,
            node=node,
            position=SourcePosition.from_node(node),
            reason=reason,
        )
        if unknown not in self.unknown_transfers:
            self.unknown_transfers.append(unknown)

    def _collect_function_pointer_names(
        self, function: c_ast.FuncDef, function_pointer_typedefs: frozenset[str]
    ) -> set[str]:
        names = set()
        for node in self.order:
            if not isinstance(node, c_ast.Decl) or not node.name:
                continue
            if _contains_function_pointer(node.type) or _uses_function_pointer_typedef(
                node.type, function_pointer_typedefs
            ):
                names.add(node.name)
        for decl in function.param_decls or []:
            if decl.name and (
                _contains_function_pointer(decl.type)
                or _uses_function_pointer_typedef(decl.type, function_pointer_typedefs)
            ):
                names.add(decl.name)
        return names


def _collect_nodes(
    root: c_ast.Node,
) -> tuple[list[c_ast.Node], dict[c_ast.Node, c_ast.Node]]:
    order = []
    parents = {}

    def walk(node: c_ast.Node) -> None:
        order.append(node)
        for _, child in node.children():
            parents[child] = node
            walk(child)

    walk(root)
    return order, parents


def _function_name(function: c_ast.FuncDef) -> str:
    return function.decl.name or "<anonymous>"


def _is_volatile_declaration(decl: c_ast.Decl) -> bool:
    node = decl.type
    if isinstance(node, (c_ast.TypeDecl, c_ast.PtrDecl)):
        return "volatile" in node.quals
    while hasattr(node, "type"):
        node = node.type
        if isinstance(node, c_ast.TypeDecl):
            return "volatile" in node.quals
    return False


def _local_variable(decl: c_ast.Decl) -> LocalVariable:
    is_static = "static" in decl.storage
    is_extern = "extern" in decl.storage
    return LocalVariable(
        name=decl.name,
        volatile=_is_volatile_declaration(decl),
        static=is_static,
        automatic=not is_static and not is_extern,
        declaration=decl,
    )


def _contains_function_pointer(node: c_ast.Node | None) -> bool:
    if node is None:
        return False
    if isinstance(node, c_ast.FuncDecl):
        return True
    return any(_contains_function_pointer(child) for _, child in node.children())


def _uses_function_pointer_typedef(
    node: c_ast.Node | None, function_pointer_typedefs: frozenset[str]
) -> bool:
    if node is None:
        return False
    if isinstance(node, c_ast.IdentifierType):
        return bool(function_pointer_typedefs.intersection(node.names))
    return any(
        _uses_function_pointer_typedef(child, function_pointer_typedefs)
        for _, child in node.children()
    )


def _direct_call_name(call: c_ast.FuncCall) -> str | None:
    if isinstance(call.name, c_ast.ID):
        return call.name.name
    return None


def _call_arguments(call: c_ast.FuncCall) -> tuple[c_ast.Node, ...]:
    if call.args is None:
        return ()
    return tuple(call.args.exprs)


def _single_id_argument(call: c_ast.FuncCall) -> str | None:
    arguments = _call_arguments(call)
    if len(arguments) != 1 or not isinstance(arguments[0], c_ast.ID):
        return None
    return arguments[0].name


def _first_id_argument(call: c_ast.FuncCall) -> str | None:
    arguments = _call_arguments(call)
    if len(arguments) < 2 or not isinstance(arguments[0], c_ast.ID):
        return None
    return arguments[0].name


def _modified_local(node: c_ast.Node) -> str | None:
    if isinstance(node, c_ast.Assignment):
        return _root_identifier(node.lvalue)
    if isinstance(node, c_ast.UnaryOp) and node.op in MUTATING_UNARY_OPS:
        return _root_identifier(node.expr)
    return None


def _dereferenced_alias_target(node: c_ast.Node, aliases: dict[str, str]) -> str | None:
    if isinstance(node, c_ast.Assignment):
        return _dereferenced_identifier(node.lvalue, aliases)
    if isinstance(node, c_ast.UnaryOp) and node.op in MUTATING_UNARY_OPS:
        return _dereferenced_identifier(node.expr, aliases)
    return None


def _dereferenced_identifier(node: c_ast.Node, aliases: dict[str, str]) -> str | None:
    if isinstance(node, c_ast.UnaryOp) and node.op == "*":
        name = _root_identifier(node.expr)
        return aliases.get(name) if name is not None else None
    return None


def _root_identifier(node: c_ast.Node | None) -> str | None:
    while isinstance(node, (c_ast.ArrayRef, c_ast.StructRef)):
        node = node.name
    if isinstance(node, c_ast.ID):
        return node.name
    return None


def _address_taken_local(node: c_ast.Node) -> str | None:
    if isinstance(node, c_ast.UnaryOp) and node.op == "&":
        return _root_identifier(node.expr)
    return None


def _contains(container: c_ast.Node | None, target: c_ast.Node) -> bool:
    if container is None:
        return False
    for node in _collect_nodes(container)[0]:
        if node is target:
            return True
    return False


def _collect_reads(root: c_ast.Node) -> set[str]:
    reads = set()

    def walk(node: c_ast.Node, lvalue: bool = False) -> None:
        if isinstance(node, c_ast.Assignment):
            walk(node.rvalue)
            _walk_lvalue(node.lvalue)
            return
        if isinstance(node, c_ast.UnaryOp) and node.op in MUTATING_UNARY_OPS:
            name = _root_identifier(node.expr)
            if name is not None:
                reads.add(name)
            return
        if isinstance(node, c_ast.ID) and not lvalue:
            reads.add(node.name)
            return
        for _, child in node.children():
            walk(child, lvalue)

    def _walk_lvalue(node: c_ast.Node) -> None:
        name = _root_identifier(node)
        if name is not None:
            reads.add(name)
        if isinstance(node, c_ast.ArrayRef) and node.subscript is not None:
            walk(node.subscript)

    walk(root)
    return reads


def _stable_reason(variable: LocalVariable) -> str:
    reasons = []
    if variable.volatile:
        reasons.append("volatile-qualified automatic storage")
    if variable.static:
        reasons.append("static storage duration")
    return ", ".join(reasons) or "modified non-volatile automatic variable"

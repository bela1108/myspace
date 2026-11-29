#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast

from . import base


_FUNCTION_TYPES = (ast.FunctionDef,) + (
    (ast.AsyncFunctionDef,) if hasattr(ast, 'AsyncFunctionDef') else ()
)
_FOR_TYPES = (ast.For,) + (
    (ast.AsyncFor,) if hasattr(ast, 'AsyncFor') else ()
)
_WITH_TYPES = (ast.With,) + (
    (ast.AsyncWith,) if hasattr(ast, 'AsyncWith') else ()
)
_STR_TYPES = (ast.Str,) + (
    (ast.Constant,) if hasattr(ast, 'Constant') else ()
)


class BadUnguardedConfigUseLinter(base.BaseLinter):
    """This linter tracks configs produced by a configurable factory and
    verifies that a configurable guard call is provably applied before the
    config can reach a review run.

    Many plain generation scripts assume a guard (e.g. an internal review
    flag) is enabled, while a factory actually builds fresh configs with a
    different default. This rule tracks, per scope:

    * factory calls using defaults (factory default)
    * factory calls with explicit overrides (explicit override)
    * scope-local rebinding of the factory or wrapper name (shadowed)
    * determinable wrapper functions that simply return the factory call
      (via wrapper)

    A guard call on a name with no provable call relation to the factory is
    reported as unknown.

    The factory and guard call are configurable by subclassing and
    overriding factory_name and guard_name.
    """
    off_by_default = False

    _code = 'DUO139'
    _error_tmpl = (
        'DUO139 unguarded config from factory "{factory}" ({category}) '
        'may reach the review run without "{guard}()"'
    )
    _guard_error_tmpl = (
        'DUO139 guard call "{guard}()" has {category} provenance '
        'and may not affect the review run'
    )

    factory_name = 'make_review_config'
    guard_name = 'enable_internal_review'

    _DEFAULT = 'factory default'
    _OVERRIDE = 'explicit override'
    _WRAPPER_DEFAULT = 'factory default via wrapper'
    _WRAPPER_OVERRIDE = 'explicit override via wrapper'
    _SHADOWED = 'shadowed'
    _UNKNOWN = 'unknown'

    def visit_Module(self, node):
        self._wrappers = self._find_wrappers(node)
        self._analyze_scope(node.body, [])
        self.results.sort(
            key=lambda result: (result.lineno, result.col_offset)
        )

    def _find_wrappers(self, module_node):
        wrappers = {}
        for node in module_node.body:
            if not isinstance(node, ast.FunctionDef):
                continue
            inner_call = self._wrapper_return_call(node)
            if inner_call is None:
                continue
            wrappers[node.name] = (
                self._WRAPPER_OVERRIDE
                if (inner_call.args or inner_call.keywords)
                else self._WRAPPER_DEFAULT
            )
        return wrappers

    def _wrapper_return_call(self, function_node):
        if self.factory_name in self._arg_names(function_node):
            return None

        body = function_node.body
        if (body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, _STR_TYPES)):
            body = body[1:]

        if len(body) != 1 or not isinstance(body[0], ast.Return):
            return None

        value = body[0].value
        if not (isinstance(value, ast.Call)
                and isinstance(value.func, ast.Name)
                and value.func.id == self.factory_name):
            return None

        return value

    def _analyze_scope(self, body, arg_names):
        bindings = set(arg_names)
        self._collect_bindings(body, bindings)

        provenance = {}
        guarded = set()

        for statement in body:
            self._process_statement(statement, bindings, provenance, guarded)

        for name, category_node in provenance.items():
            category, node = category_node
            if category != self._SHADOWED and name not in guarded:
                self.results.append(
                    base.Flake8Result(
                        lineno=node.lineno,
                        col_offset=node.col_offset,
                        message=self._error_tmpl.format(
                            factory=self.factory_name,
                            guard=self.guard_name,
                            category=category,
                        ),
                    )
                )

    def _collect_bindings(self, statements, out):
        for statement in statements:
            if isinstance(statement, _FUNCTION_TYPES):
                # A determinable wrapper's own definition does not shadow
                # the wrapper; only rebinding it to something else does.
                if not (statement.name in self._wrappers
                        and self._wrapper_return_call(statement) is not None):
                    out.add(statement.name)
            elif isinstance(statement, ast.ClassDef):
                out.add(statement.name)
            elif isinstance(statement, ast.Assign):
                for target in statement.targets:
                    self._target_names(target, out)
            elif isinstance(statement, (ast.AnnAssign, ast.AugAssign)):
                self._target_names(statement.target, out)
            elif isinstance(statement, _FOR_TYPES):
                self._target_names(statement.target, out)
                self._collect_bindings(statement.body, out)
                self._collect_bindings(statement.orelse, out)
            elif isinstance(statement, (ast.If, ast.While)):
                self._collect_bindings(statement.body, out)
                self._collect_bindings(statement.orelse, out)
            elif isinstance(statement, _WITH_TYPES):
                items = getattr(statement, 'items', None)
                if items is None:
                    items = [statement]
                for item in items:
                    if item.optional_vars is not None:
                        self._target_names(item.optional_vars, out)
                self._collect_bindings(statement.body, out)
            elif isinstance(statement, ast.Try):
                self._collect_bindings(statement.body, out)
                for handler in statement.handlers:
                    if handler.name:
                        if isinstance(handler.name, ast.Name):
                            out.add(handler.name.id)
                        else:
                            out.add(handler.name)
                    self._collect_bindings(handler.body, out)
                self._collect_bindings(statement.orelse, out)
                self._collect_bindings(statement.finalbody, out)

    def _target_names(self, target, out):
        if isinstance(target, ast.Name):
            out.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._target_names(element, out)
        elif hasattr(ast, 'Starred') and isinstance(target, ast.Starred):
            self._target_names(target.value, out)

    def _process_statement(self, statement, bindings, provenance, guarded):
        if isinstance(statement, _FUNCTION_TYPES):
            self._analyze_scope(statement.body, self._arg_names(statement))
        elif isinstance(statement, ast.ClassDef):
            for inner in statement.body:
                if isinstance(inner, _FUNCTION_TYPES):
                    self._analyze_scope(inner.body, self._arg_names(inner))
        elif isinstance(statement, ast.Assign):
            self._handle_assign(statement.targets, statement.value,
                                bindings, provenance)
        elif isinstance(statement, ast.AnnAssign):
            if statement.value is not None:
                self._handle_assign([statement.target], statement.value,
                                    bindings, provenance)
        elif isinstance(statement, ast.AugAssign):
            names = set()
            self._target_names(statement.target, names)
            for name in names:
                provenance.pop(name, None)
        elif (isinstance(statement, ast.Expr)
                and isinstance(statement.value, ast.Call)):
            self._handle_call(statement.value, provenance, guarded)
        elif (isinstance(statement, ast.Return)
                and isinstance(statement.value, ast.Call)):
            self._handle_call(statement.value, provenance, guarded)
        elif isinstance(statement, (ast.If, ast.While)):
            for inner in statement.body + statement.orelse:
                self._process_statement(inner, bindings, provenance, guarded)
        elif isinstance(statement, _FOR_TYPES):
            for inner in statement.body + statement.orelse:
                self._process_statement(inner, bindings, provenance, guarded)
        elif isinstance(statement, _WITH_TYPES):
            for inner in statement.body:
                self._process_statement(inner, bindings, provenance, guarded)
        elif isinstance(statement, ast.Try):
            for inner in statement.body + statement.orelse + statement.finalbody:
                self._process_statement(inner, bindings, provenance, guarded)
            for handler in statement.handlers:
                for inner in handler.body:
                    self._process_statement(inner, bindings, provenance, guarded)

    def _handle_assign(self, targets, value, bindings, provenance):
        names = set()
        for target in targets:
            self._target_names(target, names)

        category = None
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
            callee = value.func.id
            if callee == self.factory_name:
                if callee in bindings:
                    category = self._SHADOWED
                elif value.args or value.keywords:
                    category = self._OVERRIDE
                else:
                    category = self._DEFAULT
            elif callee in self._wrappers:
                if callee in bindings:
                    category = self._SHADOWED
                else:
                    category = self._wrappers[callee]

        for name in names:
            if category is None:
                provenance.pop(name, None)
            else:
                provenance[name] = (category, value)

    def _handle_call(self, call, provenance, guarded):
        function = call.func
        if not (isinstance(function, ast.Attribute)
                and function.attr == self.guard_name
                and isinstance(function.value, ast.Name)):
            return

        name = function.value.id
        if name in provenance:
            category = provenance[name][0]
            if category == self._SHADOWED:
                self._guard_result(call, self._SHADOWED)
            else:
                guarded.add(name)
        else:
            self._guard_result(call, self._UNKNOWN)

    def _guard_result(self, node, category):
        self.results.append(
            base.Flake8Result(
                lineno=node.lineno,
                col_offset=node.col_offset,
                message=self._guard_error_tmpl.format(
                    factory=self.factory_name,
                    guard=self.guard_name,
                    category=category,
                ),
            )
        )

    def _arg_names(self, function_node):
        arguments = function_node.args

        def arg_name(argument):
            return argument.arg if hasattr(argument, 'arg') else argument.id

        names = [arg_name(argument) for argument in arguments.args]
        names += [
            arg_name(argument)
            for argument in getattr(arguments, 'posonlyargs', [])
        ]
        names += [
            arg_name(argument)
            for argument in getattr(arguments, 'kwonlyargs', [])
        ]
        for variadic in (arguments.vararg, arguments.kwarg):
            if variadic is None:
                continue
            names.append(
                variadic.arg if hasattr(variadic, 'arg') else variadic
            )

        return names

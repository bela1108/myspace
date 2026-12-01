#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import ast
import collections

from . import base
from .. import tree


# Configuration key names that carry a certificate verification mode. The
# canonical call-site keyword names ("verify" for "requests" and "cert_reqs"
# for "urllib3") are included along with common layered-config aliases.
_VERIFY_KEY_NAMES = frozenset((
    'verify',
    'tls_verify',
    'ssl_verify',
    'verify_cert',
    'verify_certificate',
    'certificate_verify',
))
_CERT_REQS_KEY_NAMES = frozenset((
    'cert_reqs',
    'cert_requirements',
    'ssl_cert_reqs',
))
_VERIFICATION_KEY_NAMES = _VERIFY_KEY_NAMES | _CERT_REQS_KEY_NAMES

# Terminal string values for certificate verification modes.
_STRICT_CERT_STRINGS = frozenset(('CERT_REQUIRED', 'REQUIRED'))
_DISABLED_CERT_STRINGS = frozenset(('CERT_NONE', 'NONE'))
_DISABLED_CERT_STRINGS = frozenset(('CERT_NONE', 'NONE'))

# HTTP client call sites that accept a certificate verification mode.
_REQUESTS_SINKS = (
    'requests.request',
    'requests.get',
    'requests.options',
    'requests.head',
    'requests.post',
    'requests.put',
    'requests.patch',
    'requests.delete',
)
_URLLIB3_SINKS = (
    'urllib3.PoolManager',
    'urllib3.ProxyManager',
    'urllib3.HTTPSConnectionPool',
    'urllib3.connection_from_url',
    'urllib3.proxy_from_url',
)

_SINK_KEYWORDS = dict(
    [(path, 'verify') for path in _REQUESTS_SINKS]
    + [(path, 'cert_reqs') for path in _URLLIB3_SINKS]
)

_MISSING = object()

_SourceRecord = collections.namedtuple(
    '_SourceRecord',
    ['anchor', 'key', 'rhs', 'scope', 'path']
)


def _string_constant(node):
    """Return the string value of a string literal node across Python versions."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Str):  # Python < 3.8
        return node.s
    return None


def _literal_value(node):
    """Return the Python value of a literal node, or ``_MISSING``."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Str):  # Python < 3.8
        return node.s
    if isinstance(node, ast.Num):  # Python < 3.8
        return node.n
    if isinstance(node, ast.NameConstant):  # Python < 3.8
        return node.value
    return _MISSING


def _subscript_key(node):
    """Return the static string key of a subscript node, if any."""
    slice_node = node.slice
    if isinstance(slice_node, ast.Index):  # Python < 3.9
        slice_node = slice_node.value
    return _string_constant(slice_node)


class _CertVerificationProvenanceAnalyzer(object):
    """Trace certificate verification modes from HTTP sinks back to sources.

    The analyzer is intentionally single-module and syntactic, matching
    Dlint's AST-only design. It follows the three indirection shapes called
    out by the release policy:

    * construction-time defaults (constructor parameters and ``self.verify``
      assignments seeded from layered configuration);
    * decorator injection (a decorator factory wrapper that writes the
      verification keyword into the forwarded ``kwargs`` mapping);
    * local assignment aliases (``verify_mode = config['verify']``).

    Findings are anchored at the configuration source record so diagnostics
    point at the layer that must be corrected or explicitly approved.
    """

    def __init__(self, namespace):
        self.namespace = namespace
        self.findings = []
        self._seen_anchors = set()

        # id(scope node) -> {variable name: [_SourceRecord]}
        # Every plain-name assignment is tracked so arbitrary local aliases
        # (e.g. ``mode = config['verify']``) are followed to their source.
        self.name_assignments = {}
        # id(scope node) -> {variable name: [ast.Dict]}
        self.dict_variables = {}
        # id(dict node) -> {string key: (key node, value node)}
        self.dict_entries = {}
        # "self.verify" style attribute path -> _SourceRecord
        self.attribute_records = {}
        # id(function node) -> {parameter name: (default node, arg node)}
        self.parameter_defaults = {}
        # function name -> [FunctionDef/AsyncFunctionDef]
        self.functions_by_name = collections.defaultdict(list)

    def analyze(self, module):
        self._assign_parents(module)

        for node in ast.walk(module):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions_by_name[node.name].append(node)
                self._index_parameters(node)
            elif isinstance(node, ast.Dict):
                self._index_dict(node)
            elif isinstance(node, ast.Assign):
                self._index_assignment(node)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                self._index_annassign(node)

        for node in ast.walk(module):
            if isinstance(node, ast.Call):
                self._check_call(node)

        self.findings = sorted(set(self.findings))
        return self.findings

    # -- indexing ---------------------------------------------------------

    def _assign_parents(self, node, parent=None):
        node._duo139_parent = parent
        for child in ast.iter_child_nodes(node):
            self._assign_parents(child, node)

    def _scope_chain(self, node):
        current = node
        while current is not None:
            if isinstance(
                current,
                (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
            ):
                yield current
            current = getattr(current, '_duo139_parent', None)

    def _nearest_scope(self, node):
        for scope in self._scope_chain(node):
            return scope
        return None

    def _nearest_function(self, node):
        current = node
        while current is not None:
            if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return current
            current = getattr(current, '_duo139_parent', None)
        return None

    def _defining_scope(self, function_node):
        parent = getattr(function_node, '_duo139_parent', None)
        for scope in self._scope_chain(parent):
            return scope
        return parent

    def _index_parameters(self, function_node):
        defaults = {}
        arguments = function_node.args
        positional_args = list(getattr(arguments, 'posonlyargs', [])) + list(
            arguments.args
        )
        required_count = len(positional_args) - len(arguments.defaults)
        for index, arg in enumerate(positional_args):
            default_index = index - required_count
            if default_index >= 0:
                defaults[arg.arg] = (
                    arguments.defaults[default_index], arg
                )
        for arg, default in zip(arguments.kwonlyargs, arguments.kw_defaults):
            if default is not None:
                defaults[arg.arg] = (default, arg)
        if defaults:
            self.parameter_defaults[id(function_node)] = defaults

    def _index_dict(self, dict_node):
        entries = {}
        for key_node, value_node in zip(dict_node.keys, dict_node.values):
            key = _string_constant(key_node)
            if key is not None:
                entries[key] = (key_node, value_node)
        if entries:
            self.dict_entries[id(dict_node)] = entries

    def _index_annassign(self, assignment):
        scope = self._nearest_scope(assignment)
        target = assignment.target
        if isinstance(target, ast.Name):
            record = _SourceRecord(
                anchor=target,
                key=target.id,
                rhs=assignment.value,
                scope=scope,
                path=target.id,
            )
            self.name_assignments.setdefault(id(scope), {}).setdefault(
                target.id, []
            ).append(record)

    def _index_assignment(self, assignment):
        scope = self._nearest_scope(assignment)

        for target in assignment.targets:
            if isinstance(target, ast.Name):
                if isinstance(assignment.value, ast.Dict):
                    self.dict_variables.setdefault(id(scope), {}).setdefault(
                        target.id, []
                    ).append(assignment.value)

                record = _SourceRecord(
                    anchor=target,
                    key=target.id,
                    rhs=assignment.value,
                    scope=scope,
                    path=target.id,
                )
                self.name_assignments.setdefault(id(scope), {}).setdefault(
                    target.id, []
                ).append(record)

            elif isinstance(target, ast.Attribute) and target.attr in _VERIFICATION_KEY_NAMES:
                record = _SourceRecord(
                    anchor=target,
                    key=target.attr,
                    rhs=assignment.value,
                    scope=scope,
                    path=tree.module_path_str(target),
                )
                # Attribute paths such as "self.verify" are unambiguous within
                # a module snippet; keep the latest assignment.
                self.attribute_records[record.path] = record

            elif isinstance(target, ast.Subscript):
                key = _subscript_key(target)
                if key in _VERIFICATION_KEY_NAMES and isinstance(
                    target.value, (ast.Name, ast.Attribute)
                ):
                    base_path = tree.module_path_str(target.value)
                    record = _SourceRecord(
                        anchor=target,
                        key=key,
                        rhs=assignment.value,
                        scope=scope,
                        path='{}[{}]'.format(base_path, key),
                    )
                    self.attribute_records['{}[{}]'.format(base_path, key)] = record

    # -- sink detection --------------------------------------------------

    def _match_sink_keyword(self, call_path):
        expected_keyword = _SINK_KEYWORDS.get(call_path)
        if expected_keyword is not None:
            return expected_keyword

        if self.namespace is not None:
            for target_path, keyword in _SINK_KEYWORDS.items():
                if self.namespace.illegal_module_imported(
                    call_path, target_path
                ):
                    return keyword
        return None

    @staticmethod
    def _keyword(call, keyword_name):
        for keyword in call.keywords:
            if keyword.arg == keyword_name:
                return keyword
        return None

    @staticmethod
    def _unpacked_names(call):
        names = []
        for keyword in call.keywords:
            if keyword.arg is None and isinstance(keyword.value, ast.Name):
                names.append(keyword.value.id)
        return names

    def _check_call(self, call):
        if not isinstance(call.func, (ast.Attribute, ast.Name)):
            return

        call_path = tree.module_path_str(call.func)
        keyword_name = self._match_sink_keyword(call_path)
        if keyword_name is None:
            return

        keyword = self._keyword(call, keyword_name)
        if keyword is not None:
            self._check_value(keyword.value, call)
            return

        # The verification keyword is not passed explicitly. A decorator may
        # inject it into the forwarded ``**kwargs`` mapping.
        unpacked_names = self._unpacked_names(call)
        injected = self._find_decorator_injection(
            call, keyword_name, unpacked_names
        )
        if injected is not None:
            self._check_value(injected, call)

    def _check_value(self, value_node, context_node):
        scope = self._nearest_scope(value_node) or self._nearest_scope(context_node)
        status, anchor = self._resolve(value_node, scope, set())

        if status == 'strict':
            return

        if anchor is None and status == 'disabled' and self._is_call_site_terminal(
            value_node
        ):
            # Literal and imported ssl constants written directly at the call
            # site are already reported by DUO123/DUO132; DUO139 only covers
            # provenance indirection through configuration sources.
            return

        if anchor is None:
            anchor = value_node

        position = (anchor.lineno, anchor.col_offset)
        if position not in self._seen_anchors:
            self._seen_anchors.add(position)
            self.findings.append(position)

    # -- decorator injection --------------------------------------------

    def _find_decorator_injection(self, call, keyword_name, unpacked_names):
        decorated_function = self._nearest_function(call)
        if decorated_function is None:
            return None

        for decorator in decorated_function.decorator_list:
            try:
                decorator_name = tree.decorator_name(decorator)
            except TypeError:
                continue

            for factory in self.functions_by_name.get(decorator_name, []):
                injection = self._find_injection_in_factory(
                    factory, keyword_name, unpacked_names
                )
                if injection is not None:
                    return injection

        return None

    def _find_injection_in_factory(self, factory, keyword_name, unpacked_names):
        for node in ast.walk(factory):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if not isinstance(target, ast.Subscript):
                        continue
                    if _subscript_key(target) != keyword_name:
                        continue
                    if not isinstance(target.value, ast.Name):
                        continue
                    if unpacked_names and target.value.id not in unpacked_names:
                        continue
                    return node.value

            elif isinstance(node, ast.Call):
                if not isinstance(node.func, ast.Attribute):
                    continue
                if node.func.attr != 'setdefault':
                    continue
                if not isinstance(node.func.value, ast.Name):
                    continue
                if unpacked_names and node.func.value.id not in unpacked_names:
                    continue
                if len(node.args) < 2:
                    continue
                if _string_constant(node.args[0]) != keyword_name:
                    continue
                return node.args[1]

        return None

    # -- provenance resolution -------------------------------------------

    def _lookup_name_binding(self, name, scope, seen):
        for current_scope in self._scope_chain(scope):
            parameters = self.parameter_defaults.get(id(current_scope))
            if parameters and name in parameters:
                default_node, arg_node = parameters[name]
                defining_scope = self._defining_scope(current_scope)
                status, anchor = self._resolve(
                    default_node, defining_scope or current_scope, seen
                )
                if anchor is None:
                    anchor = arg_node
                return status, anchor

            records = self.name_assignments.get(id(current_scope), {}).get(name)
            if records:
                record = records[-1]
                status, anchor = self._resolve(
                    record.rhs, record.scope, seen
                )
                if anchor is None:
                    anchor = record.anchor
                return status, anchor

        return 'unknown', None

    def _lookup_dict_variable(self, name, scope):
        for current_scope in self._scope_chain(scope):
            dictionaries = self.dict_variables.get(id(current_scope), {}).get(name)
            if dictionaries:
                return dictionaries[-1]
        return None

    def _resolve_container_to_dict(self, expression, scope, seen):
        if isinstance(expression, ast.Dict):
            return expression

        if isinstance(expression, ast.Name):

            dictionary = self._lookup_dict_variable(expression.id, scope)
            if dictionary is not None:
                return dictionary

            # The name may be a constructor/function parameter whose default
            # is a layered configuration dictionary, e.g.
            # ``def __init__(self, config=RELEASE_CONFIG)``.
            for current_scope in self._scope_chain(scope):
                parameters = self.parameter_defaults.get(id(current_scope))
                if parameters and expression.id in parameters:
                    default_node, _arg_node = parameters[expression.id]
                    defining_scope = self._defining_scope(current_scope)
                    return self._resolve_container_to_dict(
                        default_node, defining_scope or current_scope, seen
                    )

            return None

        if isinstance(expression, ast.Subscript):
            key = _subscript_key(expression)
            container = self._resolve_container_to_dict(
                expression.value, scope, seen
            )
            if container is not None and key is not None:
                entry = self.dict_entries.get(id(container), {}).get(key)
                if entry is not None:
                    _, value_node = entry
                    return self._resolve_container_to_dict(
                        value_node, scope, seen
                    )

        return None

    def _cert_constant_status(self, path):
        if self.namespace is None:
            return None
        if self.namespace.illegal_module_imported(
            path, 'ssl.CERT_REQUIRED'
        ):
            return 'strict'
        if self.namespace.illegal_module_imported(path, 'ssl.CERT_NONE'):
            return 'disabled'
        return None

    def _is_call_site_terminal(self, value_node):
        if _literal_value(value_node) is not _MISSING:
            return True
        if isinstance(value_node, (ast.Name, ast.Attribute)):
            return self._cert_constant_status(
                tree.module_path_str(value_node)
            ) is not None
        return False

    def _classify_literal(self, value):
        if value is True:
            return 'strict'
        if value is False:
            return 'disabled'
        if isinstance(value, str):
            upper_value = value.upper()
            if upper_value in _STRICT_CERT_STRINGS:
                return 'strict'
            if upper_value in _DISABLED_CERT_STRINGS:
                return 'disabled'
        return 'unknown'

    def _resolve(self, expression, scope, seen):
        if expression is None:
            return 'unknown', None

        expression_id = id(expression)
        if expression_id in seen:
            return 'unknown', None
        seen = seen | {expression_id}

        literal = _literal_value(expression)
        if literal is not _MISSING:
            return self._classify_literal(literal), None

        if isinstance(expression, ast.Name):
            cert_status = self._cert_constant_status(
                tree.module_path_str(expression)
            )
            if cert_status is not None:
                return cert_status, None
            return self._lookup_name_binding(expression.id, scope, seen)

        if isinstance(expression, ast.Attribute):
            cert_status = self._cert_constant_status(
                tree.module_path_str(expression)
            )
            if cert_status is not None:
                return cert_status, None

            record = self.attribute_records.get(tree.module_path_str(expression))
            if record is not None:
                status, anchor = self._resolve(
                    record.rhs, record.scope, seen
                )
                if anchor is None:
                    anchor = record.anchor
                return status, anchor

            return 'unknown', None

        if isinstance(expression, ast.Subscript):
            return self._resolve_subscript(expression, scope, seen)

        return 'unknown', None

    def _resolve_subscript(self, expression, scope, seen):
        key = _subscript_key(expression)
        dictionary = self._resolve_container_to_dict(
            expression.value, scope, seen
        )
        if dictionary is not None and key is not None:
            entry = self.dict_entries.get(id(dictionary), {}).get(key)
            if entry is not None:
                key_node, value_node = entry
                status, anchor = self._resolve(value_node, scope, seen)
                if anchor is not None:
                    return status, anchor
                return status, key_node

        return 'unknown', None


class BadConfigCertVerificationUseLinter(base.BaseLinter):
    """This linter looks for certificate verification modes that reach an
    HTTP client through layered configuration without an explicit, traceable
    strict approval basis.

    DUO123 and DUO132 report literal unsafe keyword arguments at call sites
    (for example ``verify=False`` or ``cert_reqs="CERT_NONE"``). They do not
    follow a mode introduced by a constructor default, injected by a
    decorator, or copied through a local alias. DUO139 traces such a value
    back to its configuration source and anchors the diagnostic there, so a
    release gate points at the exact configuration layer that must be fixed
    or explicitly approved.

    A source passes only when its provenance terminates at an explicit strict
    mode (``verify=True`` or ``ssl.CERT_REQUIRED`` / ``"CERT_REQUIRED"``) and
    every indirection resolves inside the module. A same-named key in a
    different configuration layer that terminates at a disabled mode or at
    an unresolvable value is still reported: the name alone is not an
    approval basis.
    """

    off_by_default = False

    _code = 'DUO139'
    _error_tmpl = (
        'DUO139 certificate verification mode sourced from configuration '
        'lacks an explicit approved strict basis'
    )

    def visit_Module(self, node):
        analyzer = _CertVerificationProvenanceAnalyzer(self.namespace)
        for lineno, col_offset in analyzer.analyze(node):
            self.results.append(
                base.Flake8Result(
                    lineno=lineno,
                    col_offset=col_offset,
                    message=self._error_tmpl,
                )
            )

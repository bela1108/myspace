"""Offline source-origin audit for diagnostic publication calls."""

from .parser import Parser
from .tokenizer import Identifier, tokenize
from . import tree


LOCAL_CONSTANT = "local_constant"
TEMPLATE_FACTORY = "template_factory"
EXTERNAL = "external"

CONFIRMED = "confirmed"
PENDING_REVIEW = "pending_review"

DEFAULT_DIAGNOSTIC_METHODS = (("Diagnostics", "publish"),)
DEFAULT_TEMPLATE_FACTORIES = (
    ("ApprovedTemplate", "create"),
    ("ApprovedTemplate", "template"),
    ("AuditTemplate", "approved"),
    ("DiagnosticTemplate", "approved"),
    ("DiagnosticTemplate", "create"),
    ("DiagnosticTemplate", "template"),
    ("TemplateFactory", "approved"),
    ("TemplateFactory", "create"),
    ("TemplateFactory", "template"),
)


def audit_java_source(source, diagnostic_methods=None, template_factories=None):
    """Audit diagnostic call argument origins in one Java source string."""

    tokens = list(tokenize(source))
    parser = Parser(iter(tokens))
    compilation_unit = parser.parse()
    auditor = DiagnosticAuditor(
        diagnostic_methods=diagnostic_methods,
        template_factories=template_factories,
        tokens=tokens,
    )
    auditor.visit(compilation_unit)
    return {
        CONFIRMED: auditor.confirmed,
        PENDING_REVIEW: auditor.pending_review,
    }


class DiagnosticAuditor(object):
    def __init__(self, diagnostic_methods=None, template_factories=None, tokens=None):
        self.diagnostic_methods = self._normalize_matches(
            DEFAULT_DIAGNOSTIC_METHODS,
            diagnostic_methods,
        )
        self.template_factories = self._normalize_matches(
            DEFAULT_TEMPLATE_FACTORIES,
            template_factories,
        )
        self.scopes = []
        self.confirmed = []
        self.pending_review = []
        self.tokens = tokens or []

    @staticmethod
    def _normalize_matches(defaults, configured):
        values = defaults if configured is None else configured
        if callable(values):
            return values

        matches = set()
        for value in values:
            if isinstance(value, (tuple, list)):
                qualifier, member = value
                matches.add((qualifier or "", member))
            else:
                qualified_name = value
                if "." in qualified_name:
                    qualifier, member = qualified_name.rsplit(".", 1)
                else:
                    qualifier, member = "", qualified_name
                matches.add((qualifier, member))
        return matches

    def push_scope(self):
        self.scopes.append({})

    def pop_scope(self):
        self.scopes.pop()

    def bind(self, name, origin, position, reason=None):
        self.scopes[-1][name] = {
            "origin": origin,
            "position": position,
            "reason": reason,
        }

    def lookup(self, name):
        for scope in reversed(self.scopes):
            if name in scope:
                return scope[name]
        return None

    def mark_external(self, name, reason):
        binding = self.lookup(name)
        if binding is not None:
            binding["origin"] = EXTERNAL
            binding["reason"] = reason

    def visit(self, node):
        if isinstance(node, (list, tuple)):
            for child in node:
                self.visit(child)
            return

        if not isinstance(node, tree.Node):
            return

        if isinstance(node, tree.CompilationUnit):
            self.push_scope()
            self.visit(node.types)
            self.pop_scope()
            return

        if isinstance(node, tree.TypeDeclaration):
            self.push_scope()
            self.visit(node.body)
            self.pop_scope()
            return

        if isinstance(node, (tree.MethodDeclaration, tree.ConstructorDeclaration)):
            self.push_scope()
            for parameter in node.parameters or []:
                self.bind(
                    parameter.name,
                    EXTERNAL,
                    self.position(parameter),
                    "method_parameter",
                )
            if isinstance(node.body, tree.BlockStatement):
                self.visit(node.body)
            else:
                self.push_scope()
                self.visit(node.body)
                self.pop_scope()
            self.pop_scope()
            return

        if isinstance(node, tree.BlockStatement):
            self.push_scope()
            self.visit(node.statements)
            self.pop_scope()
            return

        if isinstance(node, tree.LocalVariableDeclaration):
            self.visit_local_variable_declaration(node)
            return

        if isinstance(node, tree.VariableDeclaration):
            self.visit_variable_declaration(node)
            return

        if isinstance(node, tree.ForStatement):
            self.push_scope()
            self.visit(node.control)
            self.visit(node.body)
            self.pop_scope()
            return

        if isinstance(node, tree.ForControl):
            self.visit(node.init)
            self.visit(node.condition)
            self.visit(node.update)
            return

        if isinstance(node, tree.EnhancedForControl):
            self.visit(node.iterable)
            for declaration in node.var.declarators or []:
                self.bind(
                    declaration.name,
                    EXTERNAL,
                    self.declared_position(node.var, declaration.name),
                    "enhanced_for_variable",
                )
            return

        if isinstance(node, tree.TryStatement):
            self.push_scope()
            for resource in node.resources or []:
                self.visit(resource.value)
                classification = self.classify(resource.value)
                self.bind(
                    resource.name,
                    classification["origin"],
                    self.position(resource),
                    classification.get("reason"),
                )
            self.visit(node.block)
            self.visit(node.catches)
            self.visit(node.finally_block)
            self.pop_scope()
            return

        if isinstance(node, tree.CatchClause):
            self.push_scope()
            self.bind(
                node.parameter.name,
                EXTERNAL,
                self.position(node.parameter),
                "catch_parameter",
            )
            self.visit(node.block)
            self.pop_scope()
            return

        if isinstance(node, tree.SwitchStatement):
            self.push_scope()
            self.visit(node.expression)
            self.visit(node.cases)
            self.pop_scope()
            return

        if isinstance(node, tree.LambdaExpression):
            self.push_scope()
            for parameter in node.parameters or []:
                name = getattr(parameter, "name", None)
                if name is not None:
                    self.bind(
                        name,
                        EXTERNAL,
                        self.position(parameter),
                        "lambda_parameter",
                    )
            if isinstance(node.body, tree.BlockStatement):
                self.visit(node.body)
            else:
                self.push_scope()
                self.visit(node.body)
                self.pop_scope()
            self.pop_scope()
            return

        if isinstance(node, tree.Assignment):
            self.visit(node.value)
            self.visit_assignment_target(node.expressionl, node.type)
            return

        if isinstance(node, tree.MethodInvocation):
            self.visit_method_invocation(node)
            return

        if isinstance(node, tree.ClassCreator):
            self.visit(node.arguments)
            self.visit(node.body)
            return

        if isinstance(node, tree.ArrayCreator):
            self.visit(node.dimensions)
            self.visit(node.initializer)
            return

        if isinstance(node, tree.BinaryOperation):
            self.visit(node.operandl)
            self.visit(node.operandr)
            return

        if isinstance(node, tree.TernaryExpression):
            self.visit(node.condition)
            self.visit(node.if_true)
            self.visit(node.if_false)
            return

        if isinstance(node, tree.Cast):
            self.visit(node.expression)
            return

        for child in node.children:
            self.visit(child)

    def visit_local_variable_declaration(self, node):
        self.visit_variable_declaration(node)

    def visit_variable_declaration(self, node):
        for declarator in node.declarators or []:
            if declarator.initializer is None:
                origin = EXTERNAL
                reason = "uninitialized_local_variable"
                self.visit(declarator.dimensions)
            else:
                classification = self.classify(declarator.initializer)
                origin = classification["origin"]
                reason = classification.get("reason")
                self.visit(declarator.initializer)
            self.bind(
                declarator.name,
                origin,
                self.declared_position(node, declarator.name),
                reason,
            )

    def visit_assignment_target(self, target, operator):
        if isinstance(target, tree.MemberReference) and not target.qualifier:
            reason = "reassigned" if operator == "=" else "compound_assignment"
            self.mark_external(target.member, reason)
        self.visit(target)

    def visit_method_invocation(self, node):
        for argument in node.arguments or []:
            self.visit(argument)
        for selector in node.selectors or []:
            self.visit(selector)

        if not self._matches(node, self.diagnostic_methods):
            return

        argument_results = [
            self.classify(argument)
            for argument in node.arguments or []
        ]
        finding = {
            "method": self.invocation_name(node),
            "position": self.position(node),
            "arguments": argument_results,
        }
        if all(result["origin"] != EXTERNAL for result in argument_results):
            self.confirmed.append(finding)
        else:
            self.pending_review.append(finding)

    def classify(self, expression):
        if expression is None:
            return self.external_result(expression, "missing_expression")

        if isinstance(expression, tree.Literal):
            return self.local_result(expression, "literal")

        if isinstance(expression, tree.MemberReference):
            return self.classify_member_reference(expression)

        if isinstance(expression, tree.MethodInvocation):
            return self.classify_method_invocation(expression)

        if isinstance(expression, tree.BinaryOperation):
            return self.classify_binary_operation(expression)

        if isinstance(expression, tree.TernaryExpression):
            return self.classify_ternary_expression(expression)

        if isinstance(expression, tree.Cast):
            result = self.classify(expression.expression)
            if result["origin"] == EXTERNAL:
                return result
            return self.local_result(expression, "constant_cast")

        if isinstance(expression, tree.ArrayInitializer):
            return self.external_result(expression, "array_initializer")

        if isinstance(expression, tree.ArrayCreator) and expression.initializer is not None:
            return self.external_result(expression, "array_creation")

        if isinstance(expression, tree.Primary) and expression.prefix_operators:
            if expression.postfix_operators:
                return self.external_result(expression, "postfix_expression")
            if expression.prefix_operators in (["+"], ["-"], ["~"], ["!"]):
                if isinstance(expression, tree.Literal):
                    return self.local_result(expression, "literal")
            return self.external_result(expression, "prefix_expression")
        return self.external_result(expression, "unsupported_expression")

    def classify_member_reference(self, expression):
        if expression.qualifier or expression.selectors:
            return self.external_result(expression, "field_or_qualified_reference")

        binding = self.lookup(expression.member)
        if binding is None:
            return self.external_result(expression, "unresolved_variable")

        return {
            "origin": binding["origin"],
            "expression": tree.MemberReference.__name__,
            "source": expression.member,
            "position": self.position(expression),
            "declared_at": binding["position"],
            "reason": binding.get("reason"),
        }

    def classify_method_invocation(self, expression):
        if expression.selectors:
            return self.external_result(expression, "chained_invocation")

        if self._matches(expression, self.template_factories):
            argument_results = [
                self.classify(argument)
                for argument in expression.arguments or []
            ]
            if all(result["origin"] != EXTERNAL for result in argument_results):
                return {
                    "origin": TEMPLATE_FACTORY,
                    "expression": tree.MethodInvocation.__name__,
                    "source": self.invocation_name(expression),
                    "position": self.position(expression),
                    "arguments": argument_results,
                }
            return self.external_result(expression, "template_factory_external_argument")

        return self.external_result(expression, "unapproved_method_invocation")

    def classify_binary_operation(self, expression):
        left = self.classify(expression.operandl)
        right = self.classify(expression.operandr)
        if left["origin"] != EXTERNAL and right["origin"] != EXTERNAL:
            return self.local_result(expression, "constant_expression")
        return self.external_result(expression, "binary_operation_external_operand")

    def classify_ternary_expression(self, expression):
        results = [
            self.classify(expression.condition),
            self.classify(expression.if_true),
            self.classify(expression.if_false),
        ]
        if all(result["origin"] != EXTERNAL for result in results):
            return self.local_result(expression, "constant_ternary_expression")
        return self.external_result(expression, "ternary_external_branch")

    def local_result(self, expression, reason):
        return {
            "origin": LOCAL_CONSTANT,
            "expression": type(expression).__name__,
            "position": self.position(expression),
            "reason": reason,
        }

    def external_result(self, expression, reason):
        result = {
            "origin": EXTERNAL,
            "expression": type(expression).__name__,
            "reason": reason,
        }
        position = self.position(expression)
        if position is not None:
            result["position"] = position
        return result

    def _matches(self, invocation, matches):
        if callable(matches):
            return matches(invocation.qualifier, invocation.member, invocation)
        qualifier = invocation.qualifier or ""
        return (qualifier, invocation.member) in matches

    @staticmethod
    def invocation_name(invocation):
        if invocation.qualifier:
            return ".".join((invocation.qualifier, invocation.member))
        return invocation.member

    @staticmethod
    def position(node):
        position = getattr(node, "position", None)
        if position is None:
            return None
        return {"line": position.line, "column": position.column}

    def declared_position(self, node, name):
        node_position = self.position(node)
        if node_position is not None:
            return node_position

        for token in self.tokens:
            if not isinstance(token, Identifier):
                continue
            if token.value == name and getattr(token, "position", None) is not None:
                return {
                    "line": token.position.line,
                    "column": token.position.column,
                }
        return None

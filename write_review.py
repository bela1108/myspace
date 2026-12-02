"""Optional write review support for Peewee."""

import collections
import datetime
import json
import uuid
from collections.abc import Mapping
from contextlib import contextmanager

import peewee as pw

_active_write_review = __import__('contextvars').ContextVar(
    'peewee_write_review_context', default=None)

WRITE_REVIEW_ALLOW = 'allow'
WRITE_REVIEW_DENY = 'deny'
WRITE_REVIEW_CODE_APPROVED = 'approved_supervisor_write'
WRITE_REVIEW_CODE_DEFAULT_ALLOWED = 'default_value_allowed'
WRITE_REVIEW_CODE_REVIEW_ONLY = 'write_review_recorded'
WRITE_REVIEW_CODE_MISSING_APPROVAL = 'missing_supervisor_approval'
WRITE_REVIEW_CODE_AUTHORIZER_ALLOWED = 'authorizer_approved'
WRITE_REVIEW_CODE_AUTHORIZER_DENIED = 'authorizer_rejected'
WRITE_REVIEW_CODE_CALLBACK_DENIED = 'review_callback_denied'

_MISSING_REVIEW_VALUE = object()

WriteFieldIdentity = collections.namedtuple(
    'WriteFieldIdentity',
    ('model', 'model_name', 'table_name', 'field', 'name', 'column'))


def _review_identity_label(identity):
    if identity is None:
        return None
    return '%s.%s' % (
        identity.model_name or '?', identity.name or identity.column or '?')


class WriteReviewError(pw.PeeweeException):
    def __init__(self, report):
        self.report = report
        self.reasons = report.reasons
        super().__init__(report.json())

    @property
    def reason(self):
        if self.reasons:
            return self.reasons[0].get('code')
        return 'write_review_denied'

class WriteApproval(object):
    def __init__(self, approver=None, ticket=None, fields=None, *,
                 approval_id=None, reason=None, expires_at=None,
                 metadata=None, active=True):
        self.approver = approver or 'supervisor'
        self.ticket = ticket or approval_id or ('WR-' + uuid.uuid4().hex[:12])
        self.approval_id = approval_id or self.ticket
        self.fields = tuple(fields) if fields is not None else None
        self.reason = reason
        self.expires_at = expires_at
        self.metadata = dict(metadata or {})
        self.active = active

    def covers(self, identity):
        if not self.active:
            return False
        if self.expires_at is not None:
            now = datetime.datetime.now()
            expires = self.expires_at
            if isinstance(expires, datetime.datetime) and \
                    expires.tzinfo is not None and now.tzinfo is None:
                now = now.replace(tzinfo=datetime.timezone.utc)
            if now > expires:
                return False
        if self.fields is None:
            return True
        return any(_review_selector_matches(selector, identity)
                   for selector in self.fields)

    def to_dict(self):
        expires_at = self.expires_at
        if isinstance(expires_at, datetime.datetime):
            expires_at = expires_at.isoformat()
        return {
            'approval_id': self.approval_id,
            'approver': self.approver,
            'ticket': self.ticket,
            'reason': self.reason,
            'expires_at': expires_at,
            'active': self.active,
            'fields': [_review_selector_label(field) for field in
                       (self.fields or ())],
            'metadata': self.metadata,
        }


class WriteReviewFinding(object):
    def __init__(self, **values):
        self.code = values.get('code', 'protected_field_write')
        self.message = values.get('message', '')
        self.allowed = values.get('allowed', False)
        self.review_name = values.get('review_name')
        self.model = values.get('model')
        self.model_module = values.get('model_module')
        self.field_name = values.get('field_name')
        self.column_name = values.get('column_name')
        self.identity = values.get('identity')
        self.identity_ref = values.get('identity_ref')
        self.operation = values.get('operation')
        self.statement = values.get('statement')
        self.entrypoint = values.get('entrypoint', 'query')
        self.phase = values.get('phase')
        self.origin = values.get('origin')
        self.source_detail = values.get('source_detail')
        self.path = values.get('path')
        self.row_index = values.get('row_index')
        self.requires_approval = values.get('requires_approval', True)
        self.approved = values.get('approved', False)
        self.approval = values.get('approval')
        self.references = values.get('references') or []
        self.expression = values.get('expression')
        self.value = values.get('value')

    @property
    def decision(self):
        return WRITE_REVIEW_ALLOW if self.allowed else WRITE_REVIEW_DENY

    @property
    def denied(self):
        return not self.allowed

    def to_dict(self):
        return {
            'code': self.code,
            'reason': self.code,
            'decision': self.decision,
            'message': self.message,
            'review': self.review_name,
            'model': self.model,
            'model_module': self.model_module,
            'field': self.field_name,
            'column': self.column_name,
            'identity': self.identity,
            'operation': self.operation,
            'statement': self.statement,
            'entrypoint': self.entrypoint,
            'phase': self.phase,
            'origin': self.origin,
            'source_detail': self.source_detail,
            'path': self.path,
            'row_index': self.row_index,
            'requires_approval': self.requires_approval,
            'approved': self.approved,
            'approval': self.approval,
            'references': list(self.references),
            'expression': self.expression,
            'value': _review_json_value(self.value),
        }


class WriteReviewReport(object):
    def __init__(self, query=None, review=None, findings=None):
        self.query = query
        self.review = review
        self.findings = list(findings or ())

    @property
    def allowed(self):
        return all(finding.allowed for finding in self.findings)

    ok = allowed
    success = allowed

    @property
    def violations(self):
        return [finding for finding in self.findings if finding.denied]

    @property
    def reasons(self):
        return [finding.to_dict() for finding in self.violations]

    def to_dict(self):
        return {
            'allowed': self.allowed,
            'code': ('write_review_passed' if self.allowed
                     else 'write_review_denied'),
            'review': getattr(self.review, 'name', None),
            'finding_count': len(self.findings),
            'violation_count': len(self.violations),
            'findings': [finding.to_dict() for finding in self.findings],
            'reasons': self.reasons,
        }

    def json(self, **kwargs):
        kwargs.setdefault('ensure_ascii', False)
        kwargs.setdefault('sort_keys', True)
        kwargs.setdefault('default', str)
        return json.dumps(self.to_dict(), **kwargs)

    def raise_for_denied(self):
        if not self.allowed:
            raise WriteReviewError(self)
        return self


class WriteReview(object):
    def __init__(self, protected_fields=None, *, approval=None,
                 approvals=None, require_approval=True, allow_defaults=True,
                 name='write-review', authorizer=None, observe=None):
        normalized_approvals = _review_normalize_approvals(approvals)
        if protected_fields is None and normalized_approvals:
            protected_fields = tuple(selector
                                      for selector, _ in normalized_approvals)
        self.protected_selectors = tuple(pw.ensure_tuple(protected_fields or ()))
        self.approval = _review_coerce_approval(approval)
        self.approvals = normalized_approvals
        self.require_approval = require_approval
        self.allow_defaults = allow_defaults
        self.name = name
        self.authorizer = authorizer
        self.observe = observe

    def review_query(self, query):
        findings = _extract_write_findings(self, query)
        for finding in findings:
            self._decide(finding)
            if self.observe is not None:
                self.observe(finding)
        return WriteReviewReport(query=query, review=self, findings=findings)

    inspect = review_query
    check = review_query

    def with_approval(self, approval):
        return WriteReview(
            self.protected_selectors, approval=approval,
            approvals=self.approvals, require_approval=self.require_approval,
            allow_defaults=self.allow_defaults, name=self.name,
            authorizer=self.authorizer, observe=self.observe)

    def bind(self, approval=None):
        review = self.with_approval(approval) if approval is not None else self
        return write_review_context(review)

    def __enter__(self):
        self._review_context = write_review_context(self)
        return self._review_context.__enter__()

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._review_context.__exit__(exc_type, exc_val, exc_tb)

    def _decide(self, finding):
        identity = finding.identity_ref or WriteFieldIdentity(
            _review_model_from_name(finding.model), finding.model, None, None,
            finding.field_name, finding.column_name)
        approval = _review_approval_for(identity, self)
        if approval is not None:
            finding.allowed = True
            finding.approved = True
            finding.code = WRITE_REVIEW_CODE_APPROVED
            finding.approval = approval.to_dict()
            finding.message = '%s 的 %s 写入已由 %s（签批单 %s）批准。' % (
                finding.identity, finding.origin, approval.approver,
                approval.ticket)
            return
        if finding.origin == 'default' and self.allow_defaults:
            finding.allowed = True
            finding.code = WRITE_REVIEW_CODE_DEFAULT_ALLOWED
            finding.message = '%s 的默认值写入按审查策略放行。' % finding.identity
            return
        if self.authorizer is not None:
            decision = self.authorizer(finding)
            if decision is True:
                finding.allowed = True
                finding.code = WRITE_REVIEW_CODE_AUTHORIZER_ALLOWED
                finding.message = '自定义写审查授权该字段写入。'
                return
            if decision is False:
                finding.allowed = False
                finding.code = WRITE_REVIEW_CODE_AUTHORIZER_DENIED
                finding.message = '自定义写审查拒绝该字段写入。'
                return
            if isinstance(decision, str):
                finding.message = decision
            elif isinstance(decision, tuple) and decision:
                finding.allowed = bool(decision[0])
                finding.code = (WRITE_REVIEW_CODE_AUTHORIZER_ALLOWED
                                if finding.allowed else
                                WRITE_REVIEW_CODE_AUTHORIZER_DENIED)
                if len(decision) > 1 and isinstance(decision[1], str):
                    finding.message = decision[1]
                return
        if not self.require_approval:
            finding.allowed = True
            finding.code = WRITE_REVIEW_CODE_REVIEW_ONLY
            finding.message = '审查仅记录模式，未要求主管批准。'
            return
        finding.allowed = False
        finding.code = WRITE_REVIEW_CODE_MISSING_APPROVAL
        finding.message = (
            '%s 在 %s 路径中发生 %s，安全字段必须经复核批准入口签批。'
            % (finding.identity, finding.operation, finding.origin))


class _CallableWriteReview(object):
    def __init__(self, callback):
        self.callback = callback
        self.name = getattr(callback, '__name__', 'callable-write-review')

    def review_query(self, query):
        result = self.callback(query)
        if isinstance(result, WriteReviewReport):
            result.review = result.review or self
            return result
        report = WriteReviewReport(query=query, review=self)
        if result is False:
            report.findings.append(WriteReviewFinding(
                code=WRITE_REVIEW_CODE_CALLBACK_DENIED,
                message='写审查回调拒绝该查询。', allowed=False,
                operation=type(query).__name__.lower()))
        return report


@contextmanager
def write_review_context(review):
    if not isinstance(review, WriteReview):
        review = _CallableWriteReview(review) if callable(review) else review
    token = _active_write_review.set(review)
    try:
        yield review
    finally:
        _active_write_review.reset(token)


def _run_write_review(review, query):
    if isinstance(review, WriteReview):
        return review.review_query(query)
    if callable(review):
        return _CallableWriteReview(review).review_query(query)
    raise TypeError('Write review must be a WriteReview or callable, got %r'
                    % (review,))


def _attach_save_review(query, review, provenance):
    if review is not None:
        query._write_review = review
    query._write_review_save_provenance = dict(provenance or {})
    query._write_review_entrypoint = 'save'


def _write_review_with_approval(review, approval):
    approval = _review_coerce_approval(approval)
    if review is None:
        selectors = approval.fields if approval is not None else ()
        return WriteReview(protected_fields=selectors or (), approval=approval)
    return review.with_approval(approval)


def _build_save_review_provenance(instance, field_dict, only):
    explicit = getattr(instance, '_write_review_explicit', set())
    only_names = set()
    if only:
        for item in only:
            only_names.add(item.name if isinstance(item, pw.Field) else str(item))
    provenance = {}
    for name, value in field_dict.items():
        field = instance._meta.combined.get(name)
        if field is None:
            continue
        if name in explicit:
            origin = 'explicit_assignment'
        elif only is not None and name in only_names:
            origin = 'explicit_selection'
        elif field.default is not None and not pw.callable_(field.default):
            origin = 'default' if value == field.default else (
                'explicit_assignment' if name in instance._dirty
                else 'loaded_value')
        elif pw.callable_(field.default):
            origin = 'default'
        elif name in instance._dirty:
            origin = 'explicit_assignment'
        else:
            origin = 'loaded_value'
        provenance[name] = origin
    return provenance


def _review_coerce_approval(approval):
    if approval is None or isinstance(approval, WriteApproval):
        return approval
    if isinstance(approval, Mapping):
        return WriteApproval(**approval)
    if callable(approval):
        return WriteApproval(approver=getattr(approval, '__name__', 'approval'))
    raise TypeError('Unsupported write approval: %r' % (approval,))


def _review_normalize_approvals(approvals):
    if not approvals:
        return ()
    items = approvals.items() if isinstance(approvals, Mapping) else approvals
    return tuple((selector, _review_coerce_approval(approval))
                 for selector, approval in items)


def _review_selector_label(selector):
    identity = _review_field_identity(selector)
    return _review_identity_label(identity) if identity is not None else str(selector)


def _review_model_from_name(model_name):
    for model in pw.Model.__subclasses__():
        if model.__name__ == model_name:
            return model

def _review_unwrap(node):
    seen = set()
    while isinstance(node, pw.WrappedNode):
        marker = id(node)
        if marker in seen:
            break
        seen.add(marker)
        unwrapped = node.unwrap()
        if unwrapped is node:
            break
        node = unwrapped
    return node


def _review_field_identity(node, query_model=None):
    node = _review_unwrap(node)

    if isinstance(node, pw.Field):
        field = getattr(node, 'field', node)
        if not isinstance(field, pw.Field):
            field = node
        model = getattr(field, 'model', None)
        if isinstance(model, pw.ModelAlias):
            model = model.model
        if not pw.is_model(model):
            model = query_model if pw.is_model(query_model) else None
        table_name = getattr(model._meta, 'table_name', None) if model else None
        return WriteFieldIdentity(
            model, getattr(model, '__name__', None), table_name, field,
            getattr(field, 'name', None), getattr(field, 'column_name', None))

    if isinstance(node, pw.Column):
        source = node.source
        model = getattr(source, '_model', None) or getattr(source, 'model', None)
        if isinstance(model, pw.ModelAlias):
            model = model.model
        if not pw.is_model(model):
            model = query_model if pw.is_model(query_model) else None
        field = None
        if pw.is_model(model):
            field = model._meta.combined.get(node.name)
            if field is None:
                field = model._meta.columns.get(node.name)
        table_name = getattr(model._meta, 'table_name', None) if model else \
            getattr(source, '_name', None)
        return WriteFieldIdentity(
            model, getattr(model, '__name__', None), table_name, field,
            node.name, node.name)

    if isinstance(node, pw.Entity):
        path = tuple(getattr(node, '_path', ()))
        if path and pw.is_model(query_model):
            field = query_model._meta.combined.get(path[-1])
            if field is not None:
                return _review_field_identity(field, query_model)
        return WriteFieldIdentity(
            query_model if pw.is_model(query_model) else None,
            getattr(query_model, '__name__', None) if query_model else None,
            getattr(query_model._meta, 'table_name', None) if query_model else None,
            None, path[-1] if path else None, path[-1] if path else None)

    return None


def _review_same_identity(left, right):
    if left is None or right is None:
        return False
    names_match = bool(left.name and right.name and left.name == right.name) or \
        bool(left.column and right.column and left.column == right.column)
    if not names_match:
        return False
    if left.model is None or right.model is None:
        return True
    return left.model is right.model or left.model_name == right.model_name


def _review_selector_matches(selector, identity):
    if identity is None:
        return False
    if isinstance(selector, pw.Field):
        return _review_same_identity(_review_field_identity(selector), identity)
    if pw.is_model(selector):
        return identity.model is selector
    if isinstance(selector, WriteFieldIdentity):
        return _review_same_identity(selector, identity)
    if isinstance(selector, (tuple, list)) and selector:
        model_ref = selector[0]
        name_ref = selector[1] if len(selector) > 1 else None
        model_matches = (
            model_ref is identity.model or
            getattr(model_ref, '__name__', None) == identity.model_name or
            str(model_ref) == identity.model_name or
            str(model_ref) == identity.table_name)
        return bool(model_matches and (name_ref is None or
                                      name_ref in (identity.name, identity.column)))
    if isinstance(selector, str):
        if '.' in selector:
            left, right = selector.rsplit('.', 1)
            return bool(left in (identity.model_name, identity.table_name) and
                        right in (identity.name, identity.column))
        return selector in (identity.name, identity.column)
    return selector == _review_identity_label(identity)


def _review_is_protected(identity, review):
    return any(_review_selector_matches(selector, identity)
               for selector in review.protected_selectors)


def _review_approval_for(identity, review):
    candidates = []
    if review.approval is not None:
        candidates.append(review.approval)
    candidates.extend(approval for _, approval in review.approvals)
    for approval in candidates:
        if approval is not None and approval.covers(identity):
            return approval
    return None


def _review_query_model(query):
    table = getattr(query, 'table', None)
    if pw.is_model(table):
        return table
    if isinstance(table, pw.ModelAlias):
        return table.model
    model = getattr(table, '_model', None)
    return model if pw.is_model(model) else None


def _review_target_identity(key, model):
    if isinstance(key, str):
        if pw.is_model(model):
            field = model._meta.combined.get(key)
            if field is not None:
                return _review_field_identity(field, model)
            return WriteFieldIdentity(
                model, model.__name__, model._meta.table_name, None, key, key)
        return WriteFieldIdentity(None, None, None, None, key, key)
    identity = _review_field_identity(key, model)
    if identity is None and isinstance(key, pw.Entity):
        return _review_field_identity(key, model)
    return identity


def _review_target_name(key):
    if isinstance(key, pw.Field):
        return key.name, key.column_name
    if isinstance(key, pw.Entity) and key._path:
        return key._path[-1], key._path[-1]
    return str(key), str(key)


def _review_child_nodes(node):
    values = []
    try:
        values.extend(vars(node).values())
    except TypeError:
        pass
    for attr_name in getattr(node, '__slots__', ()) or ():
        try:
            values.append(getattr(node, attr_name))
        except AttributeError:
            pass
    for value in values:
        if isinstance(value, pw.Node):
            yield value
        elif isinstance(value, Mapping):
            yield from (child for child in value.values()
                        if isinstance(child, pw.Node))
        elif isinstance(value, (list, tuple, set, frozenset)):
            yield from (child for child in value if isinstance(child, pw.Node))


def _review_walk_nodes(node):
    stack = [node]
    seen = set()
    while stack:
        current = stack.pop()
        if not isinstance(current, pw.Node):
            continue
        marker = id(current)
        if marker in seen:
            continue
        seen.add(marker)
        yield current
        stack.extend(_review_child_nodes(current))


def _review_render_sql(node, query=None):
    try:
        database = getattr(query, '_database', None) if query is not None else None
        context = database.get_sql_context() if database is not None and \
            hasattr(database, 'get_sql_context') else pw.Context()
        sql, _params = context.sql(node).query()
        return sql
    except Exception:
        return repr(node)


def _review_json_value(value):
    if isinstance(value, pw.Node):
        return _review_render_sql(value)
    if pw.is_model(value):
        return getattr(value, '_pk', None)
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    return repr(value)


def _review_scan_reference(node, target, query, info):
    if isinstance(node, pw.NamespaceAttribute):
        namespace = getattr(getattr(node, '_namespace', None), '_name', '')
        attribute = getattr(node, '_attribute', None)
        reference = '%s.%s' % (namespace, attribute)
        if reference not in info['references']:
            info['references'].append(reference)
        if namespace.upper() == 'EXCLUDED' and target is not None and \
                attribute in (target.name, target.column):
            info['excluded'] = True
        return
    identity = _review_field_identity(node, _review_query_model(query))
    if identity is None:
        return
    label = _review_identity_label(identity)
    if label and label not in info['references']:
        info['references'].append(label)
    if _review_same_identity(identity, target):
        info['old_value'] = True


def _review_classify_value(value, target, query, phase):
    info = {
        'origin': 'explicit', 'source_detail': 'python_value',
        'references': [], 'expression': None, 'old_value': False,
        'excluded': False, 'is_expression': False,
    }
    if not isinstance(value, pw.Node):
        return info
    info['is_expression'] = not isinstance(value, pw.Value)
    info['expression'] = _review_render_sql(value, query)
    analyzed = value
    if isinstance(value, pw.Value):
        info['origin'] = 'explicit'
        info['source_detail'] = 'value_literal'
        if isinstance(value.value, pw.Node):
            analyzed = value.value
        elif value.values:
            for item in value.values:
                if isinstance(item, pw.Node):
                    _review_scan_reference(item, target, query, info)
            return info
    _review_scan_reference(analyzed, target, query, info)
    for node in _review_walk_nodes(analyzed):
        if node is not analyzed:
            _review_scan_reference(node, target, query, info)
    if info['old_value']:
        info['origin'] = 'expression_old_value'
        info['source_detail'] = 'old_column_reference'
    elif info['excluded']:
        info['origin'] = 'expression'
        info['source_detail'] = 'excluded_reference'
    elif info['is_expression']:
        info['origin'] = 'expression'
        info['source_detail'] = 'expression'
    return info


def _review_origin_from_info(origin_override, info, phase):
    if phase == 'conflict_preserve':
        return 'conflict_update', 'preserve_excluded'
    if phase == 'conflict_update':
        if info['excluded']:
            detail = 'excluded_reference'
        elif info['old_value']:
            detail = 'expression_old_value'
        elif info['origin'] == 'expression':
            detail = 'expression'
        else:
            detail = 'explicit'
        return 'conflict_update', detail
    if info['old_value']:
        return 'expression_old_value', 'old_column_reference'
    if origin_override == 'default':
        return 'default', 'model_default'
    if origin_override == 'explicit_assignment':
        return 'explicit', 'instance_assignment'
    if origin_override == 'explicit_selection':
        return 'explicit', 'save_only_selection'
    if origin_override == 'loaded_value':
        return 'loaded_value', 'loaded_instance_value'
    if info['excluded']:
        return 'expression', 'excluded_reference'
    if info['origin'] == 'expression':
        return 'expression', info['source_detail']
    return 'explicit', info['source_detail']


def _review_message(identity, operation, origin, detail):
    labels = {
        'default': '使用默认值',
        'explicit': '被显式赋值',
        'expression_old_value': '通过表达式读取并改写旧值',
        'expression': '由表达式计算',
        'loaded_value': '保存从数据库加载的当前值',
        'conflict_update': '在 ON CONFLICT DO UPDATE 中更新',
    }
    suffix = '（%s）' % detail if detail else ''
    return '%s 在 %s 路径中%s%s；安全字段只能走复核批准入口。' % (
        identity, operation, labels.get(origin, origin), suffix)

def _review_add_finding(findings, review, query, *, target, raw_value,
                        operation, statement, phase, path, row_index=None,
                        provenance_origin=None):
    if target is None or not _review_is_protected(target, review):
        return
    info = _review_classify_value(raw_value, target, query, phase)
    origin, source_detail = _review_origin_from_info(
        provenance_origin, info, phase)
    identity_label = _review_identity_label(target)
    entrypoint = getattr(query, '_write_review_entrypoint', None) or 'query'
    findings.append(WriteReviewFinding(
        code='protected_field_write',
        message=_review_message(identity_label, operation, origin, source_detail),
        allowed=False,
        review_name=review.name,
        model=target.model_name,
        model_module=getattr(target.model, '__module__', None),
        field_name=target.name,
        column_name=target.column,
        identity=identity_label,
        identity_ref=target,
        operation=operation,
        statement=statement,
        entrypoint=entrypoint,
        phase=phase,
        origin=origin,
        source_detail=source_detail,
        path=path,
        row_index=row_index,
        requires_approval=True,
        references=info['references'],
        expression=info['expression'],
        value=None if isinstance(raw_value, pw.Node) else raw_value))


def _dedupe_review_findings(findings):
    unique = []
    seen = set()
    for finding in findings:
        key = (finding.operation, finding.phase, finding.row_index,
               finding.identity, finding.path, finding.origin,
               finding.source_detail)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


def _review_resolve_column_spec(column, model):
    identity = _review_target_identity(column, model)
    field = identity.field if identity is not None else None
    if field is None and pw.is_model(model) and isinstance(column, str):
        field = model._meta.combined.get(column)
        if field is not None:
            identity = _review_field_identity(field, model)
    if isinstance(field, pw.Field):
        lookups = [field, field.name, field.column_name]
    elif identity is not None:
        lookups = [identity.name, identity.column]
    else:
        lookups = []
    return identity, lookups


def _review_mapping_lookup(row, lookups):
    for lookup in lookups:
        try:
            return row[lookup]
        except (KeyError, TypeError):
            continue
    return _MISSING_REVIEW_VALUE


def _extract_insert_review_findings(findings, review, query, model,
                                    provenance, is_save):
    insert = query._insert
    if not isinstance(insert, (Mapping, list, tuple)):
        return

    defaults = query.get_default_data() if hasattr(query, 'get_default_data') else {}
    column_specs = [_review_resolve_column_spec(column, model)
                    for column in (query._columns or ())]
    rows = ((0, insert),) if isinstance(insert, Mapping) else tuple(enumerate(insert))

    for row_index, row in rows:
        if isinstance(row, Mapping):
            specs = column_specs
            if not specs:
                specs = [_review_resolve_column_spec(key, model) for key in row]
            seen = set()
            for identity, lookups in specs:
                if identity is None:
                    continue
                seen.add(_review_identity_key(identity))
                value = _review_mapping_lookup(row, lookups)
                origin_override = provenance.get(identity.name)
                if value is _MISSING_REVIEW_VALUE:
                    field = identity.field
                    default = defaults.get(field) if field is not None else None
                    if default is None and pw.is_model(model):
                        model_field = model._meta.fields.get(identity.name)
                        if model_field is not None and model_field.default is not None:
                            default = model_field.default
                            field = model_field
                    if default is not None:
                        value = default() if pw.callable_(default) else default
                        origin_override = 'default'
                    elif pw.is_model(model) and identity.name in model._meta.fields:
                        model_field = model._meta.fields[identity.name]
                        if model_field.null:
                            value = None
                            origin_override = 'default'
                        else:
                            continue
                    else:
                        continue
                _review_add_finding(
                    findings, review, query, target=identity, raw_value=value,
                    operation='save_insert' if is_save else 'insert',
                    statement='INSERT', phase='insert_values',
                    path='insert.rows[%d].%s' % (row_index, identity.name),
                    row_index=row_index, provenance_origin=origin_override)

            for field, default in defaults.items():
                identity = _review_field_identity(field, model)
                if identity is None or _review_identity_key(identity) in seen:
                    continue
                value = default() if pw.callable_(default) else default
                _review_add_finding(
                    findings, review, query, target=identity, raw_value=value,
                    operation='save_insert' if is_save else 'insert',
                    statement='INSERT', phase='insert_default',
                    path='insert.defaults.%s' % identity.name,
                    row_index=row_index, provenance_origin='default')
            continue

        if not isinstance(row, (list, tuple)):
            continue
        specs = column_specs
        if not specs and hasattr(query, 'get_default_columns'):
            specs = [_review_resolve_column_spec(column, model)
                     for column in (query.get_default_columns() or ())]
        for position, value in enumerate(row):
            identity = specs[position][0] if position < len(specs) else None
            if identity is None:
                continue
            _review_add_finding(
                findings, review, query, target=identity, raw_value=value,
                operation='save_insert' if is_save else 'insert',
                statement='INSERT', phase='insert_values',
                path='insert.rows[%d][%d]' % (row_index, position),
                row_index=row_index,
                provenance_origin=provenance.get(identity.name))


def _review_identity_key(identity):
    if identity is None:
        return None
    return identity.model_name, identity.name, identity.column


def _extract_write_findings(review, query):
    if not isinstance(query, pw._WriteQuery):
        return []

    model = _review_query_model(query)
    provenance = getattr(query, '_write_review_save_provenance', None) or {}
    is_save = getattr(query, '_write_review_entrypoint', None) == 'save'
    findings = []

    if isinstance(query, pw.Update):
        operation = 'save_update' if is_save else 'update'
        for raw_key, raw_value in (query._update or {}).items():
            target = _review_target_identity(raw_key, model)
            target_name = target.name if target else str(raw_key)
            _review_add_finding(
                findings, review, query, target=target, raw_value=raw_value,
                operation=operation, statement='UPDATE', phase='set',
                path='update.values.%s' % target_name,
                provenance_origin=provenance.get(target.name) if target else None)

    if isinstance(query, pw.Insert):
        _extract_insert_review_findings(
            findings, review, query, model, provenance, is_save)
        conflict = query._on_conflict
        if conflict is not None:
            operation = 'save_upsert' if is_save else 'upsert'
            for raw_key, raw_value in (conflict._update or {}).items():
                target = _review_target_identity(raw_key, model)
                target_name = target.name if target else str(raw_key)
                _review_add_finding(
                    findings, review, query, target=target, raw_value=raw_value,
                    operation=operation,
                    statement='INSERT ... ON CONFLICT',
                    phase='conflict_update',
                    path='on_conflict.update.%s' % target_name)
            for raw_key in conflict._preserve or ():
                field_name, _column_name = _review_target_name(raw_key)
                target = _review_target_identity(raw_key, model)
                if target is None and pw.is_model(model):
                    target = WriteFieldIdentity(
                        model, model.__name__, model._meta.table_name,
                        model._meta.fields.get(field_name), field_name,
                        field_name)
                excluded_value = pw.NamespaceAttribute(pw.EXCLUDED, field_name)
                _review_add_finding(
                    findings, review, query, target=target,
                    raw_value=excluded_value,
                    operation=operation,
                    statement='INSERT ... ON CONFLICT',
                    phase='conflict_preserve',
                    path='on_conflict.preserve.%s' % field_name)

    return _dedupe_review_findings(findings)


WriteReviewer = WriteReview
WriteAuditor = WriteReview
WriteReviewGuard = WriteReview
WriteReviewResult = WriteReviewReport
WriteReviewDenied = WriteReviewError
write_review = write_review_context

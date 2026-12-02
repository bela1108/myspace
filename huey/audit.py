"""Independent, read-only audit projection for Huey task messages.

The audit projection is a separate read model built from Huey's own
serialization layer (huey.serializer.Serializer) and registration
information (huey.registry.Registry).  It answers the on-call and audit
questions without ever participating in task execution:

* the trigger source and resolved job identity (including aliases and the
  registered callable) of a serialized message;
* the parameter structure -- positional names inferred from the registered
  function signature, keyword fields, value types and field categories;
* a viewer visibility manifest that can be evaluated before the result store
  is touched;
* redacted parameter/result projections that strip financial (and any
  configured) fields while the executed function still receives the original
  values;
* the full chain of on_complete successors, on_error handlers and chord
  callbacks;
* Huey-compatible failure formatting (the error/traceback/task_id/retries
  shape produced by Huey.build_error_result) with sensitive text masked;
* versioned projection documents and an evidence ledger so field-
  configuration changes only affect reports produced afterwards; historical
  evidence keeps the projection and field-config versions it was created
  with.

The module never mutates a huey.registry.Message, serialized bytes, the
registry or a task function.  Projecting a message is therefore safe to run
against a live queue or an archived blob.
"""

import argparse
import copy
import hashlib
import inspect
import json
import os
import re
import traceback
from collections import deque

from huey.constants import EmptyData
from huey.exceptions import HueyException
from huey.registry import Message
from huey.serializer import Serializer
from huey.utils import Error


PROJECTION_VERSION = '1.0.0'
PROJECTION_SCHEMA_VERSION = 1
DEFAULT_FIELD_CONFIG_VERSION = 'field-config-v1'
REDACTION_PLACEHOLDER = '[REDACTED]'
DENIED_PLACEHOLDER = '[ACCESS_DENIED]'

FINANCIAL = 'financial'
PII = 'pii'
SECRET = 'secret'
METADATA = 'metadata'
OPERATIONAL = 'operational'
UNKNOWN = 'unknown'

# Classification precedence when a field name matches several vocabularies.
CATEGORY_PRIORITY = (SECRET, FINANCIAL, PII, METADATA, OPERATIONAL, UNKNOWN)

ROLE_AUDITOR = 'auditor'
ROLE_ONCALL = 'oncall'
ROLE_REVIEWER = 'reviewer'

DEFAULT_KEYWORDS = {
    SECRET: (
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key', 'apikey',
        'access_key', 'secret_key', 'credential', 'credentials', 'cvv', 'cvc',
        'private_key', 'authorization', 'auth_code',
        '密码', '密钥', '令牌', '凭证', '验证码',
    ),
    FINANCIAL: (
        'amount', 'amt', 'money', 'currency', 'fx', 'exchange_rate', 'price',
        'pricing', 'cost', 'fee', 'fees', 'charge', 'charges', 'total',
        'balance', 'salary', 'wage', 'payroll', 'bonus', 'commission', 'tax',
        'taxes', 'invoice', 'billing', 'payment', 'payments', 'pay',
        'payout', 'payouts', 'refund', 'refunds', 'transaction', 'txn',
        'account', 'accounts', 'bank', 'bankcard', 'card', 'cards',
        'cardnumber', 'card_no', 'pan', 'iban', 'swift', 'routing',
        'sortcode', 'wallet', 'payee', 'payer', 'beneficiary', 'settle',
        'settlement', 'ledger', 'finance', 'financial', 'fund', 'funds',
        'capital', 'budget', 'revenue', 'income', 'profit', 'debit',
        'credit', 'deposit', 'withdraw', 'withdrawal', 'transfer',
        'remittance', 'reimburse', 'reimbursement', 'crypto',
        '金额', '钱款', '款项', '账户', '账号', '银行', '银行卡', '卡号',
        '信用卡', '工资', '薪资', '薪酬', '奖金', '个税', '税', '发票',
        '账单', '付款', '支付', '收款', '回款', '退款', '余额', '币种',
        '汇率', '财务', '资金', '结算', '清算', '账本', '费用', '成本',
        '价格', '报价', '预算', '收入', '利润', '押金', '定金', '转账',
        '汇款', '报销', '红包',
    ),
    PII: (
        'email', 'e_mail', 'mail', 'phone', 'mobile', 'tel', 'telephone',
        'id_card', 'idcard', 'id_number', 'idno', 'ssn', 'passport',
        'real_name', 'full_name', 'first_name', 'last_name', 'customer_name',
        'user_name', 'person_name', 'contact_name', 'username', 'address',
        'addr', 'gender', 'birthday', 'birth_date', 'age', 'nationality',
        'contact',
        '邮箱', '邮件', '手机', '电话', '身份证', '护照', '姓名', '名字',
        '地址', '住址', '生日', '性别', '国籍', '联系人',
    ),
    METADATA: (
        'task_id', 'message_id', 'request_id', 'correlation_id', 'trace_id',
        'enqueue_time', 'created_at', 'updated_at',
    ),
    OPERATIONAL: (
        'id', 'uuid', 'order', 'job', 'task', 'workflow', 'batch', 'region',
        'zone', 'cluster', 'host', 'worker', 'node', 'queue', 'channel',
        'source', 'origin', 'status', 'state', 'stage', 'step', 'attempt',
        'retries', 'retry', 'priority', 'eta', 'delay', 'schedule',
        'scheduled', 'date', 'day', 'hour', 'minute', 'timestamp', 'time',
        'year', 'month', 'category', 'type', 'kind', 'mode', 'env',
        'environment', 'tenant', 'workspace', 'project', 'app', 'service',
        'version', 'ref', 'reference', 'code', 'label', 'tag', 'tags',
        'note', 'notes', 'comment', 'description', 'url', 'path', 'topic',
        'partition', 'offset', 'shard', 'index', 'limit', 'page', 'size',
        'count', 'number', 'no', 'seq', 'sequence', 'run', 'execution',
        'trigger', 'event', 'action', 'module', 'function', 'class',
        'handler', 'callback', 'pipeline', 'chain',
        '订单', '任务', '作业', '区域', '状态', '批次', '渠道', '来源',
        '重试', '优先级', '调度', '日期', '时间', '版本', '备注',
    ),
}


__all__ = [
    'PROJECTION_VERSION', 'PROJECTION_SCHEMA_VERSION',
    'DEFAULT_FIELD_CONFIG_VERSION', 'REDACTION_PLACEHOLDER',
    'DENIED_PLACEHOLDER', 'FINANCIAL', 'PII', 'SECRET', 'METADATA',
    'OPERATIONAL', 'UNKNOWN', 'CATEGORY_PRIORITY', 'ROLE_AUDITOR',
    'ROLE_ONCALL', 'ROLE_REVIEWER', 'AuditError', 'AuditAccessDenied',
    'FieldConfig', 'AuditPolicy', 'AliasResolver', 'ResolvedName',
    'AccessDecision', 'FailureProjection', 'AuditProjection',
    'AuditProjector', 'AuditReport', 'AuditEvidenceLedger',
    'normalize_field_name', 'extract_task_func',
    'project_message', 'project_bytes', 'project_task', 'format_failure',
    'audit_queue', 'audit_message', 'inspect_message', 'audit_projection',
    'build_audit_projection', 'main',
    'Projection', 'AuditView', 'ProjectionDocument', 'Projector',
    'Auditor', 'ProjectionEngine', 'VisibilityPolicy', 'AccessPolicy',
    'FieldPolicy', 'FieldConfiguration', 'ViewManifest', 'AccessManifest',
    'FailureReport', 'FormattedFailure', 'ProjectionReport',
    'AuditReportBuilder', 'EvidenceStore', 'AuditArchive',
    'ProjectionArchive', 'AliasMap',
]


def normalize_field_name(name):
    """Normalize a field name for vocabulary matching.

    CamelCase is split on case boundaries and separators are collapsed to
    underscores.  CJK characters are preserved so Chinese field vocabulary
    can be matched as substrings.
    """
    text = str(name)
    text = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', text)
    text = re.sub(r'[^0-9A-Za-z\u4e00-\u9fff]+', '_', text)
    return text.strip('_').lower()


def json_default(value):
    if hasattr(value, 'isoformat'):
        try:
            return value.isoformat()
        except Exception:
            return str(value)
    if isinstance(value, bytes):
        return '<bytes: %d>' % len(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    return str(value)


def value_type_name(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'bool'
    return type(value).__name__


def extract_task_func(task_class):
    """Return the raw user function captured by a dynamic Task class.

    Huey builds a per-decorator Task subclass whose execute closure
    references the original function.  Reading the closure lets the
    projection recover parameter names even when the auditor process does
    not have the task wrapper at hand.
    """
    execute = getattr(task_class, 'execute', None)
    closure = getattr(execute, '__closure__', None) if execute is not None else None
    if not closure:
        return None
    for cell in closure:
        try:
            content = cell.cell_contents
        except ValueError:
            continue
        if callable(content) and getattr(content, '__name__', '') != 'execute':
            return content
    return None


def signature_positional_names(func):
    """Return positional parameter names and whether **kwargs is used."""
    if func is None:
        return [], False
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return [], False
    names = []
    has_var_keyword = False
    for parameter in signature.parameters.values():
        if parameter.kind in (inspect.Parameter.POSITIONAL_ONLY,
                              inspect.Parameter.POSITIONAL_OR_KEYWORD):
            names.append(parameter.name)
        elif parameter.kind == inspect.Parameter.VAR_KEYWORD:
            has_var_keyword = True
    return names, has_var_keyword


class AuditError(HueyException):
    """Base class for audit projection errors."""


class AuditAccessDenied(AuditError):
    """Raised when a viewer is not permitted to read a result payload."""


class FieldConfig(object):
    """Versioned field-category and redaction configuration.

    A configuration is a snapshot: its version is stamped into every
    projection it produces.  Changing the vocabulary or overrides and
    bumping the version only affects reports built afterwards.
    """

    def __init__(self, version=DEFAULT_FIELD_CONFIG_VERSION,
                 category_patterns=None, field_categories=None,
                 placeholder=REDACTION_PLACEHOLDER,
                 redact_categories=(FINANCIAL,), mask_card_numbers=True):
        self.version = version
        self.category_patterns = dict(category_patterns or {})
        self.field_categories = dict(field_categories or {})
        self.placeholder = placeholder
        self.redact_categories = tuple(redact_categories)
        self.mask_card_numbers = mask_card_numbers
        self._patterns = self._build_patterns()

    def _build_patterns(self):
        patterns = []
        for priority, category in enumerate(CATEGORY_PRIORITY):
            for keyword in DEFAULT_KEYWORDS.get(category, ()):
                if any('\u4e00' <= char <= '\u9fff' for char in keyword):
                    regex = re.compile(re.escape(keyword), re.IGNORECASE)
                    patterns.append((priority, category, regex, 'raw'))
                else:
                    regex = re.compile(
                        r'(?:^|_)' + re.escape(keyword) + r'(?:s)?(?:_|$)',
                        re.IGNORECASE)
                    patterns.append((priority, category, regex, 'normalized'))
        for category, regexes in self.category_patterns.items():
            priority = (CATEGORY_PRIORITY.index(category)
                        if category in CATEGORY_PRIORITY
                        else len(CATEGORY_PRIORITY))
            for pattern in regexes:
                regex = pattern if hasattr(pattern, 'search') else re.compile(
                    pattern, re.IGNORECASE)
                patterns.append((priority, category, regex, 'normalized'))
        return patterns

    def category_for(self, field_name):
        """Classify a field name into one of CATEGORY_PRIORITY."""
        raw = str(field_name)
        if raw in self.field_categories:
            return self.field_categories[raw]
        normalized = normalize_field_name(raw)
        if normalized in self.field_categories:
            return self.field_categories[normalized]
        for _priority, category, regex, target in self._patterns:
            haystack = raw.lower() if target == 'raw' else normalized
            if regex.search(haystack):
                return category
        return UNKNOWN

    def decide(self, category):
        """Return the visibility decision for a category."""
        if category in self.redact_categories:
            return 'redact'
        return 'allow'

    def describe(self):
        return {
            'kind': 'FieldConfig',
            'version': self.version,
            'placeholder': self.placeholder,
            'redact_categories': list(self.redact_categories),
            'mask_card_numbers': self.mask_card_numbers,
            'field_categories': dict(self.field_categories),
        }

    def redact_object(self, value, path='', events=None):
        """Recursively project a value, replacing redacted-category leaves.

        Returns the projected value.  When events is a list it receives one
        record per redacted leaf (path, field, category, decision).
        """
        if events is None:
            events = []
        if isinstance(value, dict):
            projected = {}
            for key, item in value.items():
                child_path = '%s.%s' % (path, key) if path else str(key)
                category = self.category_for(str(key))
                decision = self.decide(category)
                if decision == 'redact':
                    events.append({'path': child_path, 'field': str(key),
                                   'category': category, 'decision': decision})
                    projected[key] = self.placeholder
                elif decision == 'deny':
                    events.append({'path': child_path, 'field': str(key),
                                   'category': category, 'decision': decision})
                    projected[key] = DENIED_PLACEHOLDER
                else:
                    projected[key] = self.redact_object(
                        item, path=child_path, events=events)
            return projected
        if isinstance(value, (list, tuple)):
            return [self.redact_object(item, path='%s[%d]' % (path, index),
                                       events=events)
                    for index, item in enumerate(value)]
        return value

    def redact_text(self, text, sensitive_values=(), field_names=()):
        """Mask sensitive material inside formatted error/traceback text.

        Three complementary masks are applied: literal values captured from
        redacted parameters, field=value / field: value assignments for the
        message's redacted field names and the financial vocabulary, and
        long digit runs that look like card numbers.  The returned info only
        records field names and counts, never the masked secrets.
        """
        info = {'fields_masked': [], 'literal_values_masked': 0,
                'card_numbers_masked': 0}
        if text is None:
            return '', info
        if not isinstance(text, str):
            text = str(text)
        out = text

        names = []
        text_vocabulary = list(field_names or [])
        for category in (FINANCIAL, SECRET, PII):
            text_vocabulary.extend(DEFAULT_KEYWORDS.get(category, ()))
        for name in text_vocabulary:
            name = str(name)
            if name and name not in names:
                names.append(name)
        if names:
            names.sort(key=len, reverse=True)
            alternation = '|'.join(re.escape(name) for name in names)
            assignment = re.compile(
                r'(?i)\b(' + alternation + r')'
                r'(\s*["\']?\s*[:=]\s*["\']?)'
                r'([^\s,"\'\)\]}>]+)')

            def mask_assignment(match):
                info['fields_masked'].append(match.group(1).lower())
                return match.group(1) + match.group(2) + self.placeholder

            out = assignment.sub(mask_assignment, out)
            info['fields_masked'] = sorted(set(info['fields_masked']))

        for value in dict.fromkeys(v for v in sensitive_values if v):
            rendered = str(value)
            if len(rendered) < 4:
                continue
            if rendered in out:
                out = out.replace(rendered, self.placeholder)
                info['literal_values_masked'] += 1

        if self.mask_card_numbers:
            def mask_card(match):
                info['card_numbers_masked'] += 1
                return self.placeholder

            out = re.sub(r'\b\d{13,19}\b', mask_card, out)

        return out, info


class AuditPolicy(FieldConfig):
    """Viewer-facing visibility policy built on a FieldConfig."""

    def __init__(self, version=DEFAULT_FIELD_CONFIG_VERSION,
                 role=ROLE_AUDITOR, redact_categories=(FINANCIAL,),
                 deny_categories=(), visible_categories=None,
                 allow_result_read=True, field_categories=None,
                 category_patterns=None, placeholder=REDACTION_PLACEHOLDER,
                 mask_card_numbers=True, redact_fields=None,
                 sensitive_fields=None, financial_fields=None):
        field_categories = dict(field_categories or {})
        for field_name in list(financial_fields or []) + \
                list(redact_fields or []) + list(sensitive_fields or []):
            field_categories.setdefault(str(field_name), FINANCIAL)
        super(AuditPolicy, self).__init__(
            version=version, category_patterns=category_patterns,
            field_categories=field_categories, placeholder=placeholder,
            redact_categories=redact_categories,
            mask_card_numbers=mask_card_numbers)
        self.role = role
        self.deny_categories = tuple(deny_categories)
        self.visible_categories = (tuple(visible_categories)
                                   if visible_categories else None)
        self.allow_result_read = allow_result_read

    def decide(self, category):
        if category in self.deny_categories:
            return 'deny'
        if self.visible_categories is not None and \
                category not in self.visible_categories:
            return 'deny'
        return super(AuditPolicy, self).decide(category)

    def can_view(self, field_name=None, category=None):
        if category is None:
            category = self.category_for(field_name)
        return self.decide(category) == 'allow'

    def describe(self):
        data = super(AuditPolicy, self).describe()
        data.update({
            'kind': 'AuditPolicy',
            'role': self.role,
            'deny_categories': list(self.deny_categories),
            'visible_categories': (list(self.visible_categories)
                                  if self.visible_categories else None),
            'allow_result_read': self.allow_result_read,
        })
        return data


class ResolvedName(object):
    """Result of resolving an observed job name through aliases/registry."""

    def __init__(self, name, canonical, alias_path, task_class, registered,
                 func=None):
        self.name = name
        self.canonical = canonical
        self.alias_path = list(alias_path)
        self.task_class = task_class
        self.registered = registered
        self.func = func
        self.module = getattr(task_class, '__module__', None) if task_class else None
        self.class_name = getattr(task_class, '__name__', None) if task_class else None
        if func is not None:
            self.qualname = getattr(func, '__qualname__', None) or getattr(
                func, '__name__', None)
        elif task_class is not None:
            self.qualname = self.class_name
        else:
            self.qualname = None

    def to_dict(self):
        return {
            'name': self.name,
            'canonical_name': self.canonical,
            'alias_path': self.alias_path,
            'aliased': len(self.alias_path) > 1,
            'registered': self.registered,
            'module': self.module,
            'task_class': self.class_name,
            'callable': self.qualname,
        }


class AliasResolver(object):
    """Resolve observed job names through an alias map and a registry.

    Alias chains are followed to their terminal name.  Cycles raise
    AuditError rather than looping forever.
    """

    def __init__(self, aliases=None, registry=None):
        self.aliases = dict(aliases or {})
        self.registry = registry

    def resolve(self, name):
        path = [name]
        current = name
        seen = set()
        while current in self.aliases:
            if current in seen:
                cycle = ' -> '.join(path + [current])
                raise AuditError('Alias cycle detected: %s' % cycle)
            seen.add(current)
            current = self.aliases[current]
            path.append(current)

        task_class = None
        registered = False
        if self.registry is not None:
            try:
                task_class = self.registry.string_to_task(current)
                registered = True
            except HueyException:
                task_class = None
            if task_class is None and current != name:
                try:
                    task_class = self.registry.string_to_task(name)
                    registered = True
                except HueyException:
                    task_class = None

        func = extract_task_func(task_class) if task_class is not None else None
        return ResolvedName(name=name, canonical=current, alias_path=path,
                            task_class=task_class, registered=registered,
                            func=func)


class AccessDecision(object):
    """Viewer visibility manifest computed before any result is read."""

    def __init__(self, data):
        self._data = dict(data or {})

    def to_dict(self):
        return copy.deepcopy(self._data)

    @property
    def role(self):
        return self._data.get('role')

    @property
    def decisions(self):
        return dict(self._data.get('decisions', {}))

    @property
    def categories(self):
        return dict(self._data.get('categories', {}))

    def decision(self, path):
        return self._data.get('decisions', {}).get(path)

    def can_view(self, path):
        return self.decision(path) == 'allow'

    def is_redacted(self, path):
        return self.decision(path) == 'redact'

    @property
    def allowed_paths(self):
        return list(self._data.get('allowed_paths', []))

    @property
    def redacted_paths(self):
        return list(self._data.get('redacted_paths', []))

    @property
    def denied_paths(self):
        return list(self._data.get('denied_paths', []))

    @property
    def allowed_categories(self):
        return list(self._data.get('allowed_categories', []))

    @property
    def redacted_categories(self):
        return list(self._data.get('redacted_categories', []))

    @property
    def denied_categories(self):
        return list(self._data.get('denied_categories', []))

    @property
    def result_read(self):
        return dict(self._data.get('result_read', {}))


class FailureProjection(object):
    """Redacted view of a Huey failure (error metadata or live exception)."""

    def __init__(self, data):
        self._data = dict(data or {})

    def to_dict(self):
        return copy.deepcopy(self._data)

    def to_json(self, indent=2):
        return json.dumps(self._data, indent=indent, ensure_ascii=False,
                          default=json_default)

    @property
    def kind(self):
        return self._data.get('kind')

    @property
    def error(self):
        return self._data.get('error', '')

    @property
    def message(self):
        return self._data.get('error', '')

    @property
    def traceback(self):
        return self._data.get('traceback', '')

    @property
    def task_id(self):
        return self._data.get('task_id')

    @property
    def retries(self):
        return self._data.get('retries')

    @property
    def frames(self):
        return list(self._data.get('frames', []))

    @property
    def redaction(self):
        return dict(self._data.get('redaction', {}))

    def __str__(self):
        return self.error or ''


class AuditProjection(object):
    """A versioned, redacted projection of one task message tree."""

    def __init__(self, document, sensitive_values=None):
        self._document = document
        # Raw values of redacted leaves are kept only on the in-memory
        # object so failure text can be masked precisely; they are never
        # part of the serializable document.
        self.sensitive_values = list(sensitive_values or [])

    @property
    def document(self):
        return self._document

    def to_dict(self):
        return copy.deepcopy(self._document)

    def to_json(self, indent=2):
        return json.dumps(self._document, indent=indent, ensure_ascii=False,
                          default=json_default)

    @classmethod
    def from_dict(cls, data):
        return cls(copy.deepcopy(data))

    def __getitem__(self, key):
        return self._document[key]

    def get(self, key, default=None):
        return self._document.get(key, default)

    @property
    def id(self):
        return self._document['task']['id']

    task_id = id

    @property
    def job_name(self):
        return self._document['task']['name']

    @property
    def projection_version(self):
        return self._document['projection_version']

    @property
    def field_config_version(self):
        return self._document['field_config_version']

    @property
    def version(self):
        return self._document['projection_version']

    @property
    def fields(self):
        return list(self._document.get('fields', []))

    @property
    def parameters(self):
        return self._document.get('parameters', {})

    @property
    def args(self):
        return self._document.get('parameters', {}).get('args', [])

    @property
    def kwargs(self):
        return self._document.get('parameters', {}).get('kwargs', {})

    @property
    def source(self):
        return self._document.get('source', {})

    @property
    def trigger(self):
        return self._document.get('trigger', {})

    @property
    def task(self):
        return self._document.get('task', {})

    @property
    def access(self):
        return AccessDecision(self._document.get('access', {}))

    @property
    def failure(self):
        data = self._document.get('failure')
        return FailureProjection(data) if data else None

    def _children(self, key):
        return [AuditProjection(child) for child in self._document.get(key, [])]

    @property
    def chain(self):
        """Projections of on_complete successors, in execution order."""
        return self._children('chain')

    @property
    def error_handlers(self):
        return self._children('error_handlers')

    @property
    def chord_callbacks(self):
        return self._children('chord_callbacks')

    def walk(self):
        """Yield this projection and every followed chain/handler/callback."""
        yield self
        for key in ('chain', 'error_handlers', 'chord_callbacks'):
            for child in self._children(key):
                yield child


TRIGGER_DESCRIPTIONS = {
    'enqueue': 'Task enqueued directly (delay/call) without scheduling.',
    'scheduled': 'Task carries an eta and was delivered through scheduling.',
    'periodic': 'Registered periodic/crontab task fired by the scheduler.',
    'chain_successor': 'Node reached as an on_complete chain successor.',
    'error_handler': 'Node reached as an on_error failure handler.',
    'chord_callback': 'Node reached as a chord completion callback.',
}


class AuditProjector(object):
    """Builds AuditProjection documents from Huey messages."""

    def __init__(self, huey=None, policy=None, aliases=None, serializer=None,
                 registry=None):
        self.huey = huey
        self.policy = policy if policy is not None else AuditPolicy()
        if serializer is not None:
            self.serializer = serializer
        elif huey is not None and getattr(huey, 'serializer', None) is not None:
            self.serializer = huey.serializer
        else:
            self.serializer = Serializer()
        if registry is not None:
            self.registry = registry
        elif huey is not None:
            self.registry = getattr(huey, '_registry', None)
        else:
            self.registry = None
        self.aliases = AliasResolver(aliases, self.registry)

    # -- entry points -------------------------------------------------------

    def project(self, obj):
        if isinstance(obj, Message):
            return self.project_message(obj)
        if isinstance(obj, (bytes, bytearray)):
            return self.project_bytes(bytes(obj))
        if hasattr(obj, 'args') and hasattr(obj, 'kwargs') and \
                hasattr(obj, 'on_complete'):
            return self.project_task(obj)
        raise AuditError('Cannot project object of type %s' % type(obj).__name__)

    def project_bytes(self, data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        message = self.serializer.deserialize(data)
        return self.project_message(message)

    def project_task(self, task):
        if self.registry is None:
            raise AuditError('A Huey instance or Registry is required to '
                             'project a Task instance')
        message = self.registry.create_message(task)
        return self.project_message(message)

    def view_plan(self, obj):
        return self.project(obj).access

    def authorize(self, obj):
        """Decide the visibility manifest for a message before reading."""
        return self.view_plan(obj)

    def scan_queue(self, which='pending', limit=None, huey=None):
        huey = huey or self.huey
        if huey is None:
            raise AuditError('AuditProjector is not bound to a Huey instance')
        storage = huey.storage
        if which == 'pending':
            items = storage.enqueued_items(limit)
        elif which == 'scheduled':
            items = storage.scheduled_items(limit)
        else:
            raise ValueError('which must be "pending" or "scheduled"')
        report = AuditReport()
        for data in items:
            try:
                report.add(self.project_bytes(data))
            except Exception as exc:  # one bad blob must not stop the scan
                report.errors.append({'input': 'serialized-message',
                                      'error': repr(exc)})
        return report

    # -- projection construction -------------------------------------------

    def project_message(self, message, edge='root', depth=0, parent_id=None):
        if not isinstance(message, Message):
            raise AuditError('project_message expects a huey.registry.Message')
        root_doc, sensitive = self._build_node_doc(message, 'root', 0, None)
        root = AuditProjection(root_doc, sensitive_values=sensitive)
        buckets = {
            'on_complete': root_doc['chain'],
            'on_error': root_doc['error_handlers'],
            'chord_callback': root_doc['chord_callbacks'],
        }
        frontier = deque()
        self._push_edges(message, frontier, 0)
        seen = {id(message)}
        while frontier:
            child, child_edge, child_depth, child_parent = frontier.popleft()
            if id(child) in seen:
                continue
            seen.add(id(child))
            child_doc, _ = self._build_node_doc(
                child, child_edge, child_depth, child_parent)
            buckets[child_edge].append(child_doc)
            self._push_edges(child, frontier, child_depth)
        return root

    def _push_edges(self, node, frontier, depth):
        next_depth = depth + 1
        if node.on_complete is not None:
            frontier.append((node.on_complete, 'on_complete',
                             next_depth, node.id))
        if node.on_error is not None:
            frontier.append((node.on_error, 'on_error',
                             next_depth, node.id))
        callback = self._chord_callback(node.chord_config)
        if callback is not None:
            frontier.append((callback, 'chord_callback',
                             next_depth, node.id))

    @staticmethod
    def _chord_callback(chord_config):
        if chord_config is None:
            return None
        if isinstance(chord_config, tuple):
            return chord_config[3] if len(chord_config) > 3 else None
        return getattr(chord_config, 'callback', None)

    def _build_node_doc(self, message, edge, depth, parent_id):
        resolved = self.aliases.resolve(message.name)
        fields, args, kwargs, structure, events, sensitive = \
            self._build_parameters(message, resolved)
        access = self._build_access(fields, events)
        trigger = self._build_trigger(message, resolved, edge, depth, parent_id)
        doc = {
            'projection_version': PROJECTION_VERSION,
            'projection_schema_version': PROJECTION_SCHEMA_VERSION,
            'field_config_version': self.policy.version,
            'policy': self.policy.describe(),
            'queue': self._queue_info(),
            'task': self._task_doc(message),
            'source': resolved.to_dict(),
            'trigger': trigger,
            'parameters': {
                'args': args,
                'kwargs': kwargs,
                'structure': structure,
            },
            'fields': fields,
            'redaction_events': events,
            'access': access,
            'chain': [],
            'error_handlers': [],
            'chord_callbacks': [],
            'failure': None,
            'result': None,
        }
        doc['source']['trigger'] = trigger['kind']
        return doc, sensitive

    def _queue_info(self):
        huey = self.huey
        storage = getattr(huey, 'storage', None) if huey is not None else None
        return {
            'queue_name': getattr(huey, 'name', None) if huey is not None else None,
            'storage': type(storage).__name__ if storage is not None else None,
            'serializer': type(self.serializer).__name__,
            'compression': bool(getattr(self.serializer, 'comp', False)),
        }

    @staticmethod
    def _task_doc(message):
        return {
            'id': message.id,
            'name': message.name,
            'eta': json_default(message.eta) if message.eta is not None else None,
            'retries': message.retries,
            'retry_delay': message.retry_delay,
            'retry_backoff': message.retry_backoff,
            'priority': message.priority,
            'expires': message.expires,
            'expires_resolved': message.expires_resolved,
            'timeout': message.timeout,
            'chord_config': AuditProjector._chord_summary(message.chord_config),
        }

    @staticmethod
    def _chord_summary(chord_config):
        if chord_config is None:
            return None
        if isinstance(chord_config, tuple):
            cid, size, index = chord_config[0], chord_config[1], chord_config[2]
        else:
            cid = getattr(chord_config, 'cid', None)
            size = getattr(chord_config, 'size', None)
            index = getattr(chord_config, 'idx', None)
        return {'cid': cid, 'size': size, 'index': index}

    def _build_trigger(self, message, resolved, edge, depth, parent_id):
        if edge == 'on_complete':
            kind = 'chain_successor'
        elif edge == 'on_error':
            kind = 'error_handler'
        elif edge == 'chord_callback':
            kind = 'chord_callback'
        elif resolved.task_class is not None and \
                hasattr(resolved.task_class, 'validate_datetime'):
            kind = 'periodic'
        elif message.eta is not None:
            kind = 'scheduled'
        else:
            kind = 'enqueue'
        return {
            'kind': kind,
            'edge': edge,
            'depth': depth,
            'parent_task_id': parent_id,
            'description': TRIGGER_DESCRIPTIONS.get(kind, kind),
            'evidence': {
                'eta': json_default(message.eta) if message.eta is not None else None,
                'retries': message.retries,
                'retry_delay': message.retry_delay,
                'retry_backoff': message.retry_backoff,
                'priority': message.priority,
            },
        }

    def _build_parameters(self, message, resolved):
        positional_names, has_var_keyword = signature_positional_names(
            resolved.func)
        fields = []
        projected_args = []
        projected_kwargs = {}
        events = []
        sensitive = []

        for index, value in enumerate(tuple(message.args or ())):
            field_name = (positional_names[index]
                          if index < len(positional_names)
                          else 'arg_%d' % index)
            path = 'args.%d' % index
            category = self.policy.category_for(field_name)
            decision = self.policy.decide(category)
            fields.append(self._field_info(
                path, field_name, 'args', index, value, category, decision))
            projected_args.append(self._project_top_value(
                value, field_name, path, category, decision, events, sensitive))

        for key, value in dict(message.kwargs or {}).items():
            field_name = str(key)
            path = 'kwargs.%s' % field_name
            category = self.policy.category_for(field_name)
            decision = self.policy.decide(category)
            fields.append(self._field_info(
                path, field_name, 'kwargs', None, value, category, decision))
            projected_kwargs[field_name] = self._project_top_value(
                value, field_name, path, category, decision, events, sensitive)

        structure = {
            'arg_count': len(message.args or ()),
            'keyword_count': len(message.kwargs or {}),
            'has_var_keyword': has_var_keyword,
            'positional': [
                {key: field[key] for key in ('position', 'name', 'type',
                                              'category')}
                for field in fields if field['location'] == 'args'],
            'keyword': [
                {key: field[key] for key in ('name', 'type', 'category')}
                for field in fields if field['location'] == 'kwargs'],
            'schema_digest': self._schema_digest(fields),
        }
        return (fields, projected_args, projected_kwargs, structure,
                events, sensitive)

    @staticmethod
    def _field_info(path, name, location, position, value, category, decision):
        return {
            'path': path,
            'name': name,
            'location': location,
            'position': position,
            'type': value_type_name(value),
            'category': category,
            'decision': decision,
            'visible': decision == 'allow',
            'redacted': decision == 'redact',
            'denied': decision == 'deny',
            'has_value': value is not None,
        }

    def _project_top_value(self, value, field_name, path, category, decision,
                           events, sensitive):
        if decision == 'deny':
            events.append({'path': path, 'field': field_name,
                           'category': category, 'decision': 'deny'})
            return DENIED_PLACEHOLDER
        if decision == 'redact':
            events.append({'path': path, 'field': field_name,
                           'category': category, 'decision': 'redact'})
            self._collect_sensitive(value, sensitive)
            return self.policy.placeholder
        return self.policy.redact_object(value, path=path, events=events)

    @staticmethod
    def _collect_sensitive(value, sensitive):
        if isinstance(value, str):
            if value:
                sensitive.append(value)
        elif isinstance(value, bool):
            return
        elif isinstance(value, (int, float)):
            rendered = str(value)
            if len(rendered.replace('.', '').replace('-', '').replace('+', '')) >= 4:
                sensitive.append(rendered)
        elif value is not None:
            rendered = str(value)
            if len(rendered) >= 4:
                sensitive.append(rendered)

    @staticmethod
    def _schema_digest(fields):
        canonical = json.dumps(
            [[field['location'], field['name'], field['type'],
              field['category']] for field in fields],
            ensure_ascii=False, sort_keys=True)
        return hashlib.sha1(canonical.encode('utf-8')).hexdigest()[:12]

    def _build_access(self, fields, events):
        decisions = {field['path']: field['decision'] for field in fields}
        for event in events:
            decisions.setdefault(event['path'], event['decision'])
        return {
            'role': getattr(self.policy, 'role', ROLE_AUDITOR),
            'decisions': decisions,
            'allowed_paths': sorted(path for path, decision in decisions.items()
                                   if decision == 'allow'),
            'redacted_paths': sorted(path for path, decision in decisions.items()
                                    if decision == 'redact'),
            'denied_paths': sorted(path for path, decision in decisions.items()
                                   if decision == 'deny'),
            'categories': {
                category: sum(1 for field in fields
                               if field['category'] == category)
                for category in CATEGORY_PRIORITY
                if any(field['category'] == category for field in fields)
            },
            'allowed_categories': [category for category in CATEGORY_PRIORITY
                                   if self.policy.decide(category) == 'allow'],
            'redacted_categories': [category for category in CATEGORY_PRIORITY
                                    if self.policy.decide(category) == 'redact'],
            'denied_categories': [category for category in CATEGORY_PRIORITY
                                   if self.policy.decide(category) == 'deny'],
            'result_read': {
                'allowed': bool(getattr(self.policy, 'allow_result_read', True)),
                'basis': ('Visibility is decided from the serialized message '
                          'and field policy before opening the result store.'),
            },
        }

    # -- results and failures -----------------------------------------------

    def project_result_value(self, value):
        events = []
        projected = self.policy.redact_object(value, path='result',
                                              events=events)
        return projected, events

    def read_result(self, task_id, projection=None, huey=None, peek=True):
        """Read a stored result only after the policy gate is satisfied."""
        if not getattr(self.policy, 'allow_result_read', True):
            raise AuditAccessDenied(
                'Policy role %r is not permitted to read results'
                % getattr(self.policy, 'role', None))
        huey = huey or self.huey
        if huey is None:
            raise AuditError('A Huey instance is required to read results')
        raw = huey.get_raw(task_id, peek=peek)
        if raw is EmptyData:
            return None
        value = huey.serializer.deserialize(raw)
        return self.project_result(value, projection=projection)

    def project_result(self, value, projection=None):
        if isinstance(value, Error):
            return self.project_failure(error=value, projection=projection)
        if isinstance(value, dict) and 'error' in value and \
                'traceback' in value and 'task_id' in value:
            return self.project_failure(error_result=value,
                                        projection=projection)
        projected, events = self.project_result_value(value)
        return {
            'kind': 'result',
            'value': projected,
            'redaction_events': events,
            'field_config_version': self.policy.version,
        }

    def project_failure(self, error=None, exc=None, error_result=None,
                        projection=None, task=None):
        metadata = None
        if isinstance(error, Error):
            metadata = error.metadata
        elif isinstance(error, dict):
            metadata = error
        if metadata is None and error_result is not None:
            if isinstance(error_result, Error):
                metadata = error_result.metadata
            elif isinstance(error_result, dict):
                metadata = error_result

        if metadata is not None:
            raw_error = metadata.get('error') or ''
            raw_traceback = metadata.get('traceback') or ''
            task_id = metadata.get('task_id')
            retries = metadata.get('retries')
            kind = 'huey_error_result'
            frames = []
        elif exc is not None:
            raw_error = repr(exc)
            raw_traceback = ''.join(traceback.format_exception(
                type(exc), exc, exc.__traceback__))
            task_id = getattr(task, 'id', None)
            retries = getattr(task, 'retries', None)
            kind = type(exc).__name__
            frames = self._format_frames(exc)
        else:
            raise AuditError('project_failure requires an Error result, a '
                             'metadata mapping, or an exception instance')

        sensitive = list(getattr(projection, 'sensitive_values', None) or [])
        field_names = []
        if projection is not None:
            field_names = [field['name'] for field in projection.document.get(
                'fields', []) if field.get('redacted')]

        error_text, error_info = self.policy.redact_text(
            raw_error, sensitive, field_names)
        traceback_text, traceback_info = self.policy.redact_text(
            raw_traceback, sensitive, field_names)

        doc = {
            'kind': kind,
            'error': error_text,
            'traceback': traceback_text,
            'frames': frames,
            'task_id': task_id or (projection.id if projection is not None else None),
            'retries': retries,
            'field_config_version': self.policy.version,
            'redaction': {
                'applied': True,
                'error': error_info,
                'traceback': traceback_info,
            },
        }
        return FailureProjection(doc)

    def _format_frames(self, exc):
        frames = []
        traceback_obj = getattr(exc, '__traceback__', None)
        if traceback_obj is None:
            return frames
        for summary in traceback.extract_tb(traceback_obj):
            line = summary.line or ''
            redacted_line, _ = self.policy.redact_text(line, [], [])
            frames.append({
                'filename': summary.filename,
                'lineno': summary.lineno,
                'function': summary.name,
                'line': redacted_line,
            })
        return frames


class AuditReport(object):
    """A versioned collection of projections with per-job structure views."""

    def __init__(self, projections=None, title='Huey audit projection report'):
        self.title = title
        self.projections = []
        self.errors = []
        for projection in projections or []:
            self.add(projection)

    def add(self, projection):
        if isinstance(projection, AuditProjection):
            self.projections.append(projection)
        elif isinstance(projection, dict):
            self.projections.append(AuditProjection.from_dict(projection))
        else:
            raise TypeError('AuditReport.add expects an AuditProjection or dict')
        return projection

    def to_dict(self):
        return {
            'report_kind': 'huey-audit-report',
            'projection_version': PROJECTION_VERSION,
            'title': self.title,
            'count': len(self.projections),
            'projections': [projection.to_dict()
                             for projection in self.projections],
            'jobs': self.job_views(),
            'errors': self.errors,
        }

    def to_json(self, indent=2):
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False,
                          default=json_default)

    def job_views(self):
        jobs = {}
        order = []
        for projection in self.projections:
            job_name = projection.job_name
            if job_name not in jobs:
                jobs[job_name] = {
                    'job_name': job_name,
                    'message_count': 0,
                    'canonical_names': set(),
                    'alias_names': set(),
                    'structures': {},
                    'structure_order': [],
                }
                order.append(job_name)
            job = jobs[job_name]
            job['message_count'] += 1
            source = projection.source or {}
            if source.get('canonical_name'):
                job['canonical_names'].add(source['canonical_name'])
            for alias in source.get('alias_path', []) or []:
                if alias != job_name:
                    job['alias_names'].add(alias)

            structure = projection.parameters.get('structure', {})
            digest = structure.get('schema_digest') or 'unknown'
            if digest not in job['structures']:
                categories = {}
                for field in projection.fields:
                    categories[field['category']] = \
                        categories.get(field['category'], 0) + 1
                job['structures'][digest] = {
                    'schema_digest': digest,
                    'message_count': 1,
                    'arg_count': structure.get('arg_count', 0),
                    'keyword_count': structure.get('keyword_count', 0),
                    'fields': [{
                        'path': field['path'],
                        'name': field['name'],
                        'location': field['location'],
                        'type': field['type'],
                        'category': field['category'],
                        'decision': field['decision'],
                    } for field in projection.fields],
                    'categories': categories,
                    'redacted_field_count': sum(
                        1 for field in projection.fields if field['redacted']),
                }
                job['structure_order'].append(digest)
            else:
                job['structures'][digest]['message_count'] += 1

        views = {}
        for job_name in order:
            job = jobs[job_name]
            views[job_name] = {
                'job_name': job_name,
                'message_count': job['message_count'],
                'structure_count': len(job['structure_order']),
                'canonical_names': sorted(job['canonical_names']),
                'alias_names': sorted(job['alias_names']),
                'structures': [job['structures'][digest]
                               for digest in job['structure_order']],
            }
        return views


class AuditEvidenceLedger(object):
    """Append-only store of versioned audit evidence records.

    Each record is a self-contained projection document carrying its own
    projection_version and field_config_version.  Writing a JSONL ledger
    makes the immutability explicit: new field configuration creates new
    records with a new version, never rewriting historical evidence.
    """

    def __init__(self, path=None):
        self.path = path
        self.records = []
        if path is not None and os.path.exists(path):
            self.load(path)

    def record(self, projection):
        if isinstance(projection, AuditProjection):
            document = projection.to_dict()
        elif isinstance(projection, dict):
            document = copy.deepcopy(projection)
        else:
            raise TypeError('AuditEvidenceLedger.record expects an '
                            'AuditProjection or projection dict')
        self.records.append(document)
        if self.path is not None:
            with open(self.path, 'a', encoding='utf-8') as handle:
                handle.write(json.dumps(document, ensure_ascii=False,
                                        default=json_default) + '\n')
        return document

    def load(self, path=None):
        path = path or self.path
        records = []
        with open(path, 'r', encoding='utf-8') as handle:
            for line in handle:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        self.records = records
        return records

    def __len__(self):
        return len(self.records)

    def __iter__(self):
        return iter(self.records)


# Functional convenience API -------------------------------------------------

def project_message(message, policy=None, registry=None, aliases=None):
    return AuditProjector(policy=policy, registry=registry,
                          aliases=aliases).project_message(message)


def project_bytes(data, serializer=None, policy=None, registry=None,
                  aliases=None, huey=None):
    return AuditProjector(huey=huey, policy=policy, serializer=serializer,
                          registry=registry, aliases=aliases).project_bytes(data)


def project_task(task, registry, policy=None, aliases=None):
    return AuditProjector(policy=policy, registry=registry,
                         aliases=aliases).project_task(task)


def format_failure(error=None, exc=None, error_result=None, projection=None,
                   policy=None, task=None):
    return AuditProjector(policy=policy).project_failure(
        error=error, exc=exc, error_result=error_result,
        projection=projection, task=task)


def audit_queue(huey, policy=None, aliases=None, which='pending', limit=None):
    return AuditProjector(huey=huey, policy=policy,
                          aliases=aliases).scan_queue(which=which, limit=limit)


def audit_message(message, policy=None, registry=None, aliases=None):
    return project_message(message, policy=policy, registry=registry,
                           aliases=aliases)


def inspect_message(message, policy=None, registry=None, aliases=None):
    return project_message(message, policy=policy, registry=registry,
                           aliases=aliases)


def audit_projection(obj, policy=None, aliases=None, serializer=None,
                      registry=None, huey=None):
    return AuditProjector(huey=huey, policy=policy, aliases=aliases,
                         serializer=serializer, registry=registry).project(obj)


build_audit_projection = audit_projection


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='python -m huey.audit',
        description='Project serialized Huey task messages into versioned, '
                    'redacted audit reports.')
    parser.add_argument('files', nargs='+',
                        help='Files containing serialized Huey Message blobs.')
    parser.add_argument('--aliases',
                        help='JSON file mapping observed names to canonical '
                             'job names.')
    parser.add_argument('--config-version', default=DEFAULT_FIELD_CONFIG_VERSION)
    parser.add_argument('--role', default=ROLE_AUDITOR)
    parser.add_argument('--output', '-o', default=None,
                        help='Write the JSON report to this file.')
    options = parser.parse_args(argv)

    aliases = None
    if options.aliases:
        with open(options.aliases, 'r', encoding='utf-8') as handle:
            aliases = json.load(handle)

    policy = AuditPolicy(version=options.config_version, role=options.role)
    projector = AuditProjector(policy=policy, aliases=aliases)
    report = AuditReport()
    for path in options.files:
        with open(path, 'rb') as handle:
            report.add(projector.project_bytes(handle.read()))

    payload = report.to_json()
    if options.output:
        with open(options.output, 'w', encoding='utf-8') as handle:
            handle.write(payload + '\n')
    else:
        print(payload)
    return 0


# Descriptive aliases for the same public API.
Projection = AuditProjection
AuditView = AuditProjection
ProjectionDocument = AuditProjection
Projector = AuditProjector
Auditor = AuditProjector
ProjectionEngine = AuditProjector
VisibilityPolicy = AuditPolicy
AccessPolicy = AuditPolicy
FieldPolicy = FieldConfig
FieldConfiguration = FieldConfig
ViewManifest = AccessDecision
AccessManifest = AccessDecision
FailureReport = FailureProjection
FormattedFailure = FailureProjection
ProjectionReport = AuditReport
AuditReportBuilder = AuditReport
EvidenceStore = AuditEvidenceLedger
AuditArchive = AuditEvidenceLedger
ProjectionArchive = AuditEvidenceLedger
AliasMap = AliasResolver


AuditProjector.audit_queue = AuditProjector.scan_queue


if __name__ == '__main__':
    raise SystemExit(main())

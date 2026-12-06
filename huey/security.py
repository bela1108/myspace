import dataclasses
import hashlib
import hmac
import secrets

from huey.exceptions import ResultAccessDenied


BODY = 'body'
TICKET = 'ticket'
FAILURE = 'failure'

BODY_SCOPE = BODY
TICKET_SCOPE = TICKET
FAILURE_SCOPE = FAILURE

PUBLIC_FAILURE_CODE = 'task_failed'

BODY_PURPOSES = frozenset((
    'owner', 'caller', 'review', 'review_case', 'case_review', 'recheck',
    'verify', 'verification', 'audit', 'same_case', 'same_case_review',
    'review_same_case', 'reviewer', 'internal', 'internal_review',
    'case_reviewer'))
TICKET_PURPOSES = frozenset((
    'external', 'forward', 'forwarded', 'broker', 'intermediary',
    'handoff', 'dispatch', 'ticket', 'work_order', 'workorder'))
FAILURE_PURPOSES = frozenset((
    'error', 'failure', 'on_error', 'alert', 'public_failure', 'fault'))


def _normalized(value):
    if value is None:
        return None
    return str(value).strip().lower()


def normalized_scope(scope=None, purpose=None, case_ok=True):
    """Map a purpose/scope declaration onto the body, ticket or failure scope.

    A review purpose only receives the body when the case matches. Unknown
    purposes are deliberately treated as ticket-only, which is the least
    privileged useful scope.
    """
    if scope is not None:
        scope = _normalized(scope)
        if scope in (BODY, TICKET, FAILURE):
            if scope == BODY and not case_ok:
                return TICKET
            return scope

    purpose = _normalized(purpose)
    if purpose in FAILURE_PURPOSES:
        return FAILURE
    elif purpose in TICKET_PURPOSES:
        return TICKET
    elif purpose in BODY_PURPOSES:
        return BODY if case_ok else TICKET
    return TICKET


class Ticket(str):
    """A forwardable work-order identifier.

    This value only carries the identifier and its case. It is deliberately
    not a capability: holding a ticket never grants access to result data.
    """
    def __new__(cls, ticket_id, case_id=None, purpose=None):
        self = str.__new__(cls, str(ticket_id))
        self.ticket_id = str(ticket_id)
        self.id = self.ticket_id
        self.case_id = case_id
        self.purpose = purpose
        return self

    @property
    def work_order_id(self):
        return self.ticket_id

    def as_dict(self):
        return {'ticket_id': self.ticket_id, 'case_id': self.case_id,
                'purpose': self.purpose}

    def __getitem__(self, key):
        return self.as_dict()[key]


ForwardedTicket = Ticket
WorkOrder = Ticket


class FailureCode(str):
    """A stable, public failure code which contains no exception details."""
    def __new__(cls, code=PUBLIC_FAILURE_CODE, task_id=None, retries=0,
                final=True, case_id=None):
        code = str(code or PUBLIC_FAILURE_CODE)
        self = str.__new__(cls, code)
        self.code = code
        self.task_id = task_id
        self.ticket_id = task_id
        self.retries = retries
        self.final = final
        self.case_id = case_id
        return self

    @property
    def metadata(self):
        return {
            'error': self.code,
            'code': self.code,
            'task_id': self.task_id,
            'retries': self.retries,
            'final': self.final,
            'public': True,
        }

    def as_dict(self):
        return dict(self.metadata)

    def __getitem__(self, key):
        return self.metadata[key]


PublicFailure = FailureCode


@dataclasses.dataclass(frozen=True)
class ResultGrant:
    """An unforgeable, purpose-bound capability issued by the local queue."""
    result_id: str
    case_id: str = None
    purpose: str = None
    scope: str = BODY
    nonce: str = ''
    signature: str = ''
    subject: str = None

    @property
    def can_read_body(self):
        return self.scope == BODY

    @property
    def can_read_ticket(self):
        return self.scope in (BODY, TICKET)

    @property
    def can_read_failure(self):
        return self.scope in (BODY, FAILURE)

    def is_same_case(self, case_id):
        return self.case_id is None or self.case_id == case_id


Capability = ResultGrant
ResultCapability = ResultGrant


class ResultPolicy(object):
    """Issue and verify local, purpose-bound result grants.

    Grants are signed with a queue-local secret. A task identifier alone (for
    example one forwarded to an external handler) is never sufficient to
    reconstruct a grant, even if the external task has the same name as an
    internal task.
    """
    def __init__(self, name='huey', secret=None, body_purposes=None,
                 ticket_purposes=None, failure_purposes=None):
        self.name = name
        self.secret = secret if secret is not None else secrets.token_bytes(32)
        self.body_purposes = frozenset(body_purposes or BODY_PURPOSES)
        self.ticket_purposes = frozenset(ticket_purposes or TICKET_PURPOSES)
        self.failure_purposes = frozenset(failure_purposes or FAILURE_PURPOSES)

    def scope_for(self, purpose=None, scope=None, case_ok=True):
        purpose = _normalized(purpose)
        if scope is None:
            if purpose in self.failure_purposes:
                return FAILURE
            elif purpose in self.ticket_purposes:
                return TICKET
            elif purpose in self.body_purposes:
                return BODY if case_ok else TICKET
            return TICKET
        return normalized_scope(scope, purpose, case_ok)

    def issue(self, result_id, case_id=None, purpose=None, scope=None,
              subject=None):
        scope = self.scope_for(purpose, scope)
        nonce = secrets.token_hex(16)
        signature = self._sign(result_id, case_id, purpose, scope, nonce,
                               subject)
        return ResultGrant(str(result_id), case_id, purpose, scope, nonce,
                           signature, subject)

    grant = issue

    def _canonical(self, result_id, case_id, purpose, scope, nonce, subject):
        return '|'.join((
            self.name or '', str(result_id or ''), str(case_id or ''),
            str(purpose or ''), str(scope or ''), str(nonce or ''),
            str(subject or '')))

    def _sign(self, result_id, case_id, purpose, scope, nonce, subject):
        payload = self._canonical(result_id, case_id, purpose, scope, nonce,
                                  subject).encode('utf8')
        return hmac.new(self.secret, payload, hashlib.sha256).hexdigest()

    def verify(self, grant, result_id=None, case_id=None, purpose=None,
               scope=None, subject=None, require_case=True):
        if not isinstance(grant, ResultGrant):
            return False
        if result_id is not None and grant.result_id != str(result_id):
            return False
        if case_id is not None:
            if require_case and grant.case_id != case_id:
                return False
            if not grant.is_same_case(case_id):
                return False
        if purpose is not None and _normalized(grant.purpose) != _normalized(purpose):
            # The owner grant may be narrowed to any least-privileged purpose,
            # but a non-owner grant cannot be broadened.
            if _normalized(grant.purpose) not in ('owner', 'caller'):
                return False
        if subject is not None and grant.subject != subject:
            return False
        if scope is not None:
            allowed = {BODY: (BODY,), TICKET: (BODY, TICKET),
                       FAILURE: (BODY, FAILURE)}.get(scope, ())
            if grant.scope not in allowed:
                return False
        expected = self._sign(grant.result_id, grant.case_id, grant.purpose,
                              grant.scope, grant.nonce, grant.subject)
        return hmac.compare_digest(expected, grant.signature or '')

    check = verify

    def public_failure(self, task_id=None, exception=None, retries=0,
                       final=True, case_id=None):
        code = None
        for attr in ('public_failure_code', 'public_code', 'failure_code',
                     'code'):
            value = getattr(exception, attr, None)
            if isinstance(value, str) and value:
                code = value
                break
        if not isinstance(code, str) or not code:
            code = PUBLIC_FAILURE_CODE
        return FailureCode(code, task_id=task_id, retries=retries,
                           final=final, case_id=case_id)

    failure = public_failure


PurposeCheckError = ResultAccessDenied
AccessDenied = ResultAccessDenied
UnauthorizedResultAccess = ResultAccessDenied

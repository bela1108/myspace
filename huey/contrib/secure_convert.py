"""
Approval-gated conversion of confidential files on top of Huey.

A conversion may only run while it carries a valid *attestation*: the
normalized authorization digest of its parameters plus the approval
generation minted by an administrator. Both are stored as ordinary task
kwargs, so they survive Huey's task serialization and are preserved
verbatim when Huey schedules a retry (the retry re-enqueues the same
serialized message).

An automatic retry may reuse the attestation carried by the serialized
task message only when **all** of the following hold (see
:meth:`ApprovalRegistry.attestation_reusable`):

* the recomputed digest of the task's parameters equals the approved
  digest, i.e. the parameters were not changed after approval,
* the approval generation in the message is still the registry's current
  generation for that digest (no re-approval or revocation happened
  since the task was enqueued),
* the token referenced by the message is still known to the registry.

A manual re-dispatch never reuses an identity: every
:meth:`ApprovalRegistry.approve` call mints a fresh token with a new
generation, so a re-dispatched conversion always runs under a new
identity. Approving one failed job therefore never authorizes a
different conversion whose parameters have changed.

Failures stored in the result store explain their source:
``failure_source`` is ``'approval'`` when the attestation check rejected
the task and ``'conversion'`` when the conversion itself failed.
"""

from collections import namedtuple
import hashlib
import json
import uuid

from huey.api import MemoryHuey
from huey.exceptions import TaskException
from huey.utils import Error


SOURCE_APPROVAL = 'approval'
SOURCE_CONVERSION = 'conversion'


def normalize_params(params):
    """
    Recursively normalize conversion parameters into a canonical form so
    that semantically equal parameters always produce the same digest.
    """
    if isinstance(params, dict):
        return dict((str(key), normalize_params(params[key]))
                    for key in sorted(params, key=str))
    if isinstance(params, (list, tuple)):
        return [normalize_params(item) for item in params]
    if isinstance(params, (set, frozenset)):
        return sorted((normalize_params(item) for item in params),
                      key=repr)
    return params


def authorization_digest(params):
    """
    Compute the normalized authorization digest for the given conversion
    parameters.
    """
    canonical = json.dumps(normalize_params(params), sort_keys=True,
                           separators=(',', ':'), default=str)
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


ApprovalToken = namedtuple('ApprovalToken', (
    'token_id', 'digest', 'generation', 'issued_by'))


class ApprovalRequired(TaskException):
    """
    Raised when a conversion task's attestation is missing, stale, or
    does not match the task's parameters. The task is recorded as
    pending approval and is not automatically retried.
    """
    def __init__(self, error, **metadata):
        metadata.setdefault('failure_source', SOURCE_APPROVAL)
        metadata['error'] = error
        super(ApprovalRequired, self).__init__(metadata)


class ConversionFailed(TaskException):
    """
    Raised when the conversion itself fails. Automatic retries (if any
    remain) reuse the attestation carried by the serialized message.
    """
    def __init__(self, error, **metadata):
        metadata.setdefault('failure_source', SOURCE_CONVERSION)
        metadata['error'] = error
        super(ConversionFailed, self).__init__(metadata)


class ApprovalRegistry(object):
    """
    Tracks administrator approvals of conversion parameter digests.

    Each approval mints a new :class:`ApprovalToken` whose generation
    supersedes all previous tokens for the same digest.
    """
    def __init__(self):
        self._generations = {}  # digest -> current generation (int).
        self._tokens = {}       # token_id -> ApprovalToken.
        self._pending = []      # records of tasks awaiting approval.

    def approve(self, digest, issued_by='admin'):
        """
        Approve a digest, minting a new token with a fresh identity. Any
        previously issued tokens for the digest become stale.
        """
        generation = self._generations.get(digest, 0) + 1
        self._generations[digest] = generation
        token = ApprovalToken(str(uuid.uuid4()), digest, generation,
                              issued_by)
        self._tokens[token.token_id] = token
        return token

    def revoke(self, digest):
        """
        Revoke approval of a digest by advancing its generation without
        minting a new token, invalidating all existing tokens.
        """
        self._generations[digest] = self._generations.get(digest, 0) + 1

    def current_generation(self, digest):
        return self._generations.get(digest, 0)

    def attestation_reusable(self, digest, generation, token_id):
        """
        Explicit conditions under which an automatic retry may reuse the
        attestation carried by a serialized task message:

        * the token is still known to the registry,
        * the token was issued for exactly this digest (parameters were
          not changed after approval),
        * the message's generation matches both the token's generation
          and the registry's current generation for the digest.
        """
        token = self._tokens.get(token_id)
        return (token is not None and
                token.digest == digest and
                token.generation == generation and
                generation == self._generations.get(digest))

    def record_pending(self, task_id, digest, detail):
        record = {'task_id': task_id, 'digest': digest, 'detail': detail}
        self._pending.append(record)
        return record

    def pending(self, digest=None):
        if digest is None:
            return list(self._pending)
        return [record for record in self._pending
                if record['digest'] == digest]


def conversion_parameters(document, options):
    return {'document': document, 'options': normalize_params(options)}


def dispatch_conversion(task_wrapper, token, document, options):
    """
    Enqueue a conversion task carrying the attestation derived from
    ``token``. The normalized authorization digest and the approval
    generation become part of the serialized task message.
    """
    digest = authorization_digest(conversion_parameters(document, options))
    return task_wrapper(
        document,
        options,
        auth_digest=digest,
        approval_generation=token.generation,
        token_id=token.token_id)


def conversion_task(huey, registry, converter, retries=1, **task_options):
    """
    Create a Huey task that converts a confidential document, gated on a
    valid approval attestation.

    ``converter`` is a callable ``converter(document, options)``; any
    exception it raises is wrapped in :class:`ConversionFailed` so the
    result store can attribute the failure to the conversion itself.
    """
    task_options.setdefault('context', True)

    @huey.task(retries=retries, **task_options)
    def convert_confidential(document, options, auth_digest,
                             approval_generation, token_id, task=None):
        params = conversion_parameters(document, options)
        digest = authorization_digest(params)
        if digest != auth_digest:
            registry.record_pending(
                task.id, digest,
                'parameters changed after approval (digest mismatch)')
            task.retries = 0  # Approval failures are never auto-retried.
            raise ApprovalRequired(
                'conversion parameters do not match the approved digest',
                digest=digest, approved_digest=auth_digest)
        if not registry.attestation_reusable(digest, approval_generation,
                                             token_id):
            registry.record_pending(
                task.id, digest,
                'attestation is missing, stale, or revoked')
            task.retries = 0
            raise ApprovalRequired(
                'conversion is waiting for administrator approval',
                digest=digest, generation=approval_generation)
        try:
            return converter(document, options)
        except ConversionFailed:
            raise
        except Exception as exc:
            raise ConversionFailed('conversion failed: %r' % (exc,),
                                   digest=digest)

    return convert_confidential


class ExplainableErrorMixin(object):
    """
    Merges ``TaskException`` metadata (including ``failure_source``) into
    the error result, so the result store can explain where a failure
    originated.
    """
    def build_error_result(self, task, exception):
        result = super(ExplainableErrorMixin, self).build_error_result(
            task, exception)
        if isinstance(exception, TaskException):
            result.update(exception.metadata)
        return result


class SecureConversionHuey(ExplainableErrorMixin, MemoryHuey):
    """
    In-memory Huey whose result store explains failure sources.
    """


def explain_failure(huey, task_id):
    """
    Explain a stored failure for ``task_id``. Returns a dict with the
    failure ``source`` (``'approval'`` or ``'conversion'``) and the full
    error metadata, or ``None`` when no error is stored for the task.
    """
    value = huey.get(task_id, peek=True)
    if not isinstance(value, Error):
        return None
    metadata = dict(value.metadata)
    return {
        'task_id': task_id,
        'source': metadata.get('failure_source', 'unknown'),
        'metadata': metadata,
    }


class FlakyConverter(object):
    """
    Fake converter for tests and demos: deliberately fails the first
    conversion of each document once, then succeeds.
    """
    def __init__(self):
        self.attempts = {}

    def __call__(self, document, options):
        self.attempts[document] = self.attempts.get(document, 0) + 1
        if self.attempts[document] == 1:
            raise ConversionFailed(
                'simulated transient conversion failure',
                document=document)
        return {
            'document': document,
            'options': normalize_params(options),
            'attempt': self.attempts[document],
        }


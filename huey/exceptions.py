class HueyException(Exception): pass

class SerializationPermissionError(HueyException, PermissionError):
    """Raised when a serialized payload is not permitted for the purpose
    requested by the caller.  Inherits from ``PermissionError`` so callers
    can use either the Huey or the standard exception hierarchy."""
    def __init__(self, purpose=None, allowed=None):
        self.purpose = purpose
        self.allowed = tuple(sorted(allowed or ()))
        message = 'payload may not be deserialized for purpose %r' % purpose
        if self.allowed:
            message += ' (allowed: %s)' % ', '.join(self.allowed)
        super(SerializationPermissionError, self).__init__(message)

# Compatibility-friendly alias.
PurposeNotAllowed = SerializationPermissionError

class UnsupportedSerialization(HueyException):
    """Raised for legacy or unknown serialization formats which have no
    registered decoder.  Callers doing a best-effort inspection should use
    :meth:`Serializer.read` and inspect the stable summary instead."""
    def __init__(self, channel=None):
        self.channel = channel
        super(UnsupportedSerialization, self).__init__(
            'no decoder registered for serialization channel %r' % channel)

class ConfigurationError(HueyException): pass
class TaskLockedException(HueyException): pass
class ResultTimeout(HueyException): pass
class TaskTimeout(HueyException): pass

class RateLimitExceeded(HueyException):
    def __init__(self, key, delay, retry=True):
        self.key, self.delay, self.retry = key, delay, retry
        super(RateLimitExceeded, self).__init__(key, delay, retry)

    def __str__(self):
        if self.retry:
            return 'Rate limit exceeded on "%s", retry in %0.1fs' % (
                self.key, self.delay)
        return 'Rate limit exceeded on "%s"' % self.key

class CancelExecution(Exception):
    def __init__(self, msg=None, retry=None):
        self.retry = retry
        args = () if msg is None else (msg,)
        super(CancelExecution, self).__init__(*args)
class RetryTask(Exception):
    def __init__(self, msg=None, eta=None, delay=None, *args, **kwargs):
        self.eta, self.delay = eta, delay
        super(RetryTask, self).__init__(msg, *args, **kwargs)
class TaskException(Exception):
    def __init__(self, metadata=None, *args):
        self.metadata = metadata or {}
        super(TaskException, self).__init__(*args)

    def __str__(self):
        return self.metadata.get('error') or 'unknown error'


# Not failures while a retry is pending.
RETRYING_EXCEPTIONS = (RetryTask, RateLimitExceeded, TaskLockedException)

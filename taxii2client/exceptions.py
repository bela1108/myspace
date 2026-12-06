"""TAXII2 Error Classes."""


class TAXIIServiceException(Exception):
    """Base class for exceptions raised by this library."""
    pass


class InvalidArgumentsError(TAXIIServiceException):
    """Invalid arguments were passed to a method."""
    pass


class AccessError(TAXIIServiceException):
    """Attempt was made to read/write to a collection when the collection
    doesn't allow that operation."""
    pass


class ValidationError(TAXIIServiceException):
    """Data validation failed for a property or group of properties"""
    pass


class InvalidJSONError(TAXIIServiceException):
    """A server endpoint gave us invalid JSON"""
    pass


class PurposeViolationError(TAXIIServiceException):
    """A receipt's product purpose does not allow the requested destination."""
    pass


class EntryIdentityError(TAXIIServiceException):
    """A redirect or refreshed collection does not match the registered entry."""
    pass


class PaginationError(TAXIIServiceException):
    """A purpose-bound pagination handoff could not make safe progress."""
    pass


class PageFetchError(PaginationError):
    """A page request failed and can be reconstructed from its checkpoint."""

    def __init__(self, message, page_number=None, params=None,
                 seen_object_keys=(), seen_cursors=()):
        super(PageFetchError, self).__init__(message)
        self.page_number = page_number
        self.params = dict(params or {})
        self.seen_object_keys = tuple(seen_object_keys)
        self.seen_cursors = tuple(seen_cursors)


class PaginationLoopError(PaginationError):
    """A pagination cursor or page fingerprint repeated without new progress."""
    pass

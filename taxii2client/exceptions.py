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


class TAXIISessionError(TAXIIServiceException):
    """Base class for errors involving a TAXII client session."""
    pass


class SessionExpiredError(TAXIISessionError):
    """A request was attempted with a session that has been retired."""
    pass


class SessionClosedError(TAXIISessionError):
    """A request was attempted with a session that has been closed."""
    pass

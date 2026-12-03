from __future__ import annotations

import email
import logging
import math
import random
import re
import time
import typing
import warnings
from collections.abc import Collection
from dataclasses import dataclass, fields
from itertools import takewhile
from types import TracebackType
from urllib.parse import urlsplit, urlunsplit

from ..exceptions import (
    ConnectTimeoutError,
    InvalidHeader,
    MaxRetryError,
    ProtocolError,
    ProxyError,
    ReadTimeoutError,
    ResponseError,
    SSLError,
)
from .util import reraise

if typing.TYPE_CHECKING:
    from typing_extensions import Self

    from ..connectionpool import ConnectionPool
    from ..response import BaseHTTPResponse

log = logging.getLogger(__name__)


# Data structure for representing the metadata of requests that result in a retry.
class RequestHistory(typing.NamedTuple):
    method: str | None
    url: str | None
    error: Exception | None
    status: int | None
    redirect_location: str | None


def _public_url(url: str | None) -> str | None:
    """Remove userinfo from a URL before exposing it in an attempt record."""
    if url is None:
        return None

    try:
        parsed = urlsplit(url)
    except ValueError:
        return url

    if parsed.username is None and parsed.password is None and "@" not in parsed.netloc:
        return url

    return urlunsplit(parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1]))


@dataclass(frozen=True, slots=True)
class AttemptRecord:
    """An immutable, sanitized record of one HTTP delivery attempt.

    Records intentionally contain no request body and no request headers. The
    ``body_present`` and ``body_delivered`` fields only describe whether a body
    existed and whether it was sent before the attempt ended.
    """

    attempt: int
    method: str | None
    url: str | None
    outcome: str
    failure_stage: str | None = None
    status: int | None = None
    error_type: str | None = None
    retry_reason: str | None = None
    retry_delay: float = 0.0
    delay_reason: str | None = None
    body_present: bool = False
    body_delivered: bool = False
    retryable: bool = False
    policy_exhausted: bool = False
    remaining_total: int | None = None
    remaining_connect: int | None = None
    remaining_read: int | None = None
    remaining_redirect: int | None = None
    remaining_status: int | None = None
    remaining_other: int | None = None

    @property
    def attempt_number(self) -> int:
        return self.attempt

    @property
    def stage(self) -> str | None:
        return self.failure_stage

    @property
    def failure_kind(self) -> str | None:
        return self.failure_stage

    @property
    def failed_phase(self) -> str | None:
        return self.failure_stage

    @property
    def error_kind(self) -> str | None:
        return self.failure_stage

    @property
    def exception_type(self) -> str | None:
        return self.error_type

    @property
    def status_code(self) -> int | None:
        return self.status

    @property
    def reason(self) -> str | None:
        return self.failure_stage or self.retry_reason

    @property
    def retry_cause(self) -> str | None:
        return self.retry_reason

    @property
    def delay(self) -> float:
        return self.retry_delay

    @property
    def retry_after(self) -> float:
        return self.retry_delay

    @property
    def waited(self) -> float:
        return self.retry_delay

    @property
    def wait_seconds(self) -> float:
        return self.retry_delay

    @property
    def delay_source(self) -> str | None:
        return self.delay_reason

    @property
    def body_sent(self) -> bool:
        return self.body_delivered

    @property
    def delivered_body(self) -> bool:
        return self.body_delivered

    @property
    def request_body_delivered(self) -> bool:
        return self.body_delivered

    @property
    def exhausted(self) -> bool:
        return self.policy_exhausted

    @property
    def retry_budget_exhausted(self) -> bool:
        return self.policy_exhausted

    @property
    def phase(self) -> str | None:
        return self.failure_stage

    @property
    def terminal(self) -> bool:
        return True

    @property
    def will_retry(self) -> bool:
        return self.outcome == "retry"

    @property
    def retried(self) -> bool:
        return self.outcome == "retry"

    @property
    def succeeded(self) -> bool:
        return self.outcome == "success"

    @property
    def failed(self) -> bool:
        return self.outcome in ("failed", "exhausted")

    @property
    def remaining(self) -> dict[str, int | None]:
        return {
            field.name.removeprefix("remaining_"): getattr(self, field.name)
            for field in fields(self)
            if field.name.startswith("remaining_")
        }

    @property
    def attempts_remaining(self) -> dict[str, int | None]:
        return self.remaining


AttemptCallback = typing.Callable[[AttemptRecord], None]

# Compatibility aliases for callers that use a shorter name for the record.
RetryAttempt = AttemptRecord
Attempt = AttemptRecord


class Retry:
    """Retry configuration.

    Each retry attempt will create a new Retry object with updated values, so
    they can be safely reused.

    Retries can be defined as a default for a pool:

    .. code-block:: python

        retries = Retry(connect=5, read=2, redirect=5)
        http = PoolManager(retries=retries)
        response = http.request("GET", "https://example.com/")

    Or per-request (which overrides the default for the pool):

    .. code-block:: python

        response = http.request("GET", "https://example.com/", retries=Retry(10))

    Retries can be disabled by passing ``False``:

    .. code-block:: python

        response = http.request("GET", "https://example.com/", retries=False)

    Errors will be wrapped in :class:`~urllib3.exceptions.MaxRetryError` unless
    retries are disabled, in which case the causing exception will be raised.

    :param int total:
        Total number of retries to allow. Takes precedence over other counts.

        Set to ``None`` to remove this constraint and fall back on other
        counts.

        Set to ``0`` to fail on the first retry.

        Set to ``False`` to disable and imply ``raise_on_redirect=False``.

    :param int connect:
        How many connection-related errors to retry on.

        These are errors raised before the request is sent to the remote server,
        which we assume has not triggered the server to process the request.

        Set to ``0`` to fail on the first retry of this type.

    :param int read:
        How many times to retry on read errors.

        These errors are raised after the request was sent to the server, so the
        request may have side-effects.

        Set to ``0`` to fail on the first retry of this type.

    :param int redirect:
        How many redirects to perform. Limit this to avoid infinite redirect
        loops.

        A redirect is a HTTP response with a status code 301, 302, 303, 307 or
        308.

        Set to ``0`` to fail on the first retry of this type.

        Set to ``False`` to disable and imply ``raise_on_redirect=False``.

    :param int status:
        How many times to retry on bad status codes.

        These are retries made on responses, where status code matches
        ``status_forcelist``.

        Set to ``0`` to fail on the first retry of this type.

    :param int other:
        How many times to retry on other errors.

        Other errors are errors that are not connect, read, redirect or status errors.
        These errors might be raised after the request was sent to the server, so the
        request might have side-effects.

        Set to ``0`` to fail on the first retry of this type.

        If ``total`` is not set, it's a good idea to set this to 0 to account
        for unexpected edge cases and avoid infinite retry loops.

    :param Collection allowed_methods:
        Set of uppercased HTTP method verbs that we should retry on.

        By default, we only retry on methods which are considered to be
        idempotent (multiple requests with the same parameters end with the
        same state). See :attr:`Retry.DEFAULT_ALLOWED_METHODS`.

        Set to a ``None`` value to retry on any verb.

    :param Collection status_forcelist:
        A set of integer HTTP status codes that we should force a retry on.
        A retry is initiated if the request method is in ``allowed_methods``
        and the response status code is in ``status_forcelist``.

        By default, this is disabled with ``None``.

    :param float backoff_factor:
        A backoff factor to apply between attempts after the second try
        (most errors are resolved immediately by a second try without a
        delay). urllib3 will sleep for::

            {backoff factor} * (2 ** ({number of previous retries}))

        seconds. If `backoff_jitter` is non-zero, this sleep is extended by::

            random.uniform(0, {backoff jitter})

        seconds. For example, if the backoff_factor is 0.1, then :func:`Retry.sleep` will
        sleep for [0.0s, 0.2s, 0.4s, 0.8s, ...] between retries. No backoff will ever
        be longer than `backoff_max`.

        By default, backoff is disabled (factor set to 0). In production services,
        setting a non-zero factor (e.g. 0.5 to 1.0) along with `backoff_jitter` is
        recommended to prevent overloading servers with immediate retries.

    :param float backoff_max:
        The maximum backoff time (in seconds) between retry attempts.
        This value caps the computed backoff from `backoff_factor`.

    :param float backoff_jitter:
        Random jitter amount (in seconds) added to the computed backoff.
        Jitter is sampled uniformly from `0` to `backoff_jitter`.

    :param bool raise_on_redirect: Whether, if the number of redirects is
        exhausted, to raise a MaxRetryError, or to return a response with a
        response code in the 3xx range.

    :param bool raise_on_status: Similar meaning to ``raise_on_redirect``:
        whether we should raise an exception, or return a response,
        if status falls in ``status_forcelist`` range and retries have
        been exhausted.

    :param tuple history: The history of the request encountered during
        each call to :meth:`~Retry.increment`. The list is in the order
        the requests occurred. Each list item is of class :class:`RequestHistory`.

    :param tuple attempts: Immutable :class:`AttemptRecord` entries from
        previous attempts. Each completed attempt has at most one entry.

    :param retry_callback: An optional callable invoked once for every completed
        attempt with a sanitized :class:`AttemptRecord`.

    :param bool respect_retry_after_header:
        Whether to respect Retry-After header on status codes defined as
        :attr:`Retry.RETRY_AFTER_STATUS_CODES` or not.

    :param Collection remove_headers_on_redirect:
        Sequence of headers to remove from the request when a response
        indicating a redirect is returned before firing off the redirected
        request.

    :param int retry_after_max: Number of seconds to allow as the maximum for
        Retry-After headers. Defaults to :attr:`Retry.DEFAULT_RETRY_AFTER_MAX`.
        Any Retry-After headers larger than this value will be limited to this
        value.
    """

    #: Default methods to be used for ``allowed_methods``
    DEFAULT_ALLOWED_METHODS = frozenset(
        ["HEAD", "GET", "PUT", "DELETE", "OPTIONS", "TRACE"]
    )

    #: Default status codes that trigger a retry when a Retry-After header is
    #: present and ``respect_retry_after_header`` is enabled.
    RETRY_AFTER_STATUS_CODES = frozenset([413, 429, 503])

    #: Default headers to be used for ``remove_headers_on_redirect``
    DEFAULT_REMOVE_HEADERS_ON_REDIRECT = frozenset(
        ["Cookie", "Authorization", "Proxy-Authorization"]
    )

    #: Default maximum backoff time.
    DEFAULT_BACKOFF_MAX = 120

    # This is undocumented in the RFC. Setting to 6 hours matches other popular libraries.
    #: Default maximum allowed value for Retry-After headers in seconds
    DEFAULT_RETRY_AFTER_MAX: typing.Final[int] = 21600

    # Backward compatibility; assigned outside of the class.
    DEFAULT: typing.ClassVar[Retry]

    def __init__(
        self,
        total: bool | int | None = 10,
        connect: int | None = None,
        read: int | None = None,
        redirect: bool | int | None = None,
        status: int | None = None,
        other: int | None = None,
        allowed_methods: typing.Collection[str] | None = DEFAULT_ALLOWED_METHODS,
        status_forcelist: typing.Collection[int] | None = None,
        backoff_factor: float = 0,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        raise_on_redirect: bool = True,
        raise_on_status: bool = True,
        history: tuple[RequestHistory, ...] | None = None,
        respect_retry_after_header: bool = True,
        remove_headers_on_redirect: typing.Collection[
            str
        ] = DEFAULT_REMOVE_HEADERS_ON_REDIRECT,
        backoff_jitter: float = 0.0,
        retry_after_max: int = DEFAULT_RETRY_AFTER_MAX,
        attempts: tuple[AttemptRecord, ...] | None = None,
        retry_callback: AttemptCallback | None = None,
        attempt_callback: AttemptCallback | None = None,
        on_attempt: AttemptCallback | None = None,
        on_retry: AttemptCallback | None = None,
        callback: AttemptCallback | None = None,
    ) -> None:
        self.total = total
        self.connect = connect
        self.read = read
        self.status = status
        self.other = other

        if redirect is False or total is False:
            redirect = 0
            raise_on_redirect = False

        self.redirect = redirect
        self.status_forcelist = status_forcelist or set()
        if not allowed_methods and isinstance(allowed_methods, Collection):
            warnings.warn(
                "Using an empty collection for 'allowed_methods' option to "
                "retry on any verb is deprecated and will skip retries for "
                "all verbs in urllib3 v3.0. Instead use "
                "Retry(..., allowed_methods=None).",
                FutureWarning,
                stacklevel=2,
            )
        self.allowed_methods = allowed_methods
        self.backoff_factor = backoff_factor
        self.backoff_max = backoff_max
        self.retry_after_max = retry_after_max
        self.raise_on_redirect = raise_on_redirect
        self.raise_on_status = raise_on_status
        self.history = history or ()
        self.attempts = attempts or ()
        self.retry_callback = (
            retry_callback or attempt_callback or on_attempt or on_retry or callback
        )
        self.respect_retry_after_header = respect_retry_after_header
        self.remove_headers_on_redirect = frozenset(
            h.lower() for h in remove_headers_on_redirect
        )
        self.backoff_jitter = backoff_jitter

    def new(self, **kw: typing.Any) -> Self:
        params = dict(
            total=self.total,
            connect=self.connect,
            read=self.read,
            redirect=self.redirect,
            status=self.status,
            other=self.other,
            allowed_methods=self.allowed_methods,
            status_forcelist=self.status_forcelist,
            backoff_factor=self.backoff_factor,
            backoff_max=self.backoff_max,
            retry_after_max=self.retry_after_max,
            raise_on_redirect=self.raise_on_redirect,
            raise_on_status=self.raise_on_status,
            history=self.history,
            remove_headers_on_redirect=self.remove_headers_on_redirect,
            respect_retry_after_header=self.respect_retry_after_header,
            backoff_jitter=self.backoff_jitter,
            attempts=self.attempts,
            retry_callback=self.retry_callback,
        )

        params.update(kw)
        return type(self)(**params)  # type: ignore[arg-type]

    @property
    def attempt_history(self) -> tuple[AttemptRecord, ...]:
        return self.attempts

    @property
    def on_attempt(self) -> AttemptCallback | None:
        return self.retry_callback

    @classmethod
    def from_int(
        cls,
        retries: Retry | bool | int | None,
        redirect: bool | int | None = True,
        default: Retry | bool | int | None = None,
    ) -> Retry:
        """Backwards-compatibility for the old retries format."""
        if retries is None:
            retries = default if default is not None else cls.DEFAULT

        if isinstance(retries, Retry):
            return retries

        redirect = bool(redirect) and None
        new_retries = cls(retries, redirect=redirect)
        log.debug("Converted retries value: %r -> %r", retries, new_retries)
        return new_retries

    def get_backoff_time(self) -> float:
        """Formula for computing the current backoff

        :rtype: float
        """
        # We want to consider only the last consecutive errors sequence (Ignore redirects).
        consecutive_errors_len = len(
            list(
                takewhile(lambda x: x.redirect_location is None, reversed(self.history))
            )
        )
        if consecutive_errors_len <= 1:
            return 0

        try:
            backoff_value = math.ldexp(self.backoff_factor, consecutive_errors_len - 1)
        except OverflowError:
            backoff_value = math.inf if self.backoff_factor > 0 else -math.inf
        if self.backoff_jitter != 0.0:
            backoff_value += random.random() * self.backoff_jitter
        return float(max(0, min(self.backoff_max, backoff_value)))

    def parse_retry_after(self, retry_after: str) -> float:
        seconds: float
        # Whitespace: https://tools.ietf.org/html/rfc7230#section-3.2.4
        if re.match(r"^\s*[0-9]+\s*$", retry_after):
            seconds = int(retry_after)
        else:
            retry_date_tuple = email.utils.parsedate_tz(retry_after)
            if retry_date_tuple is None:
                raise InvalidHeader(f"Invalid Retry-After header: {retry_after}")

            try:
                retry_date = email.utils.mktime_tz(retry_date_tuple)
            except (ValueError, OverflowError):
                raise InvalidHeader(f"Invalid Retry-After header: {retry_after}")
            seconds = retry_date - time.time()

        seconds = max(seconds, 0)

        # Check the seconds do not exceed the specified maximum
        if seconds > self.retry_after_max:
            seconds = self.retry_after_max

        return seconds

    def get_retry_after(self, response: BaseHTTPResponse) -> float | None:
        """Get the value of Retry-After in seconds."""

        retry_after = response.headers.get("Retry-After")

        if retry_after is None:
            return None

        return self.parse_retry_after(retry_after)

    def sleep_for_retry(self, response: BaseHTTPResponse) -> bool:
        retry_after = self.get_retry_after(response)
        if retry_after:
            time.sleep(retry_after)
            return True

        return False

    def _sleep_backoff(self) -> None:
        backoff = self.get_backoff_time()
        if backoff <= 0:
            return
        time.sleep(backoff)

    def get_retry_delay(
        self, response: BaseHTTPResponse | None = None, *, allow_backoff: bool = True
    ) -> tuple[float, str | None]:
        """Return the delay ``sleep()`` will use and a short reason for it."""
        if self.respect_retry_after_header and response:
            retry_after = self.get_retry_after(response)
            if retry_after:
                return retry_after, "retry-after"

        if allow_backoff:
            backoff = self.get_backoff_time()
            if backoff > 0:
                return backoff, "backoff"

        return 0.0, None

    def sleep(self, response: BaseHTTPResponse | None = None) -> None:
        """Sleep between retry attempts.

        This method will respect a server's ``Retry-After`` response header
        and sleep the duration of the time requested. If that is not present, it
        will use an exponential backoff. By default, the backoff factor is 0 and
        this method will return immediately.

        """
        delay, _ = self.get_retry_delay(response)
        if delay > 0:
            time.sleep(delay)

    def _notify_attempt(self, record: AttemptRecord) -> None:
        if self.retry_callback is not None:
            try:
                self.retry_callback(record)
            except Exception:
                # Observability callbacks must not change delivery semantics.
                log.exception("Exception raised in Retry attempt callback")

    def _new_attempt_record(
        self,
        *,
        method: str | None,
        url: str | None,
        outcome: str,
        failure_stage: str | None = None,
        status: int | None = None,
        error: Exception | None = None,
        retry_reason: str | None = None,
        retry_delay: float = 0.0,
        delay_reason: str | None = None,
        body_present: bool = False,
        body_delivered: bool = False,
        retryable: bool = False,
        policy_exhausted: bool = False,
        remaining_retry: Retry | None = None,
    ) -> AttemptRecord:
        policy = remaining_retry or self
        return AttemptRecord(
            attempt=max(len(self.history), len(self.attempts)) + 1,
            method=method,
            url=_public_url(url),
            outcome=outcome,
            failure_stage=failure_stage,
            status=status,
            error_type=type(error).__name__ if error is not None else None,
            retry_reason=retry_reason,
            retry_delay=retry_delay,
            delay_reason=delay_reason,
            body_present=body_present,
            body_delivered=body_delivered,
            retryable=retryable,
            policy_exhausted=policy_exhausted,
            remaining_total=policy.total,
            remaining_connect=policy.connect,
            remaining_read=policy.read,
            remaining_redirect=policy.redirect,
            remaining_status=policy.status,
            remaining_other=policy.other,
        )

    def _record_success(
        self,
        method: str | None,
        url: str | None,
        response: BaseHTTPResponse,
        *,
        body_present: bool,
    ) -> Self:
        """Record a response that will be returned to the caller."""
        record = self._new_attempt_record(
            method=method,
            url=url,
            outcome="success",
            status=response.status,
            body_present=body_present,
            body_delivered=body_present,
            policy_exhausted=self.is_exhausted(),
        )
        new_retry = self.new(attempts=self.attempts + (record,))
        new_retry._notify_attempt(record)
        return new_retry

    def _record_pool_failure(
        self,
        method: str | None,
        url: str | None,
        error: Exception,
        *,
        body_present: bool,
    ) -> Self:
        record = self._new_attempt_record(
            method=method,
            url=url,
            outcome="failed",
            failure_stage="pool",
            error=error,
            retry_reason="pool_unavailable",
            body_present=body_present,
            retryable=False,
            policy_exhausted=False,
        )
        new_retry = self.new(attempts=self.attempts + (record,))
        new_retry._notify_attempt(record)
        return new_retry

    def _is_connection_error(self, err: Exception) -> bool:
        """Errors when we're fairly sure that the server did not receive the
        request, so it should be safe to retry.
        """
        if isinstance(err, ProxyError):
            err = err.original_error
        return isinstance(err, ConnectTimeoutError)

    def _is_read_error(self, err: Exception) -> bool:
        """Errors that occur after the request has been started, so we should
        assume that the server began processing it.
        """
        return isinstance(err, (ReadTimeoutError, ProtocolError))

    def _is_method_retryable(self, method: str) -> bool:
        """Checks if a given HTTP method should be retried upon, depending if
        it is included in the allowed_methods
        """
        if self.allowed_methods and method.upper() not in self.allowed_methods:
            return False
        return True

    def is_retry(
        self, method: str, status_code: int, has_retry_after: bool = False
    ) -> bool:
        """Is this method/status code retryable? (Based on allowlists and control
        variables such as the number of total retries to allow, whether to
        respect the Retry-After header, whether this header is present, and
        whether the returned status code is on the list of status codes to
        be retried upon on the presence of the aforementioned header)
        """
        if not self._is_method_retryable(method):
            return False

        if self.status_forcelist and status_code in self.status_forcelist:
            return True

        return bool(
            self.total
            and self.respect_retry_after_header
            and has_retry_after
            and (status_code in self.RETRY_AFTER_STATUS_CODES)
        )

    def is_exhausted(self) -> bool:
        """Are we out of retries?"""
        retry_counts = [
            x
            for x in (
                self.total,
                self.connect,
                self.read,
                self.redirect,
                self.status,
                self.other,
            )
            if x
        ]
        if not retry_counts:
            return False

        return min(retry_counts) < 0

    def increment(
        self,
        method: str | None = None,
        url: str | None = None,
        response: BaseHTTPResponse | None = None,
        error: Exception | None = None,
        _pool: ConnectionPool | None = None,
        _stacktrace: TracebackType | None = None,
        body_present: bool = False,
    ) -> Self:
        """Return a new Retry object with incremented retry counters.

        :param response: A response object, or None, if the server did not
            return a response.
        :type response: :class:`~urllib3.response.BaseHTTPResponse`
        :param Exception error: An error encountered during the request, or
            None if the response was received successfully.

        :return: A new ``Retry`` object.
        """
        total = self.total
        if total is not None:
            total -= 1

        connect = self.connect
        read = self.read
        redirect = self.redirect
        status_count = self.status
        other = self.other
        cause = "unknown"
        status = None
        redirect_location = None
        failure_stage: str | None = None
        retry_reason: str | None = None
        immediate_error: Exception | None = None
        retryable = False
        quota_blocked = False
        is_connection_error = error is not None and self._is_connection_error(error)
        is_read_error = error is not None and self._is_read_error(error)

        if error:
            if is_connection_error or isinstance(error, (ProxyError, SSLError)):
                failure_stage = "connect"
                retry_reason = "connection_error"
            elif is_read_error:
                failure_stage = "read"
                retry_reason = "read_error"
            else:
                failure_stage = "other"
                retry_reason = "other_error"

        if self.total is False and error:
            # Disabled, indicate to re-raise the error.
            immediate_error = error
            retry_reason = "retries_disabled"
            quota_blocked = True

        elif error and is_connection_error:
            # Connect retry?
            if connect is False:
                immediate_error = error
                retry_reason = "connect_retries_disabled"
                quota_blocked = True
            elif connect is not None:
                connect -= 1

        elif error and is_read_error:
            # Read retry?
            if read is False or method is None or not self._is_method_retryable(method):
                immediate_error = error
                quota_blocked = read is False
                retry_reason = (
                    "read_retries_disabled"
                    if quota_blocked
                    else "read_retry_not_allowed"
                )
            elif read is not None:
                read -= 1

        elif error:
            # Other retry?
            if other is not None:
                other -= 1
            retry_reason = "other_error"

        elif response and response.get_redirect_location():
            # Redirect retry?
            if redirect is not None:
                redirect -= 1
            cause = "too many redirects"
            failure_stage = "redirect"
            retry_reason = "redirect"
            response_redirect_location = response.get_redirect_location()
            if response_redirect_location:
                redirect_location = response_redirect_location
            status = response.status

        else:
            # Incrementing because of a server error like a 500 in
            # status_forcelist and the given method is in the allowed_methods
            cause = ResponseError.GENERIC_ERROR
            if response and response.status:
                if status_count is not None:
                    status_count -= 1
                cause = ResponseError.SPECIFIC_ERROR.format(status_code=response.status)
                status = response.status
                failure_stage = "status"
                retry_reason = "status"

        history = self.history + (
            RequestHistory(method, url, error, status, redirect_location),
        )

        candidate_retry = self.new(
            total=total,
            connect=connect,
            read=read,
            redirect=redirect,
            status=status_count,
            other=other,
            history=history,
        )

        policy_exhausted = candidate_retry.is_exhausted() or quota_blocked
        retry_delay = 0.0
        delay_reason = None
        if immediate_error is None and not policy_exhausted:
            retry_delay, delay_reason = candidate_retry.get_retry_delay(
                response, allow_backoff=failure_stage != "redirect"
            )

        if immediate_error is not None:
            outcome = "failed"
            retryable = False
        elif policy_exhausted:
            outcome = "exhausted"
            retryable = False
        else:
            outcome = "retry"
            retryable = True

        record = self._new_attempt_record(
            method=method,
            url=url,
            outcome=outcome,
            failure_stage=failure_stage,
            status=status,
            error=error,
            retry_reason=retry_reason,
            retry_delay=retry_delay,
            delay_reason=delay_reason,
            body_present=body_present,
            body_delivered=body_present and failure_stage not in ("connect", "other"),
            retryable=retryable,
            policy_exhausted=policy_exhausted,
            remaining_retry=candidate_retry,
        )
        new_retry = candidate_retry.new(attempts=self.attempts + (record,))
        new_retry._notify_attempt(record)

        if immediate_error is not None:
            immediate_error._retry = new_retry  # type: ignore[attr-defined]
            raise reraise(type(immediate_error), immediate_error, _stacktrace)

        if new_retry.is_exhausted():
            reason = error or ResponseError(cause)
            retry_error = MaxRetryError(_pool, url, reason)  # type: ignore[arg-type]
            retry_error._retry = new_retry  # type: ignore[attr-defined]
            retry_error.retries = new_retry  # type: ignore[attr-defined]
            raise retry_error from reason

        log.debug("Incremented Retry for (url='%s'): %r", url, new_retry)

        return new_retry

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(total={self.total}, connect={self.connect}, "
            f"read={self.read}, redirect={self.redirect}, status={self.status})"
        )


# For backwards compatibility (equivalent to pre-v1.9):
Retry.DEFAULT = Retry(3)

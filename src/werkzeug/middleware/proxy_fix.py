"""
X-Forwarded-For Proxy Fix
=========================

This module provides a middleware that adjusts the WSGI environ based on
``X-Forwarded-`` headers that proxies in front of an application may set.

It is recommended that the WSGI application and server sit behind a real HTTP
server for efficiency and security, and there may be other proxies in front of
that depending on the services you use to host the server. In this case, WSGI
may see the request as coming from that server rather than the real client.
Proxies set various headers to track where the request actually came from.

This middleware should only be used if the application is actually behind such
a proxy, and should be configured with the number of proxies that are chained
in front of it. Not all proxies set all the headers. Since incoming headers
can be faked, you must set how many proxies are setting each header so the
middleware knows what to trust.

If a header has invalid syntax, it is ignored. That is, it will be as if
``ProxyFix`` wasn't set for that header, so you'll see the original incorrect
but trusted value from the closest proxy.

.. autoclass:: ProxyFix

:copyright: 2007 Pallets
:license: BSD-3-Clause
"""

from __future__ import annotations

import typing as t
import wsgiref.types as wt
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from ..http import parse_list_header

AUDIT_ENVVAR = "werkzeug.proxy_fix.audit"
ORIG_ENVVAR = "werkzeug.proxy_fix.orig"

_ProxyField = tuple[str, str, str]


class ProxyFixStatus(StrEnum):
    """The result of choosing a value for one forwarded field."""

    DISABLED = "disabled"
    MISSING = "missing"
    INSUFFICIENT_VALUES = "insufficient_values"
    SELECTED = "selected"
    NOT_APPLIED = "not_applied"


@dataclass(frozen=True)
class ProxyFixDecision:
    """The audited trust decision for one forwarded field."""

    field: str
    header: str
    environ_key: str
    trusted: int
    status: ProxyFixStatus
    value: str | None = None


@dataclass(frozen=True)
class ProxyFixAudit:
    """The audited trust decisions made by one ``ProxyFix`` application."""

    trusted: t.Mapping[str, int]
    decisions: tuple[ProxyFixDecision, ...]
    original: t.Mapping[str, t.Any]


class ProxyFix:
    """Adjust the WSGI environ based on ``X-Forwarded-`` headers that proxies in
    front of the application may set.

    -   ``X-Forwarded-For`` sets ``REMOTE_ADDR``.
    -   ``X-Forwarded-Proto`` sets ``wsgi.url_scheme``.
    -   ``X-Forwarded-Host`` sets ``HTTP_HOST``.
    -   ``X-Forwarded-Port`` sets the port in ``HTTP_HOST``.
    -   ``X-Forwarded-Prefix`` sets ``SCRIPT_NAME``.

    You must tell the middleware how many proxies set each header so it knows
    what values to trust. It is a security issue to trust values that came from
    the client rather than a proxy.

    The original values of the affected WSGI keys are stored as
    ``werkzeug.proxy_fix.orig``. When multiple ``ProxyFix`` middlewares are
    applied, this remains the snapshot from the outermost middleware.

    Audit information is stored as ``werkzeug.proxy_fix.audit``, a tuple of
    :class:`ProxyFixAudit` entries in application order. Each entry records the
    configured trust depth, the selected value, and why any other field was not
    applied. It does not retain unselected header values.

    :param app: The WSGI application to wrap.
    :param x_for: Number of values to trust for ``X-Forwarded-For``.
    :param x_proto: Number of values to trust for ``X-Forwarded-Proto``.
    :param x_host: Number of values to trust for ``X-Forwarded-Host``.
    :param x_port: Number of values to trust for ``X-Forwarded-Port``.
    :param x_prefix: Number of values to trust for
        ``X-Forwarded-Prefix``.

    .. code-block:: python

        from werkzeug.middleware.proxy_fix import ProxyFix
        # App is behind one proxy that sets the -For and -Host headers.
        app = ProxyFix(app, x_for=1, x_host=1)

    .. versionchanged:: 3.2
        Added auditable trust decisions in ``werkzeug.proxy_fix.audit``.

    .. versionchanged:: 3.2
        ``SERVER_NAME`` and ``SERVER_PORT`` are not modified.

    .. versionchanged:: 1.0
        The ``num_proxies`` argument and attribute; the ``get_remote_addr`` method; and
        the environ keys ``orig_remote_addr``, ``orig_wsgi_url_scheme``, and
        ``orig_http_host`` were removed.

    .. versionchanged:: 0.15
        All headers support multiple values. Each header is configured with a separate
        number of trusted proxies.

        Original WSGI environ values are stored in the ``werkzeug.proxy_fix.orig`` dict.

        Support ``X-Forwarded-Port`` and ``X-Forwarded-Prefix``.

        ``X-Forwarded-Host`` and ``X-Forwarded-Port`` modify
        ``SERVER_NAME`` and ``SERVER_PORT``.
    """

    _fields: tuple[_ProxyField, ...] = (
        ("for", "HTTP_X_FORWARDED_FOR", "REMOTE_ADDR"),
        ("proto", "HTTP_X_FORWARDED_PROTO", "wsgi.url_scheme"),
        ("host", "HTTP_X_FORWARDED_HOST", "HTTP_HOST"),
        ("port", "HTTP_X_FORWARDED_PORT", "HTTP_HOST"),
        ("prefix", "HTTP_X_FORWARDED_PREFIX", "SCRIPT_NAME"),
    )

    def __init__(
        self,
        app: wt.WSGIApplication,
        x_for: int = 1,
        x_proto: int = 1,
        x_host: int = 0,
        x_port: int = 0,
        x_prefix: int = 0,
    ) -> None:
        self.app = app
        self.x_for = x_for
        self.x_proto = x_proto
        self.x_host = x_host
        self.x_port = x_port
        self.x_prefix = x_prefix

    def _get_real_value(self, trusted: int, value: str | None) -> str | None:
        """Get the real value from a list header based on the configured
        number of trusted proxies.

        :param trusted: Number of values to trust in the header.
        :param value: Comma separated list header value to parse.
        :return: The real value, or ``None`` if there are fewer values
            than the number of trusted proxies.

        .. versionchanged:: 1.0
            Renamed from ``_get_trusted_comma``.

        .. versionadded:: 0.15
        """
        return self._get_decision(trusted, value, "", "", "").value

    @staticmethod
    def _get_decision(
        trusted: int, value: str | None, field: str, header: str, environ_key: str
    ) -> ProxyFixDecision:
        if trusted == 0:
            status = ProxyFixStatus.DISABLED
        elif not value:
            status = ProxyFixStatus.MISSING
        else:
            values = parse_list_header(value)

            if len(values) >= trusted:
                return ProxyFixDecision(
                    field,
                    header,
                    environ_key,
                    trusted,
                    ProxyFixStatus.SELECTED,
                    values[-trusted],
                )

            status = ProxyFixStatus.INSUFFICIENT_VALUES

        return ProxyFixDecision(field, header, environ_key, trusted, status)

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> t.Iterable[bytes]:
        """Modify the WSGI environ based on the various ``Forwarded`` headers before
        calling the wrapped application. Store the original environ values and the
        trust decisions in the environ.
        """
        environ_get = environ.get
        original = {
            "REMOTE_ADDR": environ_get("REMOTE_ADDR"),
            "wsgi.url_scheme": environ_get("wsgi.url_scheme"),
            "HTTP_HOST": environ_get("HTTP_HOST"),
            "SCRIPT_NAME": environ_get("SCRIPT_NAME"),
        }
        environ[ORIG_ENVVAR] = environ.get(ORIG_ENVVAR, MappingProxyType(original))

        decisions = tuple(
            self._get_decision(
                t.cast(int, getattr(self, f"x_{field}")),
                environ_get(header),
                field,
                header,
                environ_key,
            )
            for field, header, environ_key in self._fields
        )
        selected = {decision.field: decision for decision in decisions}

        if (decision := selected["for"]).value is not None:
            environ["REMOTE_ADDR"] = decision.value

        if (decision := selected["proto"]).value is not None:
            environ["wsgi.url_scheme"] = decision.value

        if (decision := selected["host"]).value is not None:
            environ["HTTP_HOST"] = decision.value

        port_decision = selected["port"]

        if port_decision.value is not None:
            if host := environ_get("HTTP_HOST"):
                # "]" to check for IPv6 address without port
                if ":" in host and not host.endswith("]"):
                    host = host.rpartition(":")[0]

                environ["HTTP_HOST"] = f"{host}:{port_decision.value}"
            else:
                decisions = (
                    *decisions[:3],
                    ProxyFixDecision(
                        port_decision.field,
                        port_decision.header,
                        port_decision.environ_key,
                        port_decision.trusted,
                        ProxyFixStatus.NOT_APPLIED,
                        port_decision.value,
                    ),
                    *decisions[4:],
                )

        if (decision := selected["prefix"]).value is not None:
            environ["SCRIPT_NAME"] = decision.value

        audit = ProxyFixAudit(
            MappingProxyType(
                {
                    "for": self.x_for,
                    "proto": self.x_proto,
                    "host": self.x_host,
                    "port": self.x_port,
                    "prefix": self.x_prefix,
                }
            ),
            decisions,
            environ[ORIG_ENVVAR],
        )
        environ[AUDIT_ENVVAR] = (
            *environ.get(AUDIT_ENVVAR, ()),
            audit,
        )

        return self.app(environ, start_response)

Tell Werkzeug it is Behind a Proxy
==================================

When using a reverse proxy, or many Python hosting platforms, the proxy
will intercept and forward all external requests to the local WSGI
server.

From the WSGI server and application's perspectives, requests are now
coming from the HTTP server to the local address, rather than from
the remote address to the external server address.

HTTP servers should set ``X-Forwarded-`` headers to pass on the real
values to the application. The application can then be told to trust and
use those values by wrapping it with the
:doc:`../middleware/proxy_fix` middleware provided by Werkzeug.

This middleware should only be used if the application is actually
behind a proxy, and should be configured with the number of proxies that
are chained in front of it. Not all proxies set all the headers. Since
incoming headers can be faked, you must set how many proxies are setting
each header so the middleware knows what to trust.

.. code-block:: python

    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1
    )

Remember, only apply this middleware if you are behind a proxy, and set
the correct number of proxies that set each header. It can be a security
issue if you get this configuration wrong.

Audit
-----

Each request gets a ``werkzeug.proxy_fix.audit`` environ key containing a
tuple of
:class:`~werkzeug.middleware.proxy_fix.ProxyFixAudit` values. One value is
added every time a
:class:`~werkzeug.middleware.proxy_fix.ProxyFix` middleware handles the
request. The first value is the outermost middleware, and nested middleware
appends its decision without replacing the original data.

Each :class:`~werkzeug.middleware.proxy_fix.ProxyFixDecision` records:

-   the field and request header it represents;
-   the WSGI key that an approved value can change;
-   the number of separately configured trusted proxy layers for that field;
-   the selected value, when one is approved and applied; and
-   a status such as ``disabled``, ``missing``, ``insufficient_values``,
    ``selected``, or ``not_applied``.

Only the selected value is retained. Values that were not approved for use are
not copied into the audit. The ``werkzeug.proxy_fix.orig`` environ key keeps
the WSGI values seen by the outermost middleware.

For example, an untrusted client and two trusted proxies may produce
``X-Forwarded-For: client, old-proxy``. With ``x_for=1``, the approved client
address for link and session policy is ``old-proxy``; with ``x_for=2``, it is
``client``. The same distinction applies independently to scheme, host, port,
and prefix because each field has its own trusted-layer count.

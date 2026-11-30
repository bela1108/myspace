Script integrity checks
=======================

``csp.integrity`` validates the scripts that a Django response actually renders
against reviewed SRI digests. It never fetches a resource: the caller supplies a
template registry and the digest of each reviewed resource.

A registry maps template names to source text. A digest map maps script URLs to
SRI tokens such as ``sha384-...`` (raw SHA-256/SHA-384/SHA-512 digest bytes are
also accepted). The policy can be a CSP string or a Django-style directives
mapping.

.. code-block:: python

    from csp.integrity import sri_digest, build_check, response_check

    resources = {
        "https://cdn.example/app.js": sri_digest(app_bytes),
    }
    registry = {
        "head.html": '<script src="https://cdn.example/app.js" integrity="..."></script>',
        "body.html": "...",
        "page.html": '{% include "head.html" %}{% include "body.html" %}',
    }
    policy = "script-src https://cdn.example; require-sri-for script"

    build_check(registry, resources, policy).raise_for_errors()
    response_check(response, resources, policy).raise_for_errors()

``build_check`` checks every registered fragment before a response is assembled.
It reports replaced include targets that are not registered, unresolved template
expressions, unregistered sources, policy denials, missing or malformed integrity
attributes, and digests that do not match the reviewed bytes.

``response_check`` checks the scripts in the final rendered response. If the
response has a ``Content-Security-Policy`` header and no policy argument is
given, the header is used. When both are given, the script-relevant directives
must agree.

To attribute a problem to the fragment that produced it, pass the rendered
fragments in load order. This is what keeps a replaced fragment or a changed
include order pointed at the real position instead of only the final HTML::

    response_check(
        response,
        resources,
        policy,
        fragments=[("head.html", head_html), ("body.html", body_html)],
        require_policy_header=True,
    )

Each problem exposes ``code``, ``template``, ``position``, ``line``, ``column``,
and ``src``. ``position`` is the one-based script position in the checked
document: inside the template for the build check and inside the response for
the response check.

``check`` runs both phases and merges the reports. ``ScriptIntegrityChecker``
holds the registry, digests, and policy when the same inputs are used for both
phases. Reports are not exceptions by default; call ``raise_for_errors()`` to
fail closed.

The SRI comparison follows browser behavior by using the strongest algorithm
present in the ``integrity`` attribute, so a valid SHA-256 token cannot hide a
bad SHA-384 token.

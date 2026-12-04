# Offline CSP decision explanation

This example is fully local: it never opens a socket, starts a server, or
makes an HTTP request. It builds three Django responses in memory, runs the
real `CSPMiddleware` against them, and then rebuilds each CSP decision with
`csp.explain.explain_policy()`.

There is no URL configuration and no development server; `RequestFactory` and
plain response objects keep all processing inside the current process.

All three pages end up with the same effective script sources:

```
script-src 'self' https://cdn.example.com/scripts/
```

but the reason tree points at a different winning layer for each page:

1. `view_specific_page` — a page-specific `@csp(...)` directive.
2. `inherited_page` — no `script-src` of its own; it inherits `default-src`.
3. `settings_page` — an explicit `script-src` entry in the Django settings.

The output also demonstrates the distinction between:

- `not_applicable`: the directive type has no fallback relationship
  (for example `frame-ancestors`), and nothing configured it.
- `missing_evidence`: the directive type could inherit, but every directive on
  its fallback chain is absent or explicitly removed.

## Run

From the repository root:

```bash
DJANGO_SETTINGS_MODULE=examples.offline_explanation.settings \
  python examples/offline_explanation/run_local.py
```

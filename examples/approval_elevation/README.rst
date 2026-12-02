Approval Elevation Example
==========================

This example implements the backend integration described by the task:
after enterprise unified authentication (SSO), a user is first shown a few
pages as a temporary *visitor*; only after two independent approval steps
does the login endpoint elevate the same session.  It ships a reusable,
framework-agnostic toolkit (`approval_kit.py`) and a Werkzeug WSGI
integration (`approval_app.py`) driven by `werkzeug.test.Client`.

Run the demo
------------

From the repository root, use the project virtualenv:

.. code-block:: shell

    .venv/bin/python examples/approval_elevation/demo.py

The script runs the complete story and prints the real state generations
read from `SessionStore` after every transition:

1. `GET /auth/sso-callback?principal=alice` simulates the unified-auth
   callback and creates an `alice` visitor session (generation=1) plus
   the `myspace_session` cookie.
2. `POST /elevation/request` opens a two-step approval case bound to
   `(subject=alice, session_id)`.
3. Two independent, separately sealed approval results (`lead.wang`
   for step 1, `security.chen` for step 2) are applied to the session by
   the workflow; generation advances 1 -> 2 -> 3 while the role stays
   `visitor`.
4. The step-2 response is `303` to `/auth/elevate?ticket=...`:
   the one-time proof is delivered across a redirect from the approval path
   `/approvals/<case>` (legitimate path one) to the login endpoint path
   `/auth/elevate` (legitimate path two).
5. The login endpoint verifies and consumes the proof and elevates the same
   session to `elevated`; generation advances 3 -> 4.
6. Replaying the old proof is rejected with `proof_replayed` and
   alice's generation stays 4.
7. Carol presents Bob's still-unused proof from her own session: rejected
   with `proof_session_mismatch`; Carol remains visitor at generation 1
   and keeps full access to the visitor pages.
8. A client with cookies disabled simulates the browser silently dropping
   the session cookie: the audit trail records `session_cookie_missing`
   with a detailed reason (cookie name, drop scenario, the proof's bound
   session); the proof is not consumed.
9. Bob consumes his own proof with his normal cookie client and is legally
   elevated to generation 4.

At the end the script prints the generation ledger (`GENERATION_FACTS
alice=4/elevated bob=4/elevated carol=1/visitor`) and the full audit
trail.  Every behavioral assertion must pass; the process exits non-zero
otherwise.  A captured run is stored in `demo_output.txt`.

Run the tests
-------------

.. code-block:: shell

    .venv/bin/python -m pytest tests/test_approval_elevation_example.py -q

The test module covers the legal elevation, old-proof replay, cross-session
proof reuse, silent cookie-drop auditing, principal attribution preserved
across the two paths, visitor scope surviving rejection, step ordering and
duplicate results, malformed/tampered/expired proofs, the audit HTTP API,
and the demo script's end-to-end output.

Route map
---------

- `GET /auth/sso-callback`: simulated SSO callback; issues the visitor
  session cookie and redirects to the visitor home.
- `GET /visitor/home`: visitor landing showing principal, role and the
  real `generation`; hosts the elevation-request form.
- `GET /visitor/board`: visitor bulletin board, one of the pages shown
  right after unified authentication.
- `POST /elevation/request`: creates an approval case bound to the
  current session id and enterprise principal.
- `GET /approvals/<case_id>`: approval console (legitimate path one)
  showing subject attribution and both step forms/results.
- `POST /approvals/<case_id>/steps/1|2`: submits one independent sealed
  approval result; the completed step 2 responds with the cross-path
  `303` proof delivery.
- `GET /auth/elevate?ticket=...`: login endpoint (legitimate path two)
  that verifies, consumes the one-time proof and elevates the session.
- `GET /console`: elevated-only workspace with the approval
  attribution chain.
- `GET /api/session` and `GET /api/audit`: machine-readable
  session state (including generation) and audit events.

Reusable toolkit
----------------

`approval_kit.py` has no Werkzeug dependency and can be reused behind any
WSGI/ASGI framework:

- `TokenSigner`: standard-library HMAC-SHA256 sealing for immutable
  approval results and expiring, kind-tagged elevation proofs.
- `SessionStore` / `SessionState`: server-side sessions with a
  monotonic `generation` epoch; only
  `SessionStore.advance()` commits a transition and bumps the
  generation.
- `ApprovalService` / `ApprovalCase` / `ApprovalResult`:
  the independent approval business.  Each result is sealed; its
  `subject` is inherited from the case (the enterprise principal the
  approval belongs to), while `approver` records the actor of each
  step.
- `ProofRegistry` / `ProofRecord`: issued proofs and their
  one-time consumption state.
- `ApprovalWorkflow`: applies independent approval results to session
  state and consumes proofs at the login endpoint.  Every denial writes an
  audit event and mutates nothing.
- `AuditLog` / `AuditEvent`: append-only audit with stable
  reason codes and human-readable details.

Check order at the login endpoint
---------------------------------

The proof is accepted only after signature/expiry/kind verification,
registry lookup, presence of the `myspace_session` cookie, session
lookup, one-time consumption check, session-id binding, principal binding,
and both approved approval steps.  Only then is the proof marked consumed
and the same session advanced to `elevated` with a new generation.

Serve the WSGI app
------------------

.. code-block:: shell

    .venv/bin/python examples/approval_elevation/approval_app.py

This serves the example on `127.0.0.1:5000` via
`werkzeug.serving.run_simple`.

Production notes
----------------

The example uses in-memory stores and `?principal=` to simulate the SSO
assertion so the flow is deterministic and dependency-free.  A real
deployment must verify the OIDC/SAML assertion, persist sessions, cases,
proofs and the audit log, manage signing secrets externally, add CSRF
protection to state-changing POSTs, set `Secure` on the cookie over
HTTPS with an appropriate `SameSite` policy, and rotate the session
identifier when the privilege level changes.

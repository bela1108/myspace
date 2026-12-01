.. _rollout:

Staged CSP Rollout: Compile and Verify
======================================

During a phased Content-Security-Policy switch, an intermediate stage can
silently weaken enforcement: an explicit directive may be deleted and then
reappear through a broader default-src fallback, or a seemingly tighter
policy may be shipped as Content-Security-Policy-Report-Only. The
csp.policy_compiler and csp.rollout modules add a compile-and-verify
interface for exactly this pre-release question.

The compiler turns a directive mapping (the same shape as the
CONTENT_SECURITY_POLICY DIRECTIVES setting) or a raw header string into an
immutable PolicySnapshot. Every effective directive carries its provenance:

- explicit: declared directly in the stage configuration;
- fallback: resolved through a CSP fallback chain, for example
  script-src-elem -> script-src -> default-src or
  frame-src -> child-src -> default-src;

and the snapshot carries the delivery mode enforce or report-only, which
selects Content-Security-Policy versus Content-Security-Policy-Report-Only.

Compiling a stage
-----------------

.. code-block:: python

    from csp.policy_compiler import compile_policy

    snapshot = compile_policy(
        {
            "default-src": ["'self'", "https://cdn.example.com"],
            "script-src": ["'self'"],
        },
        stage="stage-a",
        generation=1,
    )

    print(snapshot.policy_header)
    # default-src 'self' https://cdn.example.com; script-src 'self'

    script_src = snapshot.effective["script-src"]
    print(script_src.provenance, script_src.sources)
    # explicit ("'self'",)

    img_src = snapshot.effective["img-src"]
    print(img_src.provenance, img_src.fallback_chain)
    # fallback ("default-src",)

A raw header value is accepted as well, and mode="report-only" compiles the
same way but marks the snapshot as non-enforcing and picks the report-only
header name.

Verifying two stages
--------------------

verify_policies compares the effective directives after fallback resolution
and evaluates source expressions with CSP coverage semantics (keywords,
'none', 'self', schemes, hosts, *.example.com wildcards, ports and paths).
It returns a frozen VerificationReport with a verdict (relaxed, tightened,
mixed or equivalent), per-directive diffs and machine-readable findings.

The trap this catches is a configuration that superficially deletes a source
or an explicit directive:

.. code-block:: python

    from csp.policy_compiler import compile_policy, verify_policies

    baseline = compile_policy(
        {
            "default-src": ["'self'", "https://cdn.example.com"],
            "script-src": ["'self'"],
        },
        generation=1,
    )
    candidate = compile_policy(
        # The explicit script-src 'self' line is removed on the surface.
        {"default-src": ["'self'", "https://cdn.example.com"]},
        generation=2,
    )

    report = verify_policies(baseline, candidate)
    assert report.is_relaxed
    assert report.verdict == "relaxed"

    script_diff = next(d for d in report.directive_diffs if d.directive == "script-src")
    assert script_diff.baseline_provenance == "explicit"
    assert script_diff.candidate_provenance == "fallback"
    assert script_diff.candidate_sources == ("'self'", "https://cdn.example.com")

    codes = {f.code for f in report.findings}
    assert "SEMANTIC_RELAXATION_VIA_FALLBACK" in codes
    assert "EXPLICIT_DIRECTIVE_REMOVED_BUT_FALLBACK_APPLIES" in codes

A textual diff sees the deleted script-src line; the semantic compiler
resolves the directive through the broader default-src and reports a
superset of allowed script sources.

Switching a stage to report-only is the other relaxation path. Even when the
candidate text removes a host source, an enforce -> report-only mode change
makes the policy non-blocking; the report emits the critical
ENFORCEMENT_DISABLED_REPORT_ONLY finding and sets is_relaxed to True (the
per-directive source narrowing is still reported as tightened, giving a
mixed verdict with the enforcement conclusion explicit).

Immutable snapshots and atomic hot reload
-----------------------------------------

PolicyGenerationRegistry stores frozen snapshots under monotonic generations.
Publishing compiles a complete snapshot first and then swaps the current
pointer under a lock; existing generations are retained. A request is bound
to one snapshot in SnapshotCSPMiddleware.process_request (available as
request.csp_snapshot / request.csp_generation) and process_response writes
the header from that bound snapshot only. Two reloads landing while a view is
in flight therefore cannot mix directives from different generations into
one response.

.. code-block:: python

    from csp.rollout import PolicyGenerationRegistry, SnapshotCSPMiddleware

    registry = PolicyGenerationRegistry()
    registry.publish({"default-src": ["'self'"]}, stage="stage-1")
    registry.publish(
        {"default-src": ["'self'"], "script-src": ["'self'"]},
        stage="stage-2",
    )

    # In a Django project, publish to the process-wide default registry:
    #
    # from csp.rollout import default_registry
    # default_registry.publish(config, stage="canary")
    #
    # and add "csp.rollout.SnapshotCSPMiddleware" to MIDDLEWARE.
    # Each response also carries the X-CSP-Policy-Generation header.

JSON compile and verify interface
---------------------------------

Include csp.urls in a project URLconf:

.. code-block:: python

    from django.urls import include, path

    urlpatterns = [
        path("csp/", include("csp.urls")),
    ]

POST /csp/compile/ accepts a config mapping (or directives / policy raw
string) with optional mode and stage and returns the full snapshot
description including explicit and fallback effective directives.
POST /csp/verify/ accepts baseline and candidate sections in the same shape
and returns the verification report:

.. code-block:: bash

    curl -X POST https://example.com/csp/verify/ +        -H "Content-Type: application/json" +        -d @verify-payload.json

Django in-memory demonstration
------------------------------

The executable, in-memory demonstration lives in csp/tests/test_rollout.py
and needs no database or external service:

- test_two_hot_reloads_interleave_each_response_uses_complete_generation
  runs a request in a thread that pauses inside its view after binding
  generation 1, publishes generations 2 and 3 from the main thread, and then
  releases the request. It asserts the paused request stays bound to
  generation 1 while the registry already points at generation 3, and that
  the first response header and embedded directive set are exactly the
  complete generation 1; a second request served after the reloads uses the
  complete generation 3.
- test_surface_source_deletion_via_fallback_is_semantic_relaxation and
  test_report_only_surface_source_removal_still_relaxed assert the two
  semantic-relaxation cases described above, including the JSON endpoint
  coverage in the same module.

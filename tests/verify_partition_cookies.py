"""Executable verification of Partitioned Cookie isolation semantics.

Run with the project virtualenv:

    .venv/bin/python tests/verify_partition_cookies.py

The script drives the real WebOb CookieCompatibilityPlan to emit the
ordinary and Partitioned Set-Cookie forms, then feeds those headers into the
pure-Python PartitionedCookieJar model.  It checks that:

* when the top-level site switches from portal-a.example to
  portal-b.example, the partitioned entries for the same cookie name stay
  independent (alpha stays in A, beta lives in B);
* ordinary (unpartitioned) cookies are still emitted and remain visible in
  both top-level sites;
* a partitioned plan without partition context raises the stable
  partition_context_unavailable diagnostic;
* deletion headers remove only the matching partition/plain entry, leaving
  the other top-level site's partition untouched.

The emitted headers and jar transitions are printed as an audit log so the
two issuance forms can be reviewed.  run_verification returns a report that
the pytest suite also asserts on.
"""

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from partition_cookie_model import (  # noqa: E402
    ModelPartitionContextError,
    PartitionedCookieJar,
)
from webob.cookies import (  # noqa: E402
    CookieCompatibilityPlan,
    PartitionContextUnavailable,
    make_cookie,
)

TOP_SITE_A = "portal-a.example"
TOP_SITE_B = "portal-b.example"
WORKBECH_COOKIE = "wb_session"
PREFS_COOKIE = "wb_prefs"


def run_verification(verbose=True):
    log_lines = []
    checks = []

    def emit(line):
        log_lines.append(line)
        if verbose:
            print(line)

    def check(label, condition, detail=""):
        ok = bool(condition)
        detail_text = str(detail)
        checks.append({"label": label, "ok": ok, "detail": detail_text})
        emit(
            "{} {} {}".format(
                "PASS" if ok else "FAIL",
                label,
                ("-- " + detail_text) if detail_text else "",
            )
        )
        if not ok:
            raise AssertionError(label + ": " + detail_text)

    emit("== Partitioned Cookie pure-Python model verification ==")
    jar = PartitionedCookieJar()

    # 1) The external workbench is embedded in top site A; the caller
    #    explicitly selects the dual compatibility plan so both issuance
    #    forms are produced for log review and gradual rollout.
    plan_a = CookieCompatibilityPlan(mode="dual", partition_context=TOP_SITE_A)
    issuance_a = plan_a.issue(
        WORKBECH_COOKIE,
        "alpha",
        secure=True,
        samesite="None",
        path="/",
    )
    emit("[plan] mode={} context={}".format(plan_a.mode, plan_a.partition_context))
    headers_a = {}
    for header_name, header_value in issuance_a.headers:
        form = "partitioned" if "Partitioned" in header_value else "plain"
        headers_a[form] = header_value
        emit("[issue:{}] {}: {}".format(form, header_name, header_value))

    check(
        "dual plan emits an ordinary form without Partitioned",
        "Partitioned" not in headers_a["plain"],
        headers_a["plain"],
    )
    check(
        "dual plan emits a partitioned form with Secure",
        "Partitioned" in headers_a["partitioned"]
        and "secure" in headers_a["partitioned"],
        headers_a["partitioned"],
    )

    # The browser stores the ordinary cookie in the shared jar and the
    # Partitioned cookie in the partition keyed by top site A.
    jar.store(headers_a["plain"], top_level_site=TOP_SITE_A)
    jar.store(headers_a["partitioned"], top_level_site=TOP_SITE_A)

    # An unrelated ordinary cookie is still allowed and is not partitioned.
    prefs_header = make_cookie(PREFS_COOKIE, "theme-dark", path="/")
    emit("[issue:ordinary] Set-Cookie: {}".format(prefs_header))
    jar.store(prefs_header)

    # 2) The user switches the top-level site to B; the workbench embedded
    #    there obtains its own independent partitioned session value.
    jar.switch_top_level_site(TOP_SITE_B)
    emit("[switch] top-level site {} -> {}".format(TOP_SITE_A, TOP_SITE_B))
    plan_b = CookieCompatibilityPlan(mode="partitioned", partition_context=TOP_SITE_B)
    headers_b = plan_b.headers_for(
        WORKBECH_COOKIE, "beta", secure=True, samesite="None"
    )
    emit("[issue:partitioned-B] Set-Cookie: {}".format(headers_b[0][1]))
    jar.store(headers_b[0][1], top_level_site=TOP_SITE_B)

    # Switch back to A to prove A's partition was not mutated while B was
    # populated.
    jar.switch_top_level_site(TOP_SITE_A)

    partition_a = jar.partition_values(TOP_SITE_A)
    partition_b = jar.partition_values(TOP_SITE_B)
    emit("[jar] partition[{}] = {}".format(TOP_SITE_A, partition_a))
    emit("[jar] partition[{}] = {}".format(TOP_SITE_B, partition_b))
    emit("[jar] plain = {}".format(jar.plain_values()))

    check(
        "partition A keeps its own alpha value",
        partition_a.get(WORKBECH_COOKIE) == "alpha",
        partition_a,
    )
    check(
        "partition B keeps its own beta value",
        partition_b.get(WORKBECH_COOKIE) == "beta",
        partition_b,
    )
    check(
        "partition A never sees B's beta",
        "beta" not in partition_a.values(),
        partition_a,
    )
    check(
        "partition B never sees A's alpha",
        "alpha" not in partition_b.values(),
        partition_b,
    )

    cookie_header_a = jar.cookie_header(TOP_SITE_A)
    cookie_header_b = jar.cookie_header(TOP_SITE_B)
    emit("[cookie-header@{}] {}".format(TOP_SITE_A, cookie_header_a))
    emit("[cookie-header@{}] {}".format(TOP_SITE_B, cookie_header_b))
    check(
        "request under A carries A partition value",
        "{}=alpha".format(WORKBECH_COOKIE) in cookie_header_a,
    )
    check(
        "request under B carries B partition value",
        "{}=beta".format(WORKBECH_COOKIE) in cookie_header_b,
    )

    # 3) Ordinary cookies remain provided and cross top-level sites.
    check(
        "ordinary cookie visible at A",
        "{}=theme-dark".format(PREFS_COOKIE) in cookie_header_a,
    )
    check(
        "ordinary cookie visible at B",
        "{}=theme-dark".format(PREFS_COOKIE) in cookie_header_b,
    )
    check(
        "ordinary cookie stays in the shared plain jar",
        PREFS_COOKIE in jar.plain_values(),
    )

    # 4) Deployments that cannot provide partition context get a stable
    #    diagnostic instead of a silently wrong header.
    try:
        CookieCompatibilityPlan(mode="partitioned").headers_for(
            WORKBECH_COOKIE, "x", secure=True
        )
    except PartitionContextUnavailable as exc:
        emit("[diagnostic] {} code={}".format(type(exc).__name__, exc.code))
        check(
            "missing plan context raises stable code",
            exc.code == "partition_context_unavailable",
            exc.code,
        )
    else:
        check("missing plan context raises stable code", False, "no error")

    bare_jar = PartitionedCookieJar()
    try:
        bare_jar.store(headers_a["partitioned"])
    except ModelPartitionContextError as exc:
        emit("[diagnostic] {} code={}".format(type(exc).__name__, exc.code))
        check(
            "model refuses partitioned store without context",
            exc.code == ModelPartitionContextError.code,
            exc.code,
        )
    else:
        check("model refuses partitioned store without context", False, "no error")

    # 5) Deletion semantics: deleting the dual-issued cookie in A emits
    #    Max-Age=0 + past Expires for both forms and removes only A's
    #    entries; B's partitioned session must survive.
    deletion_a = plan_a.issue(WORKBECH_COOKIE, None, secure=True, samesite="None")
    deletion_headers = {}
    for header_name, header_value in deletion_a.headers:
        form = "partitioned" if "Partitioned" in header_value else "plain"
        deletion_headers[form] = header_value
        emit("[delete:{}] {}: {}".format(form, header_name, header_value))

    check(
        "partitioned deletion keeps Max-Age=0",
        "Max-Age=0" in deletion_headers["partitioned"],
    )
    check(
        "partitioned deletion keeps past Expires",
        "expires=Wed, 31-Dec-97" in deletion_headers["partitioned"],
    )
    check(
        "partitioned deletion keeps Partitioned + Secure",
        "Partitioned" in deletion_headers["partitioned"]
        and "secure" in deletion_headers["partitioned"],
    )

    jar.store(deletion_headers["plain"], top_level_site=TOP_SITE_A)
    jar.store(deletion_headers["partitioned"], top_level_site=TOP_SITE_A)

    check(
        "deletion removes A partition entry",
        WORKBECH_COOKIE not in jar.partition_values(TOP_SITE_A),
    )
    check(
        "deletion in A leaves B partition intact",
        jar.partition_values(TOP_SITE_B).get(WORKBECH_COOKIE) == "beta",
        jar.partition_values(TOP_SITE_B),
    )
    check(
        "deletion removes the ordinary wb_session entry",
        WORKBECH_COOKIE not in jar.plain_values(),
    )
    check(
        "unrelated ordinary cookie survives deletion",
        PREFS_COOKIE in jar.plain_values(),
    )

    emit("[final-jar] {}".format(jar.snapshot()))
    emit(
        "VERIFICATION PASSED: partition isolation and ordinary cookie "
        "coverage both confirmed"
    )
    return {
        "ok": all(item["ok"] for item in checks),
        "checks": checks,
        "log": log_lines,
        "snapshot": jar.snapshot(),
    }


def main():
    report = run_verification(verbose=True)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

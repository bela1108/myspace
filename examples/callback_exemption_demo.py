#!/usr/bin/env python
"""Three-point fake-clock verification for the customer-service callback exemption.

Scenario
--------
The customer-service callback page at /support/callback/ needs a short-lived CSP
exemption while a third-party callback script is deployed. Operations issues one
time-bounded grant (ticket OPS-20261205-07) with window
[2026-12-05 10:10, 2026-12-05 11:10) Asia/Shanghai. This script drives a fake
clock through three required instants and issues one real Django test-client
request to the route at each:

    1. before the window  (10:00 +08 -> PENDING, CSP header present)
    2. during the window  (10:40 +08 -> ACTIVE,  CSP header withheld)
    3. after the window   (11:20 +08 -> EXPIRED,  CSP header restored)

It then cross-checks the actual response headers against the reasons recorded by
the shared exemption state machine (csp.exemptions.exemption_registry) and probes
the exact clock boundaries (10:10 inclusive start, 11:10 exclusive end).

Run with the project virtualenv from the repository root:

    .venv/bin/python examples/callback_exemption_demo.py

The process exits non-zero if any header/reason correlation fails.
"""
from __future__ import annotations

import json
import sys
import types
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from django.conf import settings  # noqa: E402

settings.configure(
    DEBUG=False,
    SECRET_KEY="callback-exemption-demo",
    USE_TZ=True,
    TIME_ZONE="Asia/Shanghai",
    ALLOWED_HOSTS=["testserver", "localhost"],
    INSTALLED_APPS=["csp"],
    MIDDLEWARE=["csp.middleware.CSPMiddleware"],
    ROOT_URLCONF="callback_demo_urls",
    CONTENT_SECURITY_POLICY={
        "DIRECTIVES": {
            "default-src": ["'self'"],
            "script-src": ["'self'"],
        },
    },
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
)

import django  # noqa: E402

django.setup()

from django.core.management import call_command  # noqa: E402
from django.http import HttpResponse  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import path  # noqa: E402

from csp.constants import HEADER  # noqa: E402
from csp.decorators import csp_exemption  # noqa: E402
from csp.exemptions import (  # noqa: E402
    ExemptionGrant,
    ExemptionState,
    FakeClock,
    exemption_registry,
    set_clock,
)

SHANGHAI = timezone(timedelta(hours=8))
CALLBACK_PATH = "/support/callback/"
GRANT_ID = "CS-CALLBACK-20261205-01"
TICKET = "OPS-20261205-07"
REASON = "客服回访页接入第三方回拨脚本，维护窗口内临时放行内联脚本"

WINDOW_START = datetime(2026, 12, 5, 10, 10, tzinfo=SHANGHAI)
WINDOW_END = WINDOW_START + timedelta(hours=1)

PHASES = [
    {
        "label": "生效前 BEFORE",
        "when": datetime(2026, 12, 5, 10, 0, tzinfo=SHANGHAI),
        "state": ExemptionState.PENDING,
        "reason_code": "exemption_pending",
        "header_present": True,
    },
    {
        "label": "生效中 DURING",
        "when": datetime(2026, 12, 5, 10, 40, tzinfo=SHANGHAI),
        "state": ExemptionState.ACTIVE,
        "reason_code": "exemption_active",
        "header_present": False,
    },
    {
        "label": "过期后 AFTER",
        "when": datetime(2026, 12, 5, 11, 20, tzinfo=SHANGHAI),
        "state": ExemptionState.EXPIRED,
        "reason_code": "exemption_expired",
        "header_present": True,
    },
]


def build_urlconf(grant: ExemptionGrant) -> None:
    @csp_exemption(grant)
    def callback_visit(request: object) -> HttpResponse:
        return HttpResponse("<h1>客服回访</h1><script>callback()</script>")

    urlconf = types.ModuleType("callback_demo_urls")
    urlconf.urlpatterns = [path("support/callback/", callback_visit)]
    sys.modules["callback_demo_urls"] = urlconf


def format_clock(value: datetime) -> str:
    return value.astimezone(SHANGHAI).strftime("%Y-%m-%d %H:%M:%S %z")


def main() -> int:
    grant = ExemptionGrant(
        id=GRANT_ID,
        reason=REASON,
        valid_from=WINDOW_START,
        valid_until=WINDOW_END,
        paths=[CALLBACK_PATH],
        ticket=TICKET,
        issued_by="ops-oncall",
        source="decorator",
    )
    # The same issued grant is registered for the review/audit tooling and used
    # by the view decorator; the middleware evaluates it through one state machine.
    exemption_registry.add(grant)
    build_urlconf(grant)

    clock = FakeClock(PHASES[0]["when"])
    set_clock(clock)
    client = Client()
    exemption_registry.records.clear()

    print("=" * 104)
    print("django-csp 短时安全豁免 · 客服回访页面 /support/callback/")
    print(f"签发规则: id={GRANT_ID} ticket={TICKET} issued_by=ops-oncall")
    print(f"适用范围: 段感知子路径前缀 {CALLBACK_PATH} (含其子路径)")
    print(f"时钟边界: 半开窗口 [{format_clock(WINDOW_START)}, {format_clock(WINDOW_END)}) "
          "= 起端包含、止端不含")
    print("=" * 104)

    failures: list[str] = []
    table_rows: list[dict[str, object]] = []

    for phase in PHASES:
        clock.set(phase["when"])
        response = client.get(CALLBACK_PATH)
        decision = exemption_registry.records[-1]
        header_value = response.headers.get(HEADER)
        header_present = header_value is not None

        row = {
            "phase": phase["label"],
            "clock": format_clock(phase["when"]),
            "header": "PRESENT" if header_present else "WITHHOLD",
            "state": decision.state.value if decision.state else None,
            "reason_code": decision.reason_code,
            "exempt": decision.exempt,
        }
        table_rows.append(row)

        print()
        print(f"[{phase['label']}] fake clock = {row['clock']}")
        print(f"  实际响应头 {HEADER}: {header_value if header_value else '<未写入 / withheld>'}")
        print(f"  记录理由 state={decision.state.value} code={decision.reason_code} exempt={decision.exempt}")
        print(f"  理由原文: {decision.reason}")

        if decision.state is not phase["state"]:
            failures.append(f"{phase['label']}: state {decision.state} != expected {phase['state']}")
        if decision.reason_code != phase["reason_code"]:
            failures.append(
                f"{phase['label']}: reason_code {decision.reason_code} != {phase['reason_code']}"
            )
        if header_present is not phase["header_present"]:
            failures.append(
                f"{phase['label']}: header_present={header_present} != expected {phase['header_present']}"
            )
        if header_present == decision.exempt:
            failures.append(
                f"{phase['label']}: header presence ({header_present}) contradicts "
                f"recorded exempt={decision.exempt}"
            )
        expected_directives = {"default-src 'self'", "script-src 'self'"}
        actual_directives = (
            {part.strip() for part in header_value.split(";")} if header_value else set()
        )
        if header_present and not expected_directives.issubset(actual_directives):
            failures.append(
                f"{phase['label']}: restored policy header missing directives: {header_value!r}"
            )

    print()
    print("-" * 104)
    print("三时点对照（响应头 <-> 状态机理由）")
    print(f"{'阶段':<18} {'假时钟(+08)':<26} {'CSP头':<9} {'状态':<9} {'理由码':<20} {'豁免'}")
    for row in table_rows:
        print(
            f"{str(row['phase']):<18} {str(row['clock']):<26} {str(row['header']):<9} "
            f"{str(row['state']):<9} {str(row['reason_code']):<20} {str(row['exempt'])}"
        )

    # Exact clock-boundary probes (extra requests on the same route).
    print()
    print("-" * 104)
    print("时钟边界核验（同一路由，临界瞬时各请求一次）")
    boundary_checks = [
        (WINDOW_START, ExemptionState.ACTIVE, False, "起端 valid_from 整点即生效"),
        (WINDOW_END, ExemptionState.EXPIRED, True, "止端 valid_until 整点即过期"),
    ]
    for moment, expected_state, expect_header, note in boundary_checks:
        clock.set(moment)
        response = client.get(CALLBACK_PATH)
        decision = exemption_registry.records[-1]
        header_present = HEADER in response.headers
        ok = decision.state is expected_state and header_present == expect_header
        print(
            f"  {format_clock(moment)}  {note}: state={decision.state.value}, "
            f"CSP头={'有' if header_present else '无'} -> {'OK' if ok else 'MISMATCH'}"
        )
        if not ok:
            failures.append(f"boundary {moment}: state={decision.state}, header={header_present}")

    # Operational review artifact: the management command at the active instant.
    print()
    print("-" * 104)
    print("部署前预审 / 告警核查: csp_exemptions --at 10:40 --path /support/callback/ --json")
    review_out = StringIO()
    call_command(
        "csp_exemptions",
        "--json",
        "--at",
        PHASES[1]["when"].isoformat(),
        "--path",
        CALLBACK_PATH,
        stdout=review_out,
    )
    review = json.loads(review_out.getvalue())
    print(json.dumps(review, indent=2, ensure_ascii=False))
    if not review["grants"] or review["grants"][0]["state"] != "active":
        failures.append("management review did not report the grant as active at 10:40")

    print("=" * 104)
    if failures:
        print("DEMO RESULT: FAILED")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print("DEMO RESULT: PASSED - 三个时点的实际响应头与记录理由完全互证，边界与预审输出一致。")
    print("=" * 104)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Management command for pre-deployment review and alert-time exemption核查.

Lists every time-bounded CSP exemption declared in the policy settings (and
issued through the runtime registry) together with its state at a given instant.
Use --at to review the timeline before deploying a window, and --path to check
which grant applies while investigating a CSP alert.
"""

from __future__ import annotations

import json
from typing import Any

from django.core.management.base import BaseCommand

from csp.exemptions import (
    ExemptionGrant,
    clock_now,
    coerce_datetime,
    exemption_registry,
    settings_exemption_grants,
)


class Command(BaseCommand):
    help = (
        "List time-bounded CSP exemption grants and their state at a given instant "
        "(pending/active/expired/revoked), for deployment review and alert verification."
    )

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--at",
            dest="at",
            default=None,
            help="Evaluate state at this ISO-8601 timestamp instead of the current clock.",
        )
        parser.add_argument(
            "--path",
            dest="path",
            default=None,
            help="Only show grants whose segment-aware scope matches this request path.",
        )
        parser.add_argument(
            "--json",
            dest="as_json",
            action="store_true",
            help="Output the review as machine-readable JSON.",
        )

    def collect_grants(self) -> list[ExemptionGrant]:
        grants = list(settings_exemption_grants())
        known_ids = {grant.id for grant in grants}
        for grant in exemption_registry.all():
            if grant.id not in known_ids:
                grants.append(grant)
                known_ids.add(grant.id)
        return grants

    def build_rows(self, moment: Any, path: str | None) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for grant in self.collect_grants():
            matched_scope = grant.matched_scope(path) if path is not None else None
            if path is not None and matched_scope is None:
                continue
            state = grant.state_at(moment)
            rows.append(
                {
                    "id": grant.id,
                    "state": state.value,
                    "exempt_now": state.value == "active" and not grant.revoked,
                    "target": grant.target,
                    "source": grant.source,
                    "paths": list(grant.paths),
                    "matched_scope": matched_scope,
                    "valid_from": grant.valid_from.isoformat(),
                    "valid_until": grant.valid_until.isoformat(),
                    "ticket": grant.ticket,
                    "issued_by": grant.issued_by,
                    "reason": grant.reason,
                    "revoked": grant.revoked,
                    "revoke_reason": grant.revoke_reason,
                }
            )
        return rows

    def handle(self, *args: Any, **options: Any) -> None:
        moment = coerce_datetime(options["at"]) if options["at"] else clock_now()
        path = options["path"]
        rows = self.build_rows(moment, path)

        if options["as_json"]:
            payload = {"at": moment.isoformat(), "path": path, "grants": rows}
            self.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False))
            return

        self.stdout.write(f"CSP exemption review at {moment.isoformat()}")
        if path is not None:
            self.stdout.write(f"Scope filter: {path}")
        if not rows:
            self.stdout.write("No matching CSP exemption grants.")
            return

        for row in rows:
            self.stdout.write(f"[{row['state'].upper():<7}] {row['id']} target={row['target']} source={row['source']}")
            scope = ", ".join(row["paths"]) if row["paths"] else "(view-scoped)"
            self.stdout.write(f"    scope: {scope}")
            self.stdout.write(f"    window: {row['valid_from']} -> {row['valid_until']}")
            self.stdout.write(f"    ticket/issuer: {row['ticket'] or '-'} / {row['issued_by'] or '-'}")
            self.stdout.write(f"    reason: {row['reason']}")
            if row["revoked"]:
                self.stdout.write(f"    revoked: {row['revoke_reason'] or '(no reason given)'}")

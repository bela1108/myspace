"""
Remediation handover reconciliation.

This module implements a "handover" reconciliation pass over two or more
named dependency groups (e.g. runtime environments maintained by different
teams), cross-referenced against a responsibility transfer record.

Each historical remediation item is classified into one of three states:

* ``shared``: the affected version is still present in multiple groups;
* ``outstanding``: the affected version is still present in exactly one group;
* ``migrated``: the affected version is no longer present in any group.

Responsibility for each group is resolved through the transfer record, whose
per-record ``scope`` (the environments a historical disposition is effective
for) is preserved.
"""

from __future__ import annotations

import enum
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from packaging.utils import canonicalize_name

from pip_audit._service.interface import Dependency, ResolvedDependency, VulnerabilityResult

logger = logging.getLogger(__name__)


class HandoverError(Exception):
    """
    Raised when a handover reconciliation cannot be performed, e.g. because
    the responsibility transfer record is malformed.
    """

    pass


@enum.unique
class HandoverStatus(str, enum.Enum):
    """
    The reconciliation state of a single remediation item.
    """

    Shared = "shared"
    """
    The affected version is present in more than one dependency group.
    """

    Outstanding = "outstanding"
    """
    The affected version is present in exactly one dependency group: that
    group has not cleared the item yet.
    """

    Migrated = "migrated"
    """
    The affected version is no longer present in any dependency group.
    """

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True)
class TransferRecord:
    """
    A single responsibility transfer record, asserting that remediation of a
    package (optionally restricted to one vulnerability) has been handed over
    to another owner.
    """

    package: str
    """
    The package this record applies to. Canonicalized on construction.
    """

    to: str
    """
    The owner (e.g. team) that responsibility was transferred to.
    """

    vulnerability: str | None = None
    """
    An optional vulnerability ID restricting this record; when absent, the
    record applies to every vulnerability of the package.
    """

    source: str | None = None
    """
    The owner the responsibility was transferred away from, if recorded.
    Informational only.
    """

    scope: frozenset[str] | None = None
    """
    The dependency groups this historical disposition is effective for.
    When absent, the record is effective for every group.
    """

    def __post_init__(self) -> None:
        object.__setattr__(self, "package", canonicalize_name(self.package))
        if self.scope is not None:
            object.__setattr__(self, "scope", frozenset(self.scope))

    def covers(self, group: str) -> bool:
        """
        Returns whether this record's historical disposition is effective
        for the given dependency group.
        """
        return self.scope is None or group in self.scope

    def matches(self, package: str, vuln_ids: set[str]) -> bool:
        """
        Returns whether this record applies to the given package and set of
        vulnerability IDs (a result's ID plus its aliases).
        """
        if self.package != canonicalize_name(package):
            return False
        return self.vulnerability is None or self.vulnerability in vuln_ids


def _load_record(entry: Any) -> TransferRecord:
    if not isinstance(entry, dict):
        raise HandoverError(f"transfer record must be an object, not {type(entry).__name__}")

    package = entry.get("package")
    if not isinstance(package, str) or not package:
        raise HandoverError("transfer record is missing a 'package' name")

    to = entry.get("to")
    if not isinstance(to, str) or not to:
        raise HandoverError(f"transfer record for {package} is missing a 'to' owner")

    vulnerability = entry.get("vulnerability")
    if vulnerability is not None and not isinstance(vulnerability, str):
        raise HandoverError(f"transfer record for {package} has an invalid 'vulnerability'")

    source = entry.get("from")
    if source is not None and not isinstance(source, str):
        raise HandoverError(f"transfer record for {package} has an invalid 'from' owner")

    scope = entry.get("scope")
    if scope is not None:
        if not isinstance(scope, list) or not all(isinstance(g, str) for g in scope):
            raise HandoverError(
                f"transfer record for {package} has an invalid 'scope': "
                "expected a list of group names"
            )

    return TransferRecord(
        package=package,
        to=to,
        vulnerability=vulnerability,
        source=source,
        scope=frozenset(scope) if scope is not None else None,
    )


def load_transfer_records(path: Path) -> list[TransferRecord]:
    """
    Load a responsibility transfer record from a JSON file.

    The file must contain either a top-level ``{"transfers": [...]}`` object
    or a bare list of transfer entries.

    Raises a `HandoverError` on any malformed input.
    """
    try:
        with path.open("r", encoding="utf-8") as io:
            data = json.load(io)
    except FileNotFoundError as e:
        raise HandoverError(f"transfer record not found: {path}") from e
    except json.JSONDecodeError as e:
        raise HandoverError(f"{path}: invalid JSON in transfer record: {e}") from e

    if isinstance(data, dict):
        entries = data.get("transfers")
    else:
        entries = data

    if not isinstance(entries, list):
        raise HandoverError(f"{path}: transfer record must contain a 'transfers' list")

    return [_load_record(entry) for entry in entries]


@dataclass(frozen=True)
class HandoverItem:
    """
    A single reconciled remediation item.
    """

    package: str
    """
    The reconciled package's canonicalized name.
    """

    vulnerability: str | None
    """
    The vulnerability ID this item tracks, or `None` when the item comes from
    a transfer record that covers every vulnerability of the package.
    """

    status: HandoverStatus
    """
    The reconciliation state of this item.
    """

    affected: dict[str, str]
    """
    A mapping of dependency group name to the affected version still present
    in that group. Empty for migrated items.
    """

    responsibility: dict[str, str]
    """
    A mapping of affected dependency group name to the owner responsible for
    remediating the item in that group's runtime environment.
    """

    recorded: bool
    """
    Whether this item is backed by a responsibility transfer record.
    """

    def to_json(self) -> dict[str, Any]:
        """
        Render this item as a JSON-compatible dictionary.
        """
        return {
            "package": self.package,
            "vulnerability": self.vulnerability,
            "status": str(self.status),
            "affected": dict(sorted(self.affected.items())),
            "responsibility": dict(sorted(self.responsibility.items())),
            "recorded": self.recorded,
        }


@dataclass
class HandoverReport:
    """
    The result of a handover reconciliation.
    """

    groups: list[str]
    """
    The names of the reconciled dependency groups, in audit order.
    """

    items: list[HandoverItem] = field(default_factory=list)
    """
    The reconciled remediation items.
    """

    ignored: int = 0
    """
    The number of vulnerability results suppressed by the ignore list.
    """

    def _with_status(self, status: HandoverStatus) -> list[HandoverItem]:
        return [item for item in self.items if item.status is status]

    @property
    def shared(self) -> list[HandoverItem]:
        """
        Items whose affected version is present in multiple groups.
        """
        return self._with_status(HandoverStatus.Shared)

    @property
    def outstanding(self) -> list[HandoverItem]:
        """
        Items whose affected version is present in exactly one group.
        """
        return self._with_status(HandoverStatus.Outstanding)

    @property
    def migrated(self) -> list[HandoverItem]:
        """
        Items whose affected version is no longer present in any group.
        """
        return self._with_status(HandoverStatus.Migrated)

    @property
    def unresolved(self) -> list[HandoverItem]:
        """
        Items that still require remediation in at least one group.
        """
        return self.shared + self.outstanding

    def to_json(self) -> dict[str, Any]:
        """
        Render this report as a JSON-compatible dictionary.
        """
        return {
            "groups": list(self.groups),
            "items": [item.to_json() for item in self.items],
            "summary": {
                "shared": len(self.shared),
                "outstanding": len(self.outstanding),
                "migrated": len(self.migrated),
                "ignored": self.ignored,
            },
        }


def _find_record(
    records: list[TransferRecord], package: str, vuln_ids: set[str]
) -> TransferRecord | None:
    for record in records:
        if record.matches(package, vuln_ids):
            return record
    return None


def reconcile(
    audits: dict[str, dict[Dependency, list[VulnerabilityResult]]],
    records: list[TransferRecord],
    ignore_vulns: set[str] | None = None,
) -> HandoverReport:
    """
    Reconcile per-group audit results against a responsibility transfer record.

    `audits` maps a dependency group name to that group's audit results, as
    produced by `Auditor.audit`. `ignore_vulns` carries historically ignored
    vulnerability IDs; results matching them stay suppressed, preserving the
    effective scope of historical dispositions.
    """
    ignores = ignore_vulns or set()
    ignored = 0

    # (package, vulnerability ID) -> group name -> affected version
    affected: dict[tuple[str, str], dict[str, str]] = {}
    # (package, vulnerability ID) -> every known ID for the result
    known_ids: dict[tuple[str, str], set[str]] = {}

    for group, result in audits.items():
        for dep, vulns in result.items():
            if dep.is_skipped():
                logger.debug(f"Handover: skipping unaudited dependency {dep.name} in {group}")
                continue
            spec = cast(ResolvedDependency, dep)
            package = spec.canonical_name
            version = str(spec.version)
            for vuln in vulns:
                if ignores and vuln.has_any_id(ignores):
                    ignored += 1
                    continue
                key = (package, vuln.id)
                affected.setdefault(key, {})[group] = version
                known_ids.setdefault(key, set()).update(vuln.aliases | {vuln.id})

    items: list[HandoverItem] = []
    matched_records: set[int] = set()

    for (package, vuln_id), groups in sorted(affected.items()):
        record = _find_record(records, package, known_ids[(package, vuln_id)])
        if record is not None:
            matched_records.add(id(record))

        if len(groups) > 1:
            status = HandoverStatus.Shared
        else:
            status = HandoverStatus.Outstanding

        responsibility = {
            group: (record.to if record is not None and record.covers(group) else group)
            for group in groups
        }

        items.append(
            HandoverItem(
                package=package,
                vulnerability=vuln_id,
                status=status,
                affected=groups,
                responsibility=responsibility,
                recorded=record is not None,
            )
        )

    # Records that matched nothing have been fully remediated: their affected
    # versions have migrated out of every group. Keep them visible so that the
    # historical disposition's effective scope is preserved.
    for record in records:
        if id(record) in matched_records:
            continue
        items.append(
            HandoverItem(
                package=record.package,
                vulnerability=record.vulnerability,
                status=HandoverStatus.Migrated,
                affected={},
                responsibility={},
                recorded=True,
            )
        )

    return HandoverReport(groups=list(audits.keys()), items=items, ignored=ignored)


def render_text(report: HandoverReport) -> str:
    """
    Render a human-readable reconciliation report, attributing every item to
    the owner responsible for each runtime environment.
    """
    lines = [f"Handover reconciliation across groups: {', '.join(report.groups)}", ""]

    header = ("Status", "Package", "Vulnerability", "Affected", "Responsible")
    rows: list[tuple[str, str, str, str, str]] = []
    for item in report.items:
        affected = (
            ", ".join(f"{group}={version}" for group, version in sorted(item.affected.items()))
            or "-"
        )
        responsible = (
            ", ".join(f"{group}: {owner}" for group, owner in sorted(item.responsibility.items()))
            or "-"
        )
        rows.append(
            (
                str(item.status),
                item.package,
                item.vulnerability or "*",
                affected,
                responsible,
            )
        )

    widths = [
        max(len(row[idx]) for row in [header, *rows]) if rows else len(header[idx])
        for idx in range(len(header))
    ]
    for row in [header, *rows]:
        lines.append("  ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(row)).rstrip())

    lines.append("")
    summary = (
        f"Summary: {len(report.shared)} shared, {len(report.outstanding)} outstanding, "
        f"{len(report.migrated)} migrated"
    )
    if report.ignored:
        summary += f", {report.ignored} ignored"
    lines.append(summary)
    return "\n".join(lines)

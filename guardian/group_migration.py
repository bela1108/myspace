"""Guardian-backed dual-group split planning and reconciliation.

The planner reads the default Guardian object-permission tables and keeps the
authorization source explicit.  A migration preview is keyed by object,
permission, and grant source so direct user grants are never confused with
old-group or new-group grants.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Final, Literal

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from django.db import transaction
from django.db.models import Model, Q
from django.utils import timezone

from guardian.models import GroupObjectPermission, UserObjectPermission

DIRECT_USER: Final[Literal["direct_user"]] = "direct_user"
GROUP_SOURCE: Final[Literal["group"]] = "group"

DIRECT_PRESERVED = "direct_preserved"
CONTINUED = "continued"
CANCELED = "canceled"
PENDING = "pending"
BLOCKED_SOURCE_MISSING = "blocked_source_missing"
EXISTING_GROUP_SOURCE = "existing_group_source"

OLD_SOURCE_ROLE = "old_source"
TARGET_SOURCE_ROLE = "target_source"
OTHER_GROUP_ROLE = "other_group"
DIRECT_ROLE = DIRECT_USER

CREATE_GROUP_GRANT: Final[Literal["create_group_grant"]] = "create_group_grant"
DELETE_GROUP_GRANT: Final[Literal["delete_group_grant"]] = "delete_group_grant"


class GroupMigrationError(RuntimeError):
    """Base class for group migration failures."""


class CircularGroupDependencyError(GroupMigrationError):
    """Raised when a group dependency graph contains a cycle."""

    def __init__(self, cycles: tuple[tuple[int, ...], ...]) -> None:
        self.cycles = cycles
        super().__init__(f"Circular group dependencies detected: {list(cycles)}")


class MigrationConflictError(GroupMigrationError):
    """Raised when the permission snapshot changed while a plan was running."""

    def __init__(self, expected_fingerprint: str, actual_fingerprint: str) -> None:
        self.expected_fingerprint = expected_fingerprint
        self.actual_fingerprint = actual_fingerprint
        super().__init__(
            "Grant snapshot changed during migration: "
            f"expected {expected_fingerprint[:12]}, got {actual_fingerprint[:12]}"
        )


@dataclass(frozen=True)
class ObjectRef:
    """Stable reference to a generic Django object."""

    content_type_id: int
    app_label: str
    model: str
    object_pk: str

    @property
    def key(self) -> str:
        return f"{self.app_label}.{self.model}:{self.object_pk}"

    @classmethod
    def from_object(cls, obj: Model) -> ObjectRef:
        content_type = ContentType.objects.get_for_model(obj)
        return cls(content_type.pk, content_type.app_label, content_type.model, str(obj.pk))


@dataclass(frozen=True)
class GrantSource:
    """The identity that directly owns a Guardian grant row."""

    kind: Literal["direct_user", "group"]
    source_id: int
    name: str = ""

    @property
    def key(self) -> tuple[str, int]:
        return self.kind, self.source_id

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class GrantRecord:
    """One normalized row from a Guardian user/group object-permission table."""

    grant_id: int
    object_ref: ObjectRef
    permission_id: int
    permission_codename: str
    source: GrantSource


@dataclass(frozen=True)
class GrantSnapshot:
    """Immutable read model used for optimistic recomputation."""

    records: tuple[GrantRecord, ...]
    fingerprint: str
    captured_at: datetime


@dataclass(frozen=True)
class MigrationAction:
    """A single Guardian row mutation requested by a preview."""

    kind: Literal["create_group_grant", "delete_group_grant"]
    object_ref: ObjectRef
    permission_codename: str
    permission_id: int
    group_id: int
    grant_id: int | None = None
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RouteDecision:
    """Policy decision for one old-group grant on one object and permission."""

    object_ref: ObjectRef
    permission: str
    old_group_id: int
    target_group_id: int | None
    reason: str = ""

    @property
    def key(self) -> tuple[int, str, str]:
        return self.object_ref.content_type_id, self.object_ref.object_pk, self.permission

    @property
    def outcome(self) -> str:
        return CONTINUED if self.target_group_id is not None else CANCELED


class GroupSplitPlan:
    """A split from one old group to one or more successor groups."""

    def __init__(
        self,
        old_group: Group | int,
        target_groups: Sequence[Group | int],
        mappings: Mapping[tuple[Model | ObjectRef, str], Group | int | None] | None = None,
        *,
        dependency_edges: Mapping[int, Iterable[int]] | None = None,
        name: str = "group-split",
    ) -> None:
        self.old_group = self._resolve_group(old_group)
        self.target_groups = [self._resolve_group(group) for group in target_groups]
        self.target_group_ids = [group.pk for group in self.target_groups]
        self.name = name
        self.dependency_edges = normalize_dependency_edges(dependency_edges)
        self.routes: dict[tuple[int, str, str], RouteDecision] = {}

        for (target_object, permission), destination in (mappings or {}).items():
            object_ref = target_object if isinstance(target_object, ObjectRef) else ObjectRef.from_object(target_object)
            target_group_id = None if destination is None else self._resolve_group(destination).pk
            route = RouteDecision(
                object_ref=object_ref,
                permission=permission,
                old_group_id=self.old_group.pk,
                target_group_id=target_group_id,
            )
            self.routes[route.key] = route

        self.object_refs = tuple(sorted({route.object_ref for route in self.routes.values()}, key=lambda ref: ref.key))

    @staticmethod
    def _resolve_group(group: Group | int) -> Group:
        return group if isinstance(group, Group) else Group.objects.get(pk=group)


@dataclass
class DiffRow:
    """Source-level reconciliation row."""

    object_ref: ObjectRef
    permission: str
    status: str
    role: str
    permission_id: int
    source: GrantSource | None = None
    grant_id: int | None = None
    route: RouteDecision | None = None
    target_sources: list[GrantSource] = field(default_factory=list)
    target_grant_ids: list[int] = field(default_factory=list)
    actions: list[MigrationAction] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    explanation: str = ""

    @property
    def key(self) -> tuple[str, str, str, int | None]:
        source_id = self.source.source_id if self.source else None
        return self.object_ref.key, self.permission, self.role, source_id

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class MigrationPreview:
    """Complete object/source diff and the actions derived from it."""

    plan_name: str
    fingerprint: str
    rows: list[DiffRow]
    object_refs: tuple[ObjectRef, ...]
    cycles: tuple[tuple[int, ...], ...] = ()
    warnings: list[str] = field(default_factory=list)
    captured_at: datetime = field(default_factory=timezone.now)

    @property
    def direct_rows(self) -> list[DiffRow]:
        return [row for row in self.rows if row.status == DIRECT_PRESERVED]

    @property
    def continued_rows(self) -> list[DiffRow]:
        return [row for row in self.rows if row.status == CONTINUED]

    @property
    def canceled_rows(self) -> list[DiffRow]:
        return [row for row in self.rows if row.status == CANCELED]

    @property
    def pending_rows(self) -> list[DiffRow]:
        return [row for row in self.rows if row.status == PENDING]

    @property
    def blocked_rows(self) -> list[DiffRow]:
        return [row for row in self.rows if row.status == BLOCKED_SOURCE_MISSING]

    def actions(self) -> list[MigrationAction]:
        actions: list[MigrationAction] = []
        for row in self.rows:
            actions.extend(row.actions)
        return actions

    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for row in self.rows:
            counts[row.status] += 1
        return dict(sorted(counts.items()))

    def by_object(self) -> dict[str, list[DiffRow]]:
        grouped: dict[str, list[DiffRow]] = defaultdict(list)
        for row in self.rows:
            grouped[row.object_ref.key].append(row)
        return dict(sorted(grouped.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_name": self.plan_name,
            "fingerprint": self.fingerprint,
            "captured_at": self.captured_at.isoformat(),
            "cycles": [list(cycle) for cycle in self.cycles],
            "warnings": self.warnings,
            "summary": self.summary(),
            "objects": {object_key: [row.to_dict() for row in rows] for object_key, rows in self.by_object().items()},
            "actions": [action.to_dict() for action in self.actions()],
        }


@dataclass
class JournalEntry:
    sequence: int
    action: MigrationAction
    created_grant_id: int | None = None
    after: GrantRecord | None = None
    deleted_record: GrantRecord | None = None


@dataclass
class MigrationJournal:
    """Compensation log for created and deleted Guardian rows."""

    plan_name: str
    entries: list[JournalEntry] = field(default_factory=list)

    @property
    def created_grant_ids(self) -> list[int]:
        return [
            entry.created_grant_id
            for entry in self.entries
            if entry.action.kind == CREATE_GROUP_GRANT and entry.created_grant_id is not None
        ]

    @property
    def deleted_records(self) -> list[GrantRecord]:
        return [
            entry.deleted_record
            for entry in self.entries
            if entry.action.kind == DELETE_GROUP_GRANT and entry.deleted_record is not None
        ]


@dataclass
class MigrationResult:
    preview: MigrationPreview
    journal: MigrationJournal
    actions: list[MigrationAction]
    recomputed: bool = False
    attempts: int = 1


@dataclass
class RollbackResult:
    journal: MigrationJournal
    removed_created_grant_ids: list[int]
    restored_records: list[GrantRecord]
    preview: MigrationPreview | None = None


@dataclass(frozen=True)
class AccessSourceDetail:
    permission: str
    grant_id: int
    source: GrantSource


def normalize_dependency_edges(
    edges: Mapping[int, Iterable[int]] | None,
) -> dict[int, set[int]]:
    normalized: dict[int, set[int]] = {}
    for parent, children in (edges or {}).items():
        normalized[int(parent)] = {int(child) for child in children}
    return normalized


def find_dependency_cycles(
    edges: Mapping[int, Iterable[int]] | None,
) -> tuple[tuple[int, ...], ...]:
    """Return deterministic cycle paths in a group dependency graph."""

    graph = normalize_dependency_edges(edges)
    colors: dict[int, int] = {}
    stack: list[int] = []
    cycles: list[tuple[int, ...]] = []

    def visit(node: int) -> None:
        colors[node] = 1
        stack.append(node)
        for neighbor in sorted(graph.get(node, set())):
            state = colors.get(neighbor, 0)
            if state == 1:
                cycle_start = stack.index(neighbor)
                cycle = tuple(stack[cycle_start:] + [neighbor])
                if cycle not in cycles:
                    cycles.append(cycle)
            elif state == 0:
                visit(neighbor)
        stack.pop()
        colors[node] = 2

    for node in sorted(graph):
        if colors.get(node, 0) == 0:
            visit(node)
    return tuple(cycles)


def assert_dependency_graph_is_acyclic(
    edges: Mapping[int, Iterable[int]] | None,
) -> None:
    cycles = find_dependency_cycles(edges)
    if cycles:
        raise CircularGroupDependencyError(cycles)


def expand_dependency_groups(group_id: int, edges: Mapping[int, Iterable[int]] | None) -> set[int]:
    """Expand a group graph with a visited set, safe even when cycles exist."""

    graph = normalize_dependency_edges(edges)
    seen: set[int] = set()
    pending = [int(group_id)]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        pending.extend(graph.get(current, set()))
    return seen


def member_user_ids(group: Group | int, edges: Mapping[int, Iterable[int]] | None = None) -> set[int]:
    """Return direct users plus users reached through group dependency edges."""

    group_id = group.pk if isinstance(group, Group) else int(group)
    group_ids = expand_dependency_groups(group_id, edges)
    return set(get_user_model().objects.filter(groups__id__in=group_ids).values_list("pk", flat=True).distinct())


def _object_filter(object_refs: Iterable[ObjectRef]) -> Q:
    query = Q()
    for object_ref in object_refs:
        query |= Q(content_type_id=object_ref.content_type_id, object_pk=object_ref.object_pk)
    return query


def _snapshot_fingerprint(records: Iterable[GrantRecord]) -> str:
    payload = [
        [
            record.grant_id,
            record.object_ref.content_type_id,
            record.object_ref.object_pk,
            record.permission_id,
            record.permission_codename,
            record.source.kind,
            record.source.source_id,
            record.source.name,
        ]
        for record in sorted(
            records,
            key=lambda item: (
                item.source.kind,
                item.source.source_id,
                item.object_ref.content_type_id,
                item.object_ref.object_pk,
                item.permission_codename,
                item.grant_id,
            ),
        )
    ]
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _object_ref_from_group_permission(group_permission: GroupObjectPermission) -> ObjectRef:
    content_type = group_permission.content_type
    return ObjectRef(
        content_type_id=group_permission.content_type_id,
        app_label=content_type.app_label,
        model=content_type.model,
        object_pk=str(group_permission.object_pk),
    )


def _record_from_user_permission(user_permission: UserObjectPermission) -> GrantRecord:
    return GrantRecord(
        grant_id=user_permission.pk,
        object_ref=ObjectRef(
            content_type_id=user_permission.content_type_id,
            app_label=user_permission.content_type.app_label,
            model=user_permission.content_type.model,
            object_pk=str(user_permission.object_pk),
        ),
        permission_id=user_permission.permission_id,
        permission_codename=user_permission.permission.codename,
        source=GrantSource(DIRECT_USER, user_permission.user_id, user_permission.user.get_username()),
    )


def _record_from_group_permission(group_permission: GroupObjectPermission) -> GrantRecord:
    return GrantRecord(
        grant_id=group_permission.pk,
        object_ref=_object_ref_from_group_permission(group_permission),
        permission_id=group_permission.permission_id,
        permission_codename=group_permission.permission.codename,
        source=GrantSource(GROUP_SOURCE, group_permission.group_id, group_permission.group.name),
    )


def collect_grants(object_refs: Iterable[ObjectRef] | None = None) -> GrantSnapshot:
    """Collect normalized direct and group Guardian grants for selected objects."""

    refs = tuple(object_refs or ())
    user_queryset = UserObjectPermission.objects.select_related("content_type", "permission", "user")
    group_queryset = GroupObjectPermission.objects.select_related("content_type", "permission", "group")
    if refs:
        object_query = _object_filter(refs)
        user_queryset = user_queryset.filter(object_query)
        group_queryset = group_queryset.filter(object_query)

    records = [_record_from_user_permission(row) for row in user_queryset]
    records.extend(_record_from_group_permission(row) for row in group_queryset)
    records.sort(
        key=lambda record: (
            record.object_ref.key,
            record.permission_codename,
            record.source.kind,
            record.source.source_id,
            record.grant_id,
        )
    )
    return GrantSnapshot(
        records=tuple(records),
        fingerprint=_snapshot_fingerprint(records),
        captured_at=timezone.now(),
    )


def collect_plan_snapshot(plan: GroupSplitPlan) -> GrantSnapshot:
    """Collect every object involved in routes or owned by the old group."""

    refs = set(plan.object_refs)
    old_group_grants = GroupObjectPermission.objects.filter(group_id=plan.old_group.pk).select_related("content_type")
    for group_permission in old_group_grants:
        refs.add(_object_ref_from_group_permission(group_permission))
    return collect_grants(refs)


def _matching_group_records(
    records: list[GrantRecord], object_ref: ObjectRef, permission: str, group_ids: set[int]
) -> list[GrantRecord]:
    return [
        record
        for record in records
        if record.object_ref == object_ref
        and record.permission_codename == permission
        and record.source.kind == GROUP_SOURCE
        and record.source.source_id in group_ids
    ]


def build_preview(
    plan: GroupSplitPlan,
    snapshot: GrantSnapshot | None = None,
    *,
    dependency_edges: Mapping[int, Iterable[int]] | None = None,
) -> MigrationPreview:
    """Build a source-aware diff without mutating the database."""

    current_snapshot = snapshot or collect_plan_snapshot(plan)
    edges = plan.dependency_edges if dependency_edges is None else normalize_dependency_edges(dependency_edges)
    cycles = find_dependency_cycles(edges)
    warnings = [f"Circular group dependency cycle: {' -> '.join(str(node) for node in cycle)}" for cycle in cycles]

    rows: list[DiffRow] = []
    handled_old_keys: set[tuple[int, str, str]] = set()
    target_group_ids = set(plan.target_group_ids)

    for record in current_snapshot.records:
        object_ref = record.object_ref
        permission = record.permission_codename
        route_key = (object_ref.content_type_id, object_ref.object_pk, permission)

        if record.source.kind == DIRECT_USER:
            rows.append(
                DiffRow(
                    object_ref=object_ref,
                    permission=permission,
                    permission_id=record.permission_id,
                    source=record.source,
                    grant_id=record.grant_id,
                    status=DIRECT_PRESERVED,
                    role=DIRECT_ROLE,
                    explanation=(
                        f"Direct grant to user {record.source.name or record.source.source_id} "
                        "is independent of the group split and remains unchanged."
                    ),
                )
            )
            continue

        if record.source.source_id != plan.old_group.pk:
            role = TARGET_SOURCE_ROLE if record.source.source_id in target_group_ids else OTHER_GROUP_ROLE
            rows.append(
                DiffRow(
                    object_ref=object_ref,
                    permission=permission,
                    permission_id=record.permission_id,
                    source=record.source,
                    grant_id=record.grant_id,
                    status=EXISTING_GROUP_SOURCE,
                    role=role,
                    explanation=f"Grant from non-old group {record.source.name or record.source.source_id}.",
                )
            )
            continue

        handled_old_keys.add(route_key)
        route = plan.routes.get(route_key)
        equivalent_targets = _matching_group_records(
            list(current_snapshot.records), object_ref, permission, target_group_ids
        )

        if route is None:
            if equivalent_targets:
                rows.append(
                    DiffRow(
                        object_ref=object_ref,
                        permission=permission,
                        permission_id=record.permission_id,
                        source=record.source,
                        grant_id=record.grant_id,
                        status=CONTINUED,
                        role=OLD_SOURCE_ROLE,
                        target_sources=[item.source for item in equivalent_targets],
                        target_grant_ids=[item.grant_id for item in equivalent_targets],
                        explanation="No explicit route, but an equivalent successor-group grant already exists.",
                    )
                )
            else:
                rows.append(
                    DiffRow(
                        object_ref=object_ref,
                        permission=permission,
                        permission_id=record.permission_id,
                        source=record.source,
                        grant_id=record.grant_id,
                        status=PENDING,
                        role=OLD_SOURCE_ROLE,
                        explanation="Old-group grant has no split route or cancellation decision yet.",
                        warnings=["Awaiting migration decision"],
                    )
                )
            continue

        if route.target_group_id is None:
            rows.append(
                DiffRow(
                    object_ref=object_ref,
                    permission=permission,
                    permission_id=record.permission_id,
                    source=record.source,
                    grant_id=record.grant_id,
                    route=route,
                    status=CANCELED,
                    role=OLD_SOURCE_ROLE,
                    actions=[
                        MigrationAction(
                            DELETE_GROUP_GRANT,
                            object_ref,
                            permission,
                            record.permission_id,
                            plan.old_group.pk,
                            record.grant_id,
                            route.reason or "Explicitly canceled in the split plan",
                        )
                    ],
                    explanation="Old-group access is scheduled for withdrawal without a successor grant.",
                )
            )
            continue

        target_matches = [item for item in equivalent_targets if item.source.source_id == route.target_group_id]
        if target_matches:
            rows.append(
                DiffRow(
                    object_ref=object_ref,
                    permission=permission,
                    permission_id=record.permission_id,
                    source=record.source,
                    grant_id=record.grant_id,
                    route=route,
                    status=CONTINUED,
                    role=OLD_SOURCE_ROLE,
                    target_sources=[item.source for item in target_matches],
                    target_grant_ids=[item.grant_id for item in target_matches],
                    explanation="The mapped successor-group grant already exists.",
                )
            )
        else:
            rows.append(
                DiffRow(
                    object_ref=object_ref,
                    permission=permission,
                    permission_id=record.permission_id,
                    source=record.source,
                    grant_id=record.grant_id,
                    route=route,
                    status=CONTINUED,
                    role=OLD_SOURCE_ROLE,
                    actions=[
                        MigrationAction(
                            CREATE_GROUP_GRANT,
                            object_ref,
                            permission,
                            record.permission_id,
                            route.target_group_id,
                            None,
                            route.reason or "Continue old-group grant in successor group",
                        )
                    ],
                    explanation=f"Will copy the old-group grant to group {route.target_group_id}.",
                )
            )

    for route_key, route in plan.routes.items():
        if route_key in handled_old_keys:
            continue

        target_matches = _matching_group_records(
            list(current_snapshot.records),
            route.object_ref,
            route.permission,
            {route.target_group_id} if route.target_group_id is not None else set(),
        )
        if route.target_group_id is None:
            rows.append(
                DiffRow(
                    object_ref=route.object_ref,
                    permission=route.permission,
                    permission_id=Permission.objects.get(
                        content_type_id=route.object_ref.content_type_id,
                        codename=route.permission,
                    ).pk,
                    status=CANCELED,
                    role=OLD_SOURCE_ROLE,
                    route=route,
                    warnings=["Old source grant is already absent"],
                    explanation="Cancellation route has no remaining old-group row.",
                )
            )
        elif target_matches:
            rows.append(
                DiffRow(
                    object_ref=route.object_ref,
                    permission=route.permission,
                    permission_id=target_matches[0].permission_id,
                    status=CONTINUED,
                    role=OLD_SOURCE_ROLE,
                    route=route,
                    target_sources=[item.source for item in target_matches],
                    target_grant_ids=[item.grant_id for item in target_matches],
                    warnings=["Old source grant is absent; successor grant remains"],
                    explanation="Route is already represented by the target group.",
                )
            )
        else:
            warning = f"Old source grant for route {route_key} is missing"
            warnings.append(warning)
            rows.append(
                DiffRow(
                    object_ref=route.object_ref,
                    permission=route.permission,
                    permission_id=Permission.objects.get(
                        content_type_id=route.object_ref.content_type_id,
                        codename=route.permission,
                    ).pk,
                    status=BLOCKED_SOURCE_MISSING,
                    role=OLD_SOURCE_ROLE,
                    route=route,
                    warnings=[warning],
                    explanation="Cannot migrate a source grant that no longer exists.",
                )
            )

    rows.sort(key=lambda row: row.key)
    object_refs = tuple(sorted({row.object_ref for row in rows}, key=lambda ref: ref.key))
    return MigrationPreview(
        plan_name=plan.name,
        fingerprint=current_snapshot.fingerprint,
        rows=rows,
        object_refs=object_refs,
        cycles=cycles,
        warnings=warnings,
        captured_at=current_snapshot.captured_at,
    )


def _apply_action(action: MigrationAction, journal: MigrationJournal) -> None:
    if action.kind == CREATE_GROUP_GRANT:
        group_permission, created = GroupObjectPermission.objects.get_or_create(
            content_type_id=action.object_ref.content_type_id,
            object_pk=action.object_ref.object_pk,
            permission_id=action.permission_id,
            group_id=action.group_id,
        )
        if created:
            journal.entries.append(
                JournalEntry(
                    sequence=len(journal.entries) + 1,
                    action=action,
                    created_grant_id=group_permission.pk,
                    after=_record_from_group_permission(group_permission),
                )
            )
        return

    group_permission = (
        GroupObjectPermission.objects.select_related("content_type", "permission", "group")
        .filter(
            pk=action.grant_id,
            content_type_id=action.object_ref.content_type_id,
            object_pk=action.object_ref.object_pk,
            permission_id=action.permission_id,
            group_id=action.group_id,
        )
        .first()
    )
    if group_permission is None:
        return
    deleted_record = _record_from_group_permission(group_permission)
    group_permission.delete()
    journal.entries.append(
        JournalEntry(
            sequence=len(journal.entries) + 1,
            action=action,
            deleted_record=deleted_record,
        )
    )


def execute_actions(
    actions: list[MigrationAction],
    *,
    scope_object_refs: Iterable[ObjectRef],
    expected_fingerprint: str,
    journal: MigrationJournal | None = None,
) -> MigrationJournal:
    """Execute actions after checking the source snapshot fingerprint."""

    active_journal = journal or MigrationJournal("ad-hoc-migration")
    scope_refs = tuple(scope_object_refs)
    current_snapshot = collect_grants(scope_refs)
    if current_snapshot.fingerprint != expected_fingerprint:
        raise MigrationConflictError(expected_fingerprint, current_snapshot.fingerprint)

    with transaction.atomic():
        inside_snapshot = collect_grants(scope_refs)
        if inside_snapshot.fingerprint != expected_fingerprint:
            raise MigrationConflictError(expected_fingerprint, inside_snapshot.fingerprint)
        for action in actions:
            _apply_action(action, active_journal)
    return active_journal


def rollback_journal(
    journal: MigrationJournal,
    plan: GroupSplitPlan | None = None,
) -> RollbackResult:
    """Compensate journaled creates/deletes and recompute the resulting preview."""

    removed_created_grant_ids: list[int] = []
    restored_records: list[GrantRecord] = []

    with transaction.atomic():
        for entry in reversed(journal.entries):
            action = entry.action
            if action.kind == CREATE_GROUP_GRANT and entry.created_grant_id is not None:
                deleted_count, _ = GroupObjectPermission.objects.filter(pk=entry.created_grant_id).delete()
                if deleted_count:
                    removed_created_grant_ids.append(entry.created_grant_id)
            elif action.kind == DELETE_GROUP_GRANT and entry.deleted_record is not None:
                record = entry.deleted_record
                _, created = GroupObjectPermission.objects.get_or_create(
                    content_type_id=record.object_ref.content_type_id,
                    object_pk=record.object_ref.object_pk,
                    permission_id=record.permission_id,
                    group_id=record.source.source_id,
                )
                if created:
                    restored_records.append(record)

    preview = build_preview(plan) if plan is not None else None
    return RollbackResult(
        journal=journal,
        removed_created_grant_ids=removed_created_grant_ids,
        restored_records=restored_records,
        preview=preview,
    )


def explain_object_access(user: Model, obj: Model) -> list[AccessSourceDetail]:
    """List every current Guardian source contributing to a user's object access."""

    object_ref = ObjectRef.from_object(obj)
    snapshot = collect_grants([object_ref])
    group_ids = set(user.groups.values_list("id", flat=True)) if getattr(user, "pk", None) else set()
    details: list[AccessSourceDetail] = []
    for record in snapshot.records:
        if record.source.kind == DIRECT_USER and record.source.source_id == user.pk:
            details.append(
                AccessSourceDetail(
                    permission=record.permission_codename,
                    grant_id=record.grant_id,
                    source=record.source,
                )
            )
        elif record.source.kind == GROUP_SOURCE and record.source.source_id in group_ids:
            details.append(
                AccessSourceDetail(
                    permission=record.permission_codename,
                    grant_id=record.grant_id,
                    source=record.source,
                )
            )
    return sorted(details, key=lambda detail: (detail.permission, detail.source.kind, detail.source.source_id))


class GroupSplitMigrator:
    """High-level facade for preview, apply, retirement, and rollback."""

    def __init__(self, plan: GroupSplitPlan) -> None:
        self.plan = plan

    def preview(self, snapshot: GrantSnapshot | None = None) -> MigrationPreview:
        return build_preview(self.plan, snapshot)

    def apply(
        self,
        *,
        preview: MigrationPreview | None = None,
        execute_cancellations: bool = True,
        max_recomputes: int = 3,
    ) -> MigrationResult:
        assert_dependency_graph_is_acyclic(self.plan.dependency_edges)
        allowed_kinds = {CREATE_GROUP_GRANT}
        if execute_cancellations:
            allowed_kinds.add(DELETE_GROUP_GRANT)

        journal = MigrationJournal(self.plan.name)
        current_preview = preview
        last_conflict: MigrationConflictError | None = None

        for attempt in range(max_recomputes + 1):
            if current_preview is None:
                current_preview = self.preview()
            actions = [action for action in current_preview.actions() if action.kind in allowed_kinds]
            try:
                execute_actions(
                    actions,
                    scope_object_refs=current_preview.object_refs,
                    expected_fingerprint=current_preview.fingerprint,
                    journal=journal,
                )
            except MigrationConflictError as conflict:
                last_conflict = conflict
                current_preview = None
                continue
            return MigrationResult(
                preview=current_preview,
                journal=journal,
                actions=actions,
                recomputed=attempt > 0,
                attempts=attempt + 1,
            )

        assert last_conflict is not None
        raise last_conflict

    def retire_old_sources(
        self,
        *,
        preview: MigrationPreview | None = None,
        max_recomputes: int = 3,
    ) -> MigrationResult:
        """Withdraw every remaining Guardian row owned by the old group."""

        assert_dependency_graph_is_acyclic(self.plan.dependency_edges)
        journal = MigrationJournal(f"{self.plan.name}:retire-old-group")
        current_preview = preview
        last_conflict: MigrationConflictError | None = None

        for attempt in range(max_recomputes + 1):
            if current_preview is None:
                current_preview = self.preview()
            actions: list[MigrationAction] = []
            for row in current_preview.rows:
                if row.role != OLD_SOURCE_ROLE or row.source is None or row.grant_id is None:
                    continue
                actions.append(
                    MigrationAction(
                        DELETE_GROUP_GRANT,
                        row.object_ref,
                        row.permission,
                        row.permission_id,
                        self.plan.old_group.pk,
                        row.grant_id,
                        "Withdraw old-group source during cutover",
                    )
                )
            try:
                execute_actions(
                    actions,
                    scope_object_refs=current_preview.object_refs,
                    expected_fingerprint=current_preview.fingerprint,
                    journal=journal,
                )
            except MigrationConflictError as conflict:
                last_conflict = conflict
                current_preview = None
                continue
            return MigrationResult(
                preview=current_preview,
                journal=journal,
                actions=actions,
                recomputed=attempt > 0,
                attempts=attempt + 1,
            )

        assert last_conflict is not None
        raise last_conflict

    def rollback(self, journal: MigrationJournal) -> RollbackResult:
        return rollback_journal(journal, self.plan)

    def explain(self, user: Model, obj: Model) -> list[AccessSourceDetail]:
        return explain_object_access(user, obj)


# Public functional API.
def build_group_split_plan(*args: Any, **kwargs: Any) -> GroupSplitPlan:
    return GroupSplitPlan(*args, **kwargs)


def apply_group_split(
    plan: GroupSplitPlan,
    *,
    preview: MigrationPreview | None = None,
    execute_cancellations: bool = True,
) -> MigrationResult:
    return GroupSplitMigrator(plan).apply(
        preview=preview,
        execute_cancellations=execute_cancellations,
    )


def rollback_group_split(journal: MigrationJournal, plan: GroupSplitPlan | None = None) -> RollbackResult:
    return rollback_journal(journal, plan)

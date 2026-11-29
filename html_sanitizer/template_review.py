from collections.abc import Mapping
from dataclasses import dataclass


__all__ = (
    "ALLOWED",
    "EMPTY",
    "FRAGMENT_CHANGED",
    "SLOT_MOVED",
    "SLOT_REMOVED",
    "TemplateSlot",
    "ReplyTemplate",
    "SlotDecision",
    "SlotWrite",
    "StalePermission",
    "TemplateReviewReceipt",
    "UNKNOWN_SLOT",
    "review_template_fragments",
)


ALLOWED = "allowed"
EMPTY = "empty"
UNKNOWN_SLOT = "unknown_slot"

SLOT_REMOVED = "slot_removed"
SLOT_MOVED = "slot_moved"
FRAGMENT_CHANGED = "fragment_changed"


@dataclass(frozen=True)
class TemplateSlot:
    """A trusted writable position in a reply template."""

    name: str
    position: int

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise TypeError("Slot name must be a non-empty string")
        if isinstance(self.position, bool) or not isinstance(self.position, int):
            raise TypeError("Slot position must be an integer")
        if self.position < 0:
            raise TypeError("Slot position must not be negative")


@dataclass(frozen=True)
class ReplyTemplate:
    """Trusted reply template metadata and its current slots."""

    version: str
    slots: tuple[TemplateSlot, ...]

    @classmethod
    def from_mapping(cls, value):
        if not isinstance(value, Mapping):
            raise TypeError("Expected a template mapping")
        version = value.get("version")
        if not isinstance(version, str) or not version:
            raise TypeError("Template version must be a non-empty string")

        raw_slots = value.get("slots")
        if not isinstance(raw_slots, tuple | list):
            raise TypeError("Template slots must be a tuple or list")

        slots = []
        for raw_slot in raw_slots:
            if isinstance(raw_slot, TemplateSlot):
                slot = raw_slot
            elif isinstance(raw_slot, Mapping):
                name = raw_slot.get("name")
                position = raw_slot.get("position")
                if not isinstance(name, str) or not name:
                    raise TypeError("Slot name must be a non-empty string")
                if isinstance(position, bool) or not isinstance(position, int):
                    raise TypeError("Slot position must be an integer")
                if position < 0:
                    raise TypeError("Slot position must not be negative")
                slot = TemplateSlot(name=name, position=position)
            else:
                raise TypeError("Each template slot must be a mapping or TemplateSlot")
            slots.append(slot)

        return cls(version=version, slots=tuple(slots))

    def __post_init__(self):
        if not isinstance(self.version, str) or not self.version:
            raise TypeError("Template version must be a non-empty string")
        if not isinstance(self.slots, tuple) or not self.slots:
            raise TypeError("Template slots must be a non-empty tuple")

        names = set()
        positions = set()
        for slot in self.slots:
            if not isinstance(slot, TemplateSlot):
                raise TypeError("Each template slot must be a TemplateSlot")
            if slot.name in names:
                raise ValueError(f"Duplicate template slot name: {slot.name!r}")
            if slot.position in positions:
                raise ValueError(f"Duplicate template slot position: {slot.position}")
            names.add(slot.name)
            positions.add(slot.position)


@dataclass(frozen=True)
class SlotDecision:
    """Decision for one template slot or one unknown fragment."""

    slot_name: str
    position: int | None
    fragment: str
    status: str


@dataclass(frozen=True)
class SlotWrite:
    """A fragment which is allowed to be written to a template slot."""

    slot_name: str
    position: int
    fragment: str
    status: str


@dataclass(frozen=True)
class StalePermission:
    """A previous permission whose basis changed in a new template version."""

    slot_name: str
    position: int
    fragment: str
    reason: str
    current_position: int | None = None


@dataclass(frozen=True)
class TemplateReviewReceipt:
    """Immutable backend review result for one export."""

    template_version: str
    decisions: tuple[SlotDecision, ...]
    stale_permissions: tuple[StalePermission, ...]

    @property
    def empty_slots(self):
        return tuple(
            decision.slot_name
            for decision in self.decisions
            if decision.status == EMPTY
        )

    @property
    def unknown_fragments(self):
        return tuple(
            decision.slot_name
            for decision in self.decisions
            if decision.status == UNKNOWN_SLOT
        )

    @property
    def writes(self):
        return tuple(
            SlotWrite(
                slot_name=decision.slot_name,
                position=decision.position,
                fragment=("" if decision.status == EMPTY else decision.fragment),
                status=decision.status,
            )
            for decision in self.decisions
            if decision.status in {ALLOWED, EMPTY}
        )

    def export(self):
        return {
            "template_version": self.template_version,
            "writes": tuple(
                {
                    "slot_name": write.slot_name,
                    "position": write.position,
                    "fragment": write.fragment,
                    "status": write.status,
                }
                for write in self.writes
            ),
            "empty_slots": self.empty_slots,
            "unknown_fragments": self.unknown_fragments,
            "stale_permissions": tuple(
                {
                    "slot_name": permission.slot_name,
                    "position": permission.position,
                    "fragment": permission.fragment,
                    "reason": permission.reason,
                    "current_position": permission.current_position,
                }
                for permission in self.stale_permissions
            ),
        }


def _coerce_template(template):
    if isinstance(template, ReplyTemplate):
        return template
    return ReplyTemplate.from_mapping(template)


def _is_empty_fragment(fragment):
    return fragment.strip() == ""


def _has_current_basis(current_fragment, previous_fragment):
    if _is_empty_fragment(previous_fragment):
        return _is_empty_fragment(current_fragment)
    return current_fragment == previous_fragment


def _stale_permissions(template, fragments, previous_receipt):
    if (
        previous_receipt is None
        or previous_receipt.template_version == template.version
    ):
        return ()

    slots_by_name = {slot.name: slot for slot in template.slots}
    stale = []
    for write in previous_receipt.writes:
        current_slot = slots_by_name.get(write.slot_name)
        if current_slot is None:
            stale.append(
                StalePermission(
                    slot_name=write.slot_name,
                    position=write.position,
                    fragment=write.fragment,
                    reason=SLOT_REMOVED,
                )
            )
        elif current_slot.position != write.position:
            stale.append(
                StalePermission(
                    slot_name=write.slot_name,
                    position=write.position,
                    fragment=write.fragment,
                    reason=SLOT_MOVED,
                    current_position=current_slot.position,
                )
            )
        elif not _has_current_basis(
            fragments.get(write.slot_name, ""), write.fragment
        ):
            stale.append(
                StalePermission(
                    slot_name=write.slot_name,
                    position=write.position,
                    fragment=write.fragment,
                    reason=FRAGMENT_CHANGED,
                )
            )
    return tuple(stale)


def review_template_fragments(template, fragments, *, previous_receipt=None):
    """Review sanitized fragments against the current trusted template."""

    template = _coerce_template(template)
    if not isinstance(fragments, Mapping):
        raise TypeError("Sanitized fragments must be a mapping")
    if any(
        not isinstance(slot_name, str) or not slot_name
        for slot_name in fragments
    ):
        raise TypeError("Fragment slot names must be non-empty strings")
    if any(not isinstance(fragment, str) for fragment in fragments.values()):
        raise TypeError("Each sanitized fragment must be a string")
    if previous_receipt is not None and not isinstance(
        previous_receipt, TemplateReviewReceipt
    ):
        raise TypeError("Previous receipt must be a TemplateReviewReceipt")

    slots_by_name = {slot.name: slot for slot in template.slots}
    decisions = []
    for slot in template.slots:
        fragment = fragments.get(slot.name, "")
        decisions.append(
            SlotDecision(
                slot_name=slot.name,
                position=slot.position,
                fragment=fragment,
                status=EMPTY if _is_empty_fragment(fragment) else ALLOWED,
            )
        )

    for slot_name, fragment in fragments.items():
        if slot_name not in slots_by_name:
            decisions.append(
                SlotDecision(
                    slot_name=slot_name,
                    position=None,
                    fragment=fragment,
                    status=UNKNOWN_SLOT,
                )
            )

    return TemplateReviewReceipt(
        template_version=template.version,
        decisions=tuple(decisions),
        stale_permissions=_stale_permissions(template, fragments, previous_receipt),
    )

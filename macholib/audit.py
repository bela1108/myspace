"""
Static checks for universal Mach-O slice delivery records.
"""

from collections import namedtuple

from .MachO import MachO

ARTIFACT_MISMATCH = "artifact_mismatch"
DELIVERED_NOT_REVIEWED = "delivered_not_reviewed"
DUPLICATE_RECEIPT = "duplicate_receipt"
MISSING_SLICE = "missing_slice"
UNDECLARED_SLICE = "undeclared_slice"
UNEXPECTED_SLICE = "unexpected_slice"

Architecture = namedtuple("Architecture", ("cpu_type", "cpu_subtype"))
ExpectedSlice = namedtuple(
    "ExpectedSlice", ("artifact_id", "architecture", "recipient")
)
DeclaredSlice = namedtuple(
    "DeclaredSlice", ("architecture", "offset", "size")
)
ActualSlice = namedtuple(
    "ActualSlice", ("architecture", "offset", "size", "declared")
)
DeliveryReceipt = namedtuple(
    "DeliveryReceipt",
    ("artifact_id", "architecture", "recipient", "reviewed"),
)
AuditIssue = namedtuple(
    "AuditIssue",
    (
        "status",
        "artifact_id",
        "architecture",
        "recipient",
        "receipts",
        "message",
    ),
)


class ArtifactAudit(
    namedtuple(
        "ArtifactAudit",
        (
            "artifact_id",
            "expected_slices",
            "declared_slices",
            "actual_slices",
            "receipts",
            "issues",
        ),
    )
):
    __slots__ = ()

    @property
    def ok(self):
        return not self.issues


def architecture(value):
    if isinstance(value, Architecture):
        return value
    if isinstance(value, dict):
        return Architecture(
            int(value["cpu_type"]), int(value.get("cpu_subtype", 0))
        )
    if isinstance(value, (tuple, list)):
        cpu_type = int(value[0])
        cpu_subtype = int(value[1]) if len(value) > 1 else 0
        return Architecture(cpu_type, cpu_subtype)
    return Architecture(int(value), 0)


def _expected_slice(value, artifact_id):
    if isinstance(value, ExpectedSlice):
        return ExpectedSlice(
            artifact_id, value.architecture, value.recipient
        )
    if isinstance(value, Architecture):
        return ExpectedSlice(artifact_id, value, None)
    if isinstance(value, dict):
        return ExpectedSlice(
            artifact_id,
            architecture(value["architecture"]),
            value.get("recipient"),
        )
    if isinstance(value, (tuple, list)):
        arch = architecture(value[0])
        recipient = value[1] if len(value) > 1 else None
        return ExpectedSlice(artifact_id, arch, recipient)
    return ExpectedSlice(artifact_id, architecture(value), None)


def _receipt(value):
    if isinstance(value, DeliveryReceipt):
        return value
    if isinstance(value, dict):
        return DeliveryReceipt(
            value["artifact_id"],
            architecture(value["architecture"]),
            value.get("recipient"),
            value.get("reviewed", True),
        )
    return DeliveryReceipt(
        value[0],
        architecture(value[1]),
        value[2] if len(value) > 2 else None,
        value[3] if len(value) > 3 else True,
    )


def _group(items, key):
    grouped = {}
    for item in items:
        grouped.setdefault(key(item), []).append(item)
    return grouped


def _read_slices(macho):
    if not isinstance(macho, MachO):
        macho = MachO(macho)

    declared_slices = []
    for fat_arch in macho.fat_archs:
        arch = Architecture(int(fat_arch.cputype), int(fat_arch.cpusubtype))
        declared_slices.append(
            DeclaredSlice(arch, int(fat_arch.offset), int(fat_arch.size))
        )

    declared_by_arch = _group(declared_slices, lambda item: item.architecture)
    actual_slices = []
    for header in macho.headers:
        mach_header = header.header
        arch = Architecture(
            int(mach_header.cputype), int(mach_header.cpusubtype)
        )
        actual_slices.append(
            ActualSlice(
                arch,
                header.offset,
                header.size,
                arch in declared_by_arch,
            )
        )
    return macho, declared_slices, actual_slices


def audit_artifact(macho, artifact_id, expected_slices, delivery_receipts):
    macho, declared_slices, actual_slices = _read_slices(macho)
    expected = [_expected_slice(item, artifact_id) for item in expected_slices]
    receipts = [_receipt(item) for item in delivery_receipts]

    declared_by_arch = _group(declared_slices, lambda item: item.architecture)
    actual_by_arch = _group(actual_slices, lambda item: item.architecture)
    expected_by_arch = _group(expected, lambda item: item.architecture)
    receipts_by_arch = _group(receipts, lambda item: item.architecture)
    issues = []

    for receipt in receipts:
        if receipt.artifact_id != artifact_id:
            issues.append(
                AuditIssue(
                    ARTIFACT_MISMATCH,
                    receipt.artifact_id,
                    receipt.architecture,
                    receipt.recipient,
                    [receipt],
                    "Receipt belongs to artifact %r, expected %r"
                    % (receipt.artifact_id, artifact_id),
                )
            )

    for item in expected:
        matching_receipts = [
            receipt
            for receipt in receipts_by_arch.get(item.architecture, [])
            if receipt.artifact_id == artifact_id
        ]
        if item.architecture not in declared_by_arch:
            issues.append(
                AuditIssue(
                    MISSING_SLICE,
                    artifact_id,
                    item.architecture,
                    item.recipient,
                    matching_receipts,
                    "Architecture is not declared in the universal binary",
                )
            )
        elif item.architecture not in actual_by_arch:
            issues.append(
                AuditIssue(
                    MISSING_SLICE,
                    artifact_id,
                    item.architecture,
                    item.recipient,
                    matching_receipts,
                    "Declared architecture does not contain a Mach-O header",
                )
            )

    for item in actual_slices:
        if item.architecture not in expected_by_arch:
            issues.append(
                AuditIssue(
                    UNEXPECTED_SLICE,
                    artifact_id,
                    item.architecture,
                    None,
                    [
                        receipt
                        for receipt in receipts_by_arch.get(
                            item.architecture, []
                        )
                        if receipt.artifact_id == artifact_id
                    ],
                    "Actual architecture was not included in the signed "
                    "declaration",
                )
            )
        elif not item.declared:
            issues.append(
                AuditIssue(
                    UNDECLARED_SLICE,
                    artifact_id,
                    item.architecture,
                    expected_by_arch[item.architecture][0].recipient,
                    [
                        receipt
                        for receipt in receipts_by_arch.get(
                            item.architecture, []
                        )
                        if receipt.artifact_id == artifact_id
                    ],
                    "Actual architecture is missing from the FAT declaration",
                )
            )

    for arch, arch_receipts in receipts_by_arch.items():
        matching_receipts = [
            receipt
            for receipt in arch_receipts
            if receipt.artifact_id == artifact_id
        ]
        for receipt in matching_receipts:
            if not receipt.reviewed:
                issues.append(
                    AuditIssue(
                        DELIVERED_NOT_REVIEWED,
                        artifact_id,
                        arch,
                        receipt.recipient,
                        [receipt],
                        "Slice was delivered but the receipt is not reviewed",
                    )
                )
        if len(matching_receipts) > 1:
            for receipt in matching_receipts[1:]:
                issues.append(
                    AuditIssue(
                        DUPLICATE_RECEIPT,
                        artifact_id,
                        arch,
                        receipt.recipient,
                        matching_receipts,
                        (
                            "Architecture has %d receipts; duplicates cannot "
                            "satisfy another architecture"
                        )
                        % len(matching_receipts),
                    )
                )

    return ArtifactAudit(
        artifact_id,
        expected,
        declared_slices,
        actual_slices,
        receipts,
        issues,
    )


__all__ = [
    "ARTIFACT_MISMATCH",
    "DELIVERED_NOT_REVIEWED",
    "DUPLICATE_RECEIPT",
    "MISSING_SLICE",
    "UNDECLARED_SLICE",
    "UNEXPECTED_SLICE",
    "Architecture",
    "ExpectedSlice",
    "DeclaredSlice",
    "ActualSlice",
    "DeliveryReceipt",
    "AuditIssue",
    "ArtifactAudit",
    "audit_artifact",
]

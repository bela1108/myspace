"""Field-provenance annotation between pypcapfile parsing and table export.

The package labels every exported protocol field as one of:

- ``physical_read``  物理读到: bytes/record fields directly unpacked;
- ``rule_derived``  解释规则派生: values from documented decode rules;
- ``missing``       资料缺失: source bytes are absent from the fragment.

It is intentionally truncation-safe and cross-checks complete layers against
pypcapfile itself.
"""

from .provenance import (
    CLASS_PHYSICAL_READ,
    CLASS_RULE_DERIVED,
    CLASS_MISSING,
    CLASS_LABELS_ZH,
    build_annotation,
    inspect_frame,
    write_outputs,
)

__all__ = [
    "CLASS_PHYSICAL_READ",
    "CLASS_RULE_DERIVED",
    "CLASS_MISSING",
    "CLASS_LABELS_ZH",
    "build_annotation",
    "inspect_frame",
    "write_outputs",
]

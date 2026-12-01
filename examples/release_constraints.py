"""Demonstrate release constraints for individually shareable intel bundles.

The malware and the indicator are each safe to share on their own.  Together
they disclose an association which has not been cleared for release, so the
merged package is rejected and the error names the blocking rule.
"""

import stix2

from stix2.export import (
    ExportConstraintError, ExportPolicy, ForbiddenCombination, RequiredField,
)


malware = stix2.Malware(name="Example malware family", is_family=True)
indicator = stix2.Indicator(
    name="Example C2 address",
    pattern="[ipv4-addr:value = '198.51.100.1']",
    pattern_type="stix",
)

bundle_a = stix2.Bundle(malware)
bundle_b = stix2.Bundle(indicator)

policy = ExportPolicy(
    forbidden_combinations=[
        ForbiddenCombination(
            "ASSOC-001",
            ["malware", "indicator"],
            description="the actor-to-infrastructure link is not cleared",
        ),
    ],
    required_fields=[
        RequiredField("REQ-MALWARE", "malware:name"),
        RequiredField("REQ-INDICATOR", "indicator:pattern"),
    ],
)


for name, bundle in (("A", bundle_a), ("B", bundle_b)):
    released = bundle.export(policy)
    print(f"bundle {name}: {len(released.objects)} object(s) can be released")

try:
    bundle_a.merge(bundle_b, policy=policy)
except ExportConstraintError as exc:
    print(f"merged bundle blocked by rule: {exc.rule_id}")
    print(exc)


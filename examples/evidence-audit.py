#!/usr/bin/env python3

"""Show carrier-based reconciliation and retraction-sensitive conclusions.

Without arguments, demonstrate four synthetic handovers in two groups that
share two static observations.  With a path, use the metadata File and
ManifestResource tables of that managed assembly as the two plain inventories.
"""

import json
import sys

import dnfile
from dnfile import evidence


def synthetic_report():
    left = evidence.PlainManifest.from_records(
        "receiving",
        [{"observation_id": "receiving#0", "name": "Contoso.Util.dll", "sha256": "a" * 64,
          "identity": {"name": "Contoso.Util", "version": "1.0.0.0"}}],
    )
    right = evidence.PlainManifest.from_records(
        "lab",
        [{"observation_id": "lab#0", "name": "Fabrikam.Core.dll", "sha256": "b" * 64,
          "identity": {"name": "Fabrikam.Core", "version": "2.0.0.0"}}],
    )
    handovers = [
        evidence.Handover("H1", evidence.AssemblyIdentity("Contoso.Util", (1, 0, 0, 0))),
        evidence.Handover("H2", evidence.AssemblyIdentity("Contoso.Util", (1, 0, 0, 0))),
        evidence.Handover("H3", evidence.AssemblyIdentity("Fabrikam.Core", (2, 0, 0, 0))),
        evidence.Handover("H4", evidence.AssemblyIdentity("Fabrikam.Core", (2, 0, 0, 0))),
    ]
    return evidence.reconcile(handovers, [left, right])


def main():
    if len(sys.argv) > 1:
        report = evidence.reconcile_pe(dnfile.dnPE(sys.argv[1]))
    else:
        report = synthetic_report()

    print("summary:", json.dumps(report.summary(), indent=2, sort_keys=True))
    print("shared observations:", json.dumps(report.shared_observation_groups, indent=2, sort_keys=True))

    result = report.retract_first_source()
    print("after withdrawing the first source:", json.dumps(result.to_dict()["summary"], indent=2, sort_keys=True))
    print("changed handovers:", json.dumps([change.to_dict() for change in result.changed_handovers], indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

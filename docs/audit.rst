.. # Licensed under the Apache License, Version 2.0 (the "License");
   # you may not use this file except in compliance with the License.
   # You may obtain a copy of the License at
   #
   #     http://www.apache.org/licenses/LICENSE-2.0
   #
   # Unless required by applicable law or agreed to in writing, software
   # distributed under the License is distributed on an "AS IS" BASIS,
   # WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   # See the License for the specific language governing permissions and
   # limitations under the License.
   #
   # SPDX-License-Identifier: Apache-2.0

Compliance auditing
===================

``cyclonedx.audit`` verifies whether recorded component usages are covered by
context-bound approvals. An approval is effective only for the exact tuple of
component, caller, purpose, runtime scope, and deployment role. A grant for one
caller therefore never authorizes another caller or a different purpose merely
because both use the same library.

Audit entry point
-----------------

Use :py:func:`cyclonedx.audit.audit_bom` for one artifact or
:py:func:`cyclonedx.audit.audit_artifacts` to compare several BOMs. Both return
an :py:class:`cyclonedx.audit.AuditReport` containing component-level and
artifact-level summaries.

.. code-block:: python

    from cyclonedx.audit import (
        Approval, AuditArtifact, Deployment, DeploymentStatus, Usage,
        audit_artifacts,
    )
    from cyclonedx.audit.manifest import load_bom

    main_bom = load_bom('business-main.bom.json')
    tool_bom = load_bom('decommissioned-ops-tool.bom.json')
    artifacts = (
        AuditArtifact(
            main_bom,
            Deployment('app:main-process', 'business-process', 'production'),
            (Usage('app:main-process', 'pkg:pypi/cyclonedx-python-lib@11.12.0',
                   'runtime-sbom-rendering'),),
        ),
        AuditArtifact(
            tool_bom,
            Deployment('tool:ops-retired', 'operations-tool', 'decommissioned',
                       DeploymentStatus.DECOMMISSIONED),
            (Usage('tool:ops-retired', 'pkg:pypi/cyclonedx-python-lib@11.12.0',
                   'decommission-verification'),),
        ),
    )
    approvals = (
        Approval('pkg:pypi/cyclonedx-python-lib@11.12.0', 'app:main-process',
                 'runtime-sbom-rendering', 'production', 'business-process',
                 reference='AP-MAIN-001', artifact_ref='app:main-process'),
        Approval('pkg:pypi/cyclonedx-python-lib@11.12.0', 'tool:ops-retired',
                 'decommission-verification', 'decommissioned', 'operations-tool',
                 reference='AP-RETIRED-001', artifact_ref='tool:ops-retired'),
    )
    report = audit_artifacts(artifacts, approvals)
    print(report.to_text())
    assert report.compliant

Each usage is checked for a matching approval. An explicit ``Decision.DENIED``
record wins over any matching approved record, and conflicting records are
reported. A decommissioned deployment is still checked against its own
approval; its status is included in the explanation so a historical grant is
not mistaken for permission to reactivate the tool.

Manifest and CLI
----------------

An audit manifest keeps the deployment context, observed usages, and approvals
outside the BOM while referencing local BOM files:

.. code-block:: json

    {
      "artifacts": [
        {
          "bom": "business-main.bom.json",
          "deployment": {
            "artifact": "app:main-process",
            "deploymentRole": "business-process",
            "runtimeScope": "production",
            "status": "active"
          },
          "usages": [
            {"caller": "app:main-process",
             "component": "pkg:pypi/cyclonedx-python-lib@11.12.0",
             "purpose": "runtime-sbom-rendering"}
          ]
        }
      ],
      "approvals": [
        {"reference": "AP-MAIN-001",
         "artifact": "app:main-process",
         "component": "pkg:pypi/cyclonedx-python-lib@11.12.0",
         "caller": "app:main-process",
         "purpose": "runtime-sbom-rendering",
         "runtimeScope": "production",
         "deploymentRole": "business-process",
         "decision": "approved"}
      ]
    }

Run it with::

    python -m cyclonedx.audit --input examples/compliance/audit-manifest.json
    python -m cyclonedx.audit --input examples/compliance/audit-manifest.json --format json

The command exits ``0`` for a compliant report, ``1`` for a non-compliant report,
and ``2`` for invalid or missing audit input.

Summaries and findings
----------------------

``AuditReport.artifacts`` contains one summary per BOM/deployment pair. It
reports component and service counts, approved/denied/unverified usage counts,
the deployment role, runtime scope, and lifecycle status.

``AuditReport.components`` and ``AuditReport.services`` group the same subject across artifacts. They include
the component's records in each artifact, each caller/purpose decision, and the
matched approval references. The subject-level outcome is conservative: any
denied or unverified record makes the subject ``denied`` or ``unverified``.

``AuditReport.findings`` truthfully reports missing and malformed relationships,
including:

- ``missing-approval``, ``approval-denied``, and ``conflicting-approvals``;
- ``missing-dependency-edge`` and ``dangling-dependency``;
- ``dependency-cycle`` with a canonical cycle path;
- ``unreachable-subject`` and ``missing-dependency-graph``;
- ``unknown-usage-target``, ``unknown-usage-caller``, and ``missing-usage-purpose``;
- orphaned or incomplete approval records.

All input collections and findings are sorted by content. Re-running with
reordered artifacts, usages, components, services, dependencies, or approvals
therefore produces byte-identical JSON output for semantically identical input.

.. automodule:: cyclonedx.audit
   :members:
   :undoc-members:
   :show-inheritance:

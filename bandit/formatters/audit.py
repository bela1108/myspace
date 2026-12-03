#
# SPDX-License-Identifier: Apache-2.0
r"""
===============
Audit Formatter
===============

The audit formatter groups identical plugin messages into review cases.

It is intended for audit teams that need to distinguish:

* several call sites reaching one resolved call entry; and
* duplicated local copies whose qualified entries differ by module.

The report contains relative files, module hierarchies, rule versions,
ordered event spans, and side-by-side comparison families. It never includes
source code snippets. Grouping does not deduplicate Bandit findings; every
input finding remains an event.

Example command::

    bandit -r examples/audit_case_grouping --format audit -o audit.json

The bundled demonstration plugin is loaded by
``examples/audit_case_grouping/run_audit_demo.py`` because it is a test-only
plugin rather than a built-in security rule.
"""

import json
import logging
import sys

from bandit.core import audit_groups

LOG = logging.getLogger(__name__)


def report(manager, fileobj, sev_level, conf_level, lines=-1):
    """Write source-free audit case groups as JSON.

    :param manager: the Bandit manager object
    :param fileobj: output file object, which may be ``sys.stdout``
    :param sev_level: severity threshold passed to ``filter_results``
    :param conf_level: confidence threshold passed to ``filter_results``
    :param lines: ignored; audit output intentionally omits source lines
    """
    results = manager.get_issue_list(
        sev_level=sev_level, conf_level=conf_level
    )

    if isinstance(results, dict):
        issues = list(results.keys())
    else:
        issues = results

    report_data = audit_groups.build_audit_report(
        issues,
        skipped=manager.get_skipped(),
        metrics=manager.metrics.data,
    )

    output = json.dumps(
        report_data,
        sort_keys=True,
        indent=2,
        separators=(",", ": "),
    )

    with fileobj:
        fileobj.write(output + "\n")

    if fileobj.name != sys.stdout.name:
        LOG.info("Audit grouping output written to file: %s", fileobj.name)

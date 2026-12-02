#
# SPDX-License-Identifier: Apache-2.0
r"""
===============
Audit Formatter
===============

This formatter outputs an audit trail of every rule that was applicable to
the scan together with the reason the rule did (or did not) produce a
report entry.

The report is intended for security contacts who need to review exclusions
without receiving the scanned source code. It therefore never includes code
lines, issue text or the raw text of ``# nosec`` comments.

Each entry identifies:

* ``test_id`` / ``test_name`` - the applicable rule
* ``reason`` - why the rule did not reach the findings report, or why it
  was reported
* ``knowledge`` - how strong the evidence behind the entry is
* ``source`` - whether the decision came from an inline comment, the
  configuration file or a caller supplied policy
* ``filename`` / ``line_number`` - the location, when a source location is
  meaningful
"""
import datetime
import json
import logging
import sys

from bandit.core import constants
from bandit.core import docs_utils

LOG = logging.getLogger(__name__)


def _reported_entries(manager, sev_level, conf_level):
    entries = []
    results = manager.get_issue_list(
        sev_level=sev_level, conf_level=conf_level
    )
    if not isinstance(results, list):
        # Baseline mode returns a dict; audit output is metadata only, so
        # flatten the keys instead of rendering candidate source snippets.
        results = list(results)
    for result in results:
        entries.append(
            {
                "filename": result.fname,
                "line_number": result.lineno,
                "test_id": result.test_id,
                "test_name": result.test,
                "reason": "rule finding reported",
                "knowledge": constants.AUDIT_KNOWLEDGE_CONFIRMED,
                "source": "scan",
                "more_info": docs_utils.get_url(result.test_id),
            }
        )
    return entries


def report(manager, fileobj, sev_level, conf_level, lines=-1):
    """Print a source-code-free audit report in JSON format.

    :param manager: the bandit manager object
    :param fileobj: The output file object, which may be sys.stdout
    :param sev_level: Filtering severity level
    :param conf_level: Filtering confidence level
    :param lines: Unused; accepted for formatter signature compatibility
    """
    audit_entries = [
        entry.as_dict() for entry in manager.get_suppression_audit()
    ]
    for entry in audit_entries:
        if entry["test_id"]:
            entry["more_info"] = docs_utils.get_url(entry["test_id"])

    machine_output = {
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "errors": [
            {"filename": fname, "reason": reason}
            for fname, reason in manager.get_skipped()
        ],
        "reported": _reported_entries(manager, sev_level, conf_level),
        "suppressions": audit_entries,
        "metrics": manager.metrics.data,
    }

    result = json.dumps(
        machine_output, sort_keys=True, indent=2, separators=(",", ": ")
    )

    with fileobj:
        fileobj.write(result)

    output_name = getattr(fileobj, "name", None)
    if output_name is not None and output_name != sys.stdout.name:
        LOG.info("Audit output written to file: %s", output_name)

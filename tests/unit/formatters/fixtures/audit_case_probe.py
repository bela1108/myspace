#
# SPDX-License-Identifier: Apache-2.0
"""Test-only Bandit plugin that emits one identical audit alert text."""

from bandit.core import issue
from bandit.core import test_properties

RULE_ID = "B990"
RULE_VERSION = "1.4.2"
ALERT_TEXT = "Audit probe observed the same harmless audit_touch operation"


@test_properties.checks("Call")
@test_properties.test_id(RULE_ID)
@test_properties.rule_version(RULE_VERSION)
def audit_case_probe(context):
    """Flag calls to the harmless demonstration marker."""
    if context.call_function_name != "audit_touch":
        return None

    return issue.Issue(
        severity="LOW",
        confidence="HIGH",
        text=ALERT_TEXT,
        test_id=RULE_ID,
        lineno=context.node.lineno,
    )

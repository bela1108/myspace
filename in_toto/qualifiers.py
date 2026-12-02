# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Module Name>
  in_toto/qualifiers.py

<Purpose>
  Declarative qualification rules for MATCH artifact rules.

  A plain MATCH rule only proves that two links record the same artifact path
  and hash. Supply chains that publish the same named artifact for more than
  one authorized purpose (e.g. a source package and a binary package, produced
  in different repositories) additionally need to distinguish *which*
  authorization applies to a concrete input object.

  Qualification clauses are appended to a MATCH rule in the layout::

      MATCH <pattern> ... FROM <step>
          QUALIFIED format IS <value>
          QUALIFIED origin IS <value>
          QUALIFIED material-type IS <value>

  The corresponding, signed link carries the claims about its artifacts in
  its ``environment`` under the reserved key
  ``"in-toto-artifact-claims"``::

      {
        "in-toto-artifact-claims": {
          "<artifact path>": {
            "format": "<distribution format>",
            "origin": "<repository/source of origin>",
            "material-type": "<material type declared by the link>"
          }
        }
      }

  A qualified MATCH rule only consumes an artifact when every declared
  qualifier equals the claim of the same key on the matched destination
  artifact. Layouts without qualification clauses and links without claims
  continue to verify exactly as before: the feature is purely additive and
  can only tighten verification.
"""

import securesystemslib.exceptions

from in_toto.exceptions import RuleVerificationError

# Reserved environment key under which a link declares per-artifact claims.
ARTIFACT_CLAIMS_ENV_KEY = "in-toto-artifact-claims"

# Qualification keys supported by MATCH rules, mapped to the human readable
# description used in error messages. The order is used for stable messages.
QUALIFIER_DESCRIPTIONS = {
    "format": "distribution format",
    "origin": "repository of origin",
    "material-type": "material type declared by the link",
}


def get_artifact_claims(link):
    """Return the per-artifact claims dictionary carried by a link.

    Claims are optional. Links without the reserved environment entry (e.g.
    legacy links) return an empty dictionary, so that unqualified MATCH rules
    keep behaving exactly as before.

    Raises ``securesystemslib.exceptions.FormatError`` if the claims section
    is present but malformed.
    """
    environment = getattr(link, "environment", None)
    if not isinstance(environment, dict):
        return {}

    claims = environment.get(ARTIFACT_CLAIMS_ENV_KEY)
    if claims is None:
        return {}

    if not isinstance(claims, dict):
        raise securesystemslib.exceptions.FormatError(
            f"Invalid Link: environment field '{ARTIFACT_CLAIMS_ENV_KEY}'"
            " must be a dictionary of per-artifact claim dictionaries, got"
            f" type {type(claims).__name__}."
        )

    return claims


def explain_qualifiers(qualifiers):
    """Render a rule's qualifier list as a stable human readable string."""
    return ", ".join(
        f"{key}='{value}' ({QUALIFIER_DESCRIPTIONS[key]})"
        for key, value in qualifiers
    )


def check_artifact_qualification(rule_data, context, dest_link):
    """Check the qualification clauses of a MATCH rule against the claims of
    a single matched destination artifact.

    Returns an empty list when the rule has no qualifiers or when every
    qualifier is satisfied. Otherwise returns a list of human readable
    mismatch descriptions, one per unmet qualifier. The caller keeps the
    artifact out of the consumed set and can surface all failures together
    with the responsible step, rule and destination link.

    ``context`` is a dictionary with the keys ``source_name``,
    ``source_type``, ``dest_link_name`` and ``dest_artifact_path`` used to
    build actionable error messages.
    """
    qualifiers = rule_data.get("qualifiers") or []
    if not qualifiers:
        return []

    dest_link_name = context["dest_link_name"]
    dest_artifact_path = context["dest_artifact_path"]
    claims = get_artifact_claims(dest_link)
    artifact_claims = claims.get(dest_artifact_path)

    failures = []
    if not isinstance(artifact_claims, dict):
        for key, expected in qualifiers:
            failures.append(
                f"{key}='{expected}' expected, but link '{dest_link_name}'"
                f" declares no claims for artifact '{dest_artifact_path}'"
            )
        return failures

    for key, expected in qualifiers:
        actual = artifact_claims.get(key)
        if actual != expected:
            failures.append(
                f"{key}='{expected}' expected, but link '{dest_link_name}'"
                f" declares '{actual}' for artifact '{dest_artifact_path}'"
            )

    return failures


def raise_qualification_error(
    *,
    rule_data,
    source_name,
    source_type,
    failures,
):
    """Raise a ``RuleVerificationError`` that pinpoints the failing rule, the
    step or inspection it belongs to (and whether it is a material or product
    rule) and every offending destination link claim."""
    rule_string = " ".join(
        [
            "MATCH",
            rule_data["pattern"],
            "WITH",
            rule_data["dest_type"].upper(),
            "FROM",
            rule_data["dest_name"],
        ]
        + [
            token
            for key, value in rule_data.get("qualifiers") or []
            for token in ("QUALIFIED", key, "IS", value)
        ]
    )

    constraints = explain_qualifiers(rule_data.get("qualifiers") or [])
    failure_text = "\n    ".join(failures)
    message = (
        f"Qualification of MATCH rule for item '{source_name}'"
        f" (expected_{source_type}) failed:\n"
        f"  rule: {rule_string}\n"
        f"  constraints: {constraints}\n"
        f"  unsatisfied claims:\n    {failure_text}"
    )
    raise RuleVerificationError(message)


def merge_sublayout_qualifications(super_qualifiers, sub_qualifiers):
    """Combine the qualification clauses inherited from a superlayout with
    the clauses declared by a sublayout.

    Sublayouts may only tighten: every key required by the superlayout must
    be present in the sublayout with the exact same value. Additional keys or
    the same constraints are accepted; weaker or dropped constraints raise
    ``RuleVerificationError`` naming the offending key.

    Both arguments are ordered lists of ``(key, value)`` tuples as produced
    by ``in_toto.rulelib.unpack_rule``.
    """
    sub_dict = dict(sub_qualifiers or [])
    merged = list(sub_qualifiers or [])
    seen = set(sub_dict)

    for key, value in super_qualifiers or []:
        if key not in sub_dict:
            raise RuleVerificationError(
                f"Sublayout drops required qualification {key}='{value}':"
                " sublayouts may only tighten inherited qualifications."
            )

        if sub_dict[key] != value:
            raise RuleVerificationError(
                f"Sublayout weakens qualification '{key}': superlayout"
                f" requires '{value}', sublayout requires"
                f" '{sub_dict[key]}'. Sublayouts may only tighten inherited"
                " qualifications."
            )

        if key not in seen:
            merged.append((key, value))
            seen.add(key)

    return merged

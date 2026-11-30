#!/usr/bin/env python
"""Compatibility check for retiring old lint capabilities into the new rule
registry.

The check joins three independent sources of truth:

1. Diagnostic identity: every old code and successor code must resolve to a
   concrete linter class, both in the live registry (``dlint.linters.ALL``)
   and via the manifest's import path.
2. Approved retirement scope: the security-signed manifest decides which old
   capability is retired and which successor rule(s) own each slice. One old
   capability may be split across several successor rules.
3. Observed fixture hits: each guarantee fixture must actually produce the
   successor diagnostic, and the old diagnostic must be reproducible on the
   same fixture before retirement.

Exit status is non-zero when any guarantee cannot be demonstrated.
"""

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import argparse
import ast
import importlib
import json
import os
import sys
import textwrap


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import dlint  # noqa: E402


class CheckError(Exception):
    """A single failed compatibility finding."""

    def __init__(self, kind, detail, old_code=None, guarantee_id=None,
                 fixture=None, successor_code=None):
        super(CheckError, self).__init__(detail)
        self.kind = kind
        self.detail = detail
        self.old_code = old_code
        self.guarantee_id = guarantee_id
        self.fixture = fixture
        self.successor_code = successor_code


def registry_by_code():
    return {linter._code: linter for linter in dlint.linters.ALL}


def import_linter(dotted_path):
    module_name, class_name = dotted_path.rsplit(".", 1)
    module = importlib.import_module(module_name)
    try:
        return getattr(module, class_name)
    except AttributeError:
        raise CheckError(
            "linter-missing",
            "{} does not export {}".format(module_name, class_name)
        )


def run_linter(linter_class, source):
    """Run one linter over source text and return the set of codes hit."""
    tree = ast.parse(textwrap.dedent(source))
    linter = linter_class()
    linter.visit(tree)
    return {
    result.message.split(" ", 1)[0]
    for result in linter.get_results()
}


def read_fixture(relative_path):
    fixture_path = os.path.join(REPO_ROOT, relative_path)
    with open(fixture_path, "r") as handle:
        return handle.read()


def check_identities(retirement, registry):
    old_code = retirement["old_code"]
    old_class = import_linter(retirement["old_linter"])
    if old_class._code != old_code:
        raise CheckError(
            "identity-mismatch",
            "{} advertises {} but manifest claims {}".format(
                retirement["old_linter"], old_class._code, old_code
            ),
            old_code=old_code,
        )
    if old_code not in registry:
        raise CheckError(
            "not-registered",
            "old code {} is absent from {}".format(
                old_code, dlint.linters.ALL.__class__.__name__
            ),
            old_code=old_code,
        )

    successor_codes = set()
    for successor in retirement["successors"]:
        new_class = import_linter(successor["new_linter"])
        new_code = successor["new_code"]
        if new_class._code != new_code:
            raise CheckError(
                "identity-mismatch",
                "{} advertises {} but manifest claims {}".format(
                    successor["new_linter"], new_class._code, new_code
                ),
                old_code=old_code,
                successor_code=new_code,
            )
        if new_code not in registry:
            raise CheckError(
                "not-registered",
                "successor {} is absent from the live registry".format(new_code),
                old_code=old_code,
                successor_code=new_code,
            )
        successor_codes.add(new_code)
    return old_class, successor_codes


def check_retirement(retirement, registry):
    findings = []
    old_code = retirement["old_code"]
    old_class, successor_codes = check_identities(retirement, registry)

    guarantee_successors = {
        guarantee["successor_code"]
        for guarantee in retirement["guarantees"]
    }
    if not guarantee_successors.issubset(successor_codes):
        orphaned = guarantee_successors - successor_codes
        raise CheckError(
            "scope-mismatch",
            "guarantees name successor(s) {} not approved in retirement scope".format(
                sorted(orphaned)
            ),
            old_code=old_code,
        )

    for guarantee in retirement["guarantees"]:
        guarantee_id = guarantee["id"]
        fixture_relpath = guarantee["fixture"]
        successor_code = guarantee["successor_code"]

        try:
            source = read_fixture(fixture_relpath)
        except IOError:
            findings.append(CheckError(
                "fixture-missing",
                "guarantee {} has lost its fixture {}".format(
                    guarantee_id, fixture_relpath
                ),
                old_code=old_code,
                guarantee_id=guarantee_id,
                fixture=fixture_relpath,
                successor_code=successor_code,
            ))
            continue

        old_hits = run_linter(old_class, source)
        if old_code not in old_hits:
            findings.append(CheckError(
                "old-silent",
                "retired rule {} never fired on {}".format(
                    old_code, fixture_relpath
                ),
                old_code=old_code,
                guarantee_id=guarantee_id,
                fixture=fixture_relpath,
                successor_code=successor_code,
            ))

        successor_hits = run_linter(registry[successor_code], source)
        if successor_code not in successor_hits:
            findings.append(CheckError(
                "successor-silent",
                "successor {} never fired on {}".format(
                    successor_code, fixture_relpath
                ),
                old_code=old_code,
                guarantee_id=guarantee_id,
                fixture=fixture_relpath,
                successor_code=successor_code,
            ))

    return findings


def build_receipt(manifest_path, manifest, all_findings):
    lines = []
    lines.append("MIGRATION COMPATIBILITY RECEIPT")
    lines.append("manifest:     {}".format(os.path.relpath(manifest_path, REPO_ROOT)))
    lines.append("approval:     {} ({})".format(
        manifest["approval_ref"], manifest["approved_by"]
    ))
    lines.append("registry:     {}".format(manifest["registry"]))
    lines.append("")

    for retirement in manifest["retirements"]:
        old_code = retirement["old_code"]
        scope = ", ".join(
            "{} <- {}".format(item["new_code"], item["scope"])
            for item in retirement["successors"]
        )
        lines.append("{}  status={}  successors={}".format(
            old_code,
            retirement["status"],
            len(retirement["successors"]),
        ))
        lines.append("  approved scope: {}".format(retirement["capability"]))
        lines.append("  split mapping: {}".format(scope))

        findings = [
            finding for finding in all_findings
            if finding.old_code == old_code
        ]
        guarantee_ids = [g["id"] for g in retirement["guarantees"]]
        failed_ids = {f.guarantee_id for f in findings if f.guarantee_id}
        for guarantee in retirement["guarantees"]:
            if guarantee["id"] in failed_ids:
                continue
            lines.append(
                "  guarantee {}: PASS (fixture {} -> successor {})".format(
                    guarantee["id"],
                    os.path.relpath(
                        os.path.join(REPO_ROOT, guarantee["fixture"]), REPO_ROOT
                    ),
                    guarantee["successor_code"],
                )
            )

        for finding in findings:
            lines.append("  guarantee {}: FAIL [{}]".format(
                finding.guarantee_id or "-", finding.kind
            ))
            lines.append("      detail:    {}".format(finding.detail))
            if finding.fixture:
                lines.append("      lost/mute fixture: {}".format(finding.fixture))
            if finding.successor_code:
                lines.append("      successor rule:   {}".format(
                    finding.successor_code
                ))
        lines.append("")

    total_guarantees = sum(
        len(retirement["guarantees"]) for retirement in manifest["retirements"]
    )
    failed_guarantees = len({
        (finding.old_code, finding.guarantee_id)
        for finding in all_findings
        if finding.guarantee_id
    })
    lines.append("SUMMARY: {} guarantee(s) checked, {} failed, {} passed".format(
        total_guarantees,
        failed_guarantees,
        total_guarantees - failed_guarantees,
    ))
    lines.append("RESULT: {}".format(
        "REJECTED" if all_findings else "ACCEPTED"
    ))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Join rule diagnostics, approved retirement scope and "
                    "fixture hit evidence into a migration compatibility receipt."
    )
    default_manifest = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "manifest.json"
    )
    parser.add_argument(
        "--manifest", default=default_manifest,
        help="Path to the signed retirement manifest (default: %(default)s)",
    )
    args = parser.parse_args(argv)

    with open(args.manifest, "r") as handle:
        manifest = json.load(handle)

    registry = registry_by_code()
    all_findings = []
    for retirement in manifest["retirements"]:
        try:
            all_findings.extend(check_retirement(retirement, registry))
        except CheckError as finding:
            all_findings.append(finding)

    receipt = build_receipt(args.manifest, manifest, all_findings)
    print(receipt)
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())

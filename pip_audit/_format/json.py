"""
Functionality for formatting vulnerability results as an array of JSON objects.
"""

from __future__ import annotations

import json
from typing import Any, cast

import pip_audit._fix as fix
from pip_audit._provenance import (
    DisclosurePolicy,
    dependency_key,
    merge_result,
    private_dependency_count,
    private_location_count,
    provenance_payload,
    public_result,
)
import pip_audit._service as service

from .interface import VulnerabilityFormat


class JsonFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as an array of
    JSON objects.
    """

    def __init__(
        self,
        output_desc: bool,
        output_aliases: bool,
        disclosure_policy: DisclosurePolicy = DisclosurePolicy.Internal,
    ):
        """
        Create a new `JsonFormat`.

        `output_desc` is a flag to determine whether descriptions for each vulnerability should be
        included in the output as they can be quite long and make the output difficult to read.

        `output_aliases` is a flag to determine whether aliases (such as CVEs) for each
        vulnerability should be included in the output.
        """
        self.output_desc = output_desc
        self.output_aliases = output_aliases
        self.disclosure_policy = disclosure_policy

    @property
    def is_manifest(self) -> bool:
        """
        See `VulnerabilityFormat.is_manifest`.
        """
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """
        Returns a JSON formatted string for a given mapping of dependencies to vulnerability
        results.

        See `VulnerabilityFormat.format`.
        """
        safe_result = self._result_for_policy(result)
        safe_fixes = self._fixes_for_policy(fixes, safe_result)
        output_json = {
            "dependencies": [
                self._format_dep(dep, vulns) for dep, vulns in safe_result.items()
            ],
            "fixes": [self._format_fix(f) for f in safe_fixes],
        }
        if self.disclosure_policy is DisclosurePolicy.Public:
            output_json["private_dependencies"] = private_dependency_count(result)
            output_json["private_locations"] = private_location_count(result)
        return json.dumps(output_json)

    def _result_for_policy(
        self, result: dict[service.Dependency, list[service.VulnerabilityResult]]
    ) -> dict[service.Dependency, list[service.VulnerabilityResult]]:
        if self.disclosure_policy is DisclosurePolicy.Public:
            return public_result(result)
        return merge_result(result)

    def _fixes_for_policy(
        self,
        fixes: list[fix.FixVersion],
        safe_result: dict[service.Dependency, list[service.VulnerabilityResult]],
    ) -> list[fix.FixVersion]:
        if self.disclosure_policy is not DisclosurePolicy.Public:
            return fixes
        safe_keys = {dependency_key(dep) for dep in safe_result}
        return [item for item in fixes if dependency_key(item.dep) in safe_keys]

    def _format_dep(
        self, dep: service.Dependency, vulns: list[service.VulnerabilityResult]
    ) -> dict[str, Any]:
        if dep.is_skipped():
            dep = cast(service.SkippedDependency, dep)
            payload = {
                "name": dep.canonical_name,
                "skip_reason": dep.skip_reason,
            }
            provenance = provenance_payload(getattr(dep, "provenance", None), self.disclosure_policy)
            if provenance:
                payload["provenance"] = provenance
            return payload

        dep = cast(service.ResolvedDependency, dep)
        payload = {
            "name": dep.canonical_name,
            "version": str(dep.version),
            "vulns": [self._format_vuln(vuln) for vuln in vulns],
        }
        provenance = provenance_payload(getattr(dep, "provenance", None), self.disclosure_policy)
        if provenance:
            payload["provenance"] = provenance
        return payload

    def _format_vuln(self, vuln: service.VulnerabilityResult) -> dict[str, Any]:
        vuln_json = {
            "id": vuln.id,
            "fix_versions": [str(version) for version in vuln.fix_versions],
        }
        if self.output_aliases:
            vuln_json["aliases"] = list(vuln.aliases)
        if self.output_desc:
            vuln_json["description"] = vuln.description
        return vuln_json

    def _format_fix(self, fix_version: fix.FixVersion) -> dict[str, Any]:
        if fix_version.is_skipped():
            fix_version = cast(fix.SkippedFixVersion, fix_version)
            return {
                "name": fix_version.dep.canonical_name,
                "version": str(fix_version.dep.version),
                "skip_reason": fix_version.skip_reason,
            }
        fix_version = cast(fix.ResolvedFixVersion, fix_version)
        return {
            "name": fix_version.dep.canonical_name,
            "old_version": str(fix_version.dep.version),
            "new_version": str(fix_version.version),
        }

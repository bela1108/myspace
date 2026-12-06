"""
Functionality for formatting vulnerability results as a Markdown table.
"""

from __future__ import annotations

from textwrap import dedent
from typing import cast

from packaging.version import Version

import pip_audit._fix as fix
from pip_audit._provenance import (
    DisclosurePolicy,
    dependency_key,
    merge_result,
    provenance_payload,
    public_result,
)
import pip_audit._service as service

from .interface import VulnerabilityFormat, pypi_url, vuln_id_url


def _md_link(text: str, url: str) -> str:
    """Return a Markdown link."""
    return f"[{text}]({url})"


class MarkdownFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as a set of
    Markdown tables.
    """

    def __init__(
        self,
        output_desc: bool,
        output_aliases: bool,
        disclosure_policy: DisclosurePolicy = DisclosurePolicy.Internal,
    ) -> None:
        """
        Create a new `MarkdownFormat`.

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
        return False

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        """
        Returns a Markdown formatted string representing a set of vulnerability results and applied
        fixes.
        """
        safe_result = self._result_for_policy(result)
        safe_fixes = self._fixes_for_policy(fixes, safe_result)
        output = self._format_vuln_results(safe_result, safe_fixes)
        skipped_deps_output = self._format_skipped_deps(safe_result)
        if skipped_deps_output:
            # If we wrote the results table already, we need to add some line breaks to ensure that
            # the skipped dependency table renders correctly.
            if output:
                output += "\n"
            output += skipped_deps_output
        return output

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

    def _format_vuln_results(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
    ) -> str:
        header = "Name | Version | ID | Fix Versions"
        border = "--- | --- | --- | ---"
        if fixes:
            header += " | Applied Fix"
            border += " | ---"
        if self.output_aliases:
            header += " | Aliases"
            border += " | ---"
        if self.output_desc:
            header += " | Description"
            border += " | ---"
        if any(not dep.is_skipped() and getattr(dep, "provenance", None) for dep in result):
            header += " | Sources"
            border += " | ---"

        vuln_rows = [
            self._format_vuln(
                cast(service.ResolvedDependency, dep),
                vuln,
            next(
                (
                    f
                    for f in fixes
                    if dependency_key(f.dep) == dependency_key(dep)
                ),
                None,
            ),
            )
            for dep, vulns in result.items()
            if not dep.is_skipped()
            for vuln in vulns
        ]

        if not vuln_rows:
            return ""

        return dedent(
            f"""
            {header}
            {border}
            """
        ) + "\n".join(vuln_rows)

    def _format_vuln(
        self,
        dep: service.ResolvedDependency,
        vuln: service.VulnerabilityResult,
        applied_fix: fix.FixVersion | None,
    ) -> str:
        name_link = _md_link(dep.canonical_name, pypi_url(dep.canonical_name))
        id_link = _md_link(vuln.id, vuln_id_url(vuln.id))
        vuln_text = (
            f"{name_link} | {dep.version} | {id_link} | "
            f"{self._format_fix_versions(vuln.fix_versions)}"
        )
        if applied_fix is not None:
            vuln_text += f" | {self._format_applied_fix(applied_fix)}"
        if self.output_aliases:
            linked_aliases = ", ".join(_md_link(a, vuln_id_url(a)) for a in vuln.aliases)
            vuln_text += f" | {linked_aliases}"
        if self.output_desc:
            vuln_text += f" | {vuln.description}"
        provenance = provenance_payload(getattr(dep, "provenance", None), self.disclosure_policy)
        if provenance:
            vuln_text += f" | {self._format_provenance(provenance)}"
        return vuln_text

    def _format_provenance(self, provenance: dict) -> str:
        parts = [source["name"] for source in provenance.get("sources", [])]
        if provenance.get("private_sources"):
            parts.append(f"{provenance['private_sources']} private source(s)")
        return ",".join(parts)

    def _format_fix_versions(self, fix_versions: list[Version]) -> str:
        return ",".join([str(version) for version in fix_versions])

    def _format_applied_fix(self, applied_fix: fix.FixVersion) -> str:
        if applied_fix.is_skipped():
            applied_fix = cast(fix.SkippedFixVersion, applied_fix)
            return (
                f"Failed to fix {applied_fix.dep.canonical_name} ({applied_fix.dep.version}): "
                f"{applied_fix.skip_reason}"
            )
        applied_fix = cast(fix.ResolvedFixVersion, applied_fix)
        return (
            f"Successfully upgraded {applied_fix.dep.canonical_name} ({applied_fix.dep.version} "
            f"=> {applied_fix.version})"
        )

    def _format_skipped_deps(
        self, result: dict[service.Dependency, list[service.VulnerabilityResult]]
    ) -> str:
        header = "Name | Skip Reason"
        border = "--- | ---"

        skipped_dep_rows: list[str] = []
        include_sources = any(getattr(dep, "provenance", None) for dep in result.keys() if dep.is_skipped())
        if include_sources:
            header += " | Sources"
            border += " | ---"
        for dep in result.keys():
            if dep.is_skipped():
                dep = cast(service.SkippedDependency, dep)
                skipped_dep_rows.append(self._format_skipped_dep(dep))

        if not skipped_dep_rows:
            return ""

        return dedent(
            f"""
            {header}
            {border}
            """
        ) + "\n".join(skipped_dep_rows)

    def _format_skipped_dep(self, dep: service.SkippedDependency) -> str:
        provenance = provenance_payload(getattr(dep, "provenance", None), self.disclosure_policy)
        source_text = f" | {self._format_provenance(provenance)}" if provenance else ""
        return f"{dep.name} | {dep.skip_reason}{source_text}"

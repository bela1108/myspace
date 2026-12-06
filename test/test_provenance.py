from __future__ import annotations

import json

from packaging.version import Version

from pip_audit._format.columns import ColumnsFormat
from pip_audit._format.cyclonedx import CycloneDxFormat
from pip_audit._format.json import JsonFormat
from pip_audit._format.markdown import MarkdownFormat
from pip_audit._provenance import (
    DependencyProvenance,
    DependencyProvenanceSource,
    DisclosurePolicy,
    merge_result,
    sanitize_message,
)
from pip_audit._service import ResolvedDependency, VulnerabilityResult


PUBLIC_SOURCE = DependencyProvenanceSource(
    name="pypi",
    url="https://pypi.org/simple/",
    public=True,
)
PRIVATE_SOURCE = DependencyProvenanceSource(
    name="private.example",
    url="https://private.example/simple/",
    public=False,
)
PUBLIC_LOCATION = "https://files.pythonhosted.org/packages/foo-1.0.whl"
PRIVATE_LOCATION = "https://private.example/packages/foo-1.0.whl"


def _dependency(name: str, source: DependencyProvenanceSource, location: str):
    return ResolvedDependency(
        name,
        Version("1.0"),
        provenance=DependencyProvenance(sources=(source,), locations=(location,)),
    )


def test_normalized_name_collision_merges_sources_and_locations():
    public_dependency = _dependency("Foo", PUBLIC_SOURCE, PUBLIC_LOCATION)
    private_dependency = _dependency("foo", PRIVATE_SOURCE, PRIVATE_LOCATION)
    vulnerability = VulnerabilityResult(
        id="VULN-1",
        description="description",
        fix_versions=[],
        aliases=set(),
    )

    merged = merge_result(
        {public_dependency: [vulnerability], private_dependency: [vulnerability]}
    )

    assert len(merged) == 1
    dependency = next(iter(merged))
    assert dependency.canonical_name == "foo"
    assert dependency.provenance.sources == (PUBLIC_SOURCE, PRIVATE_SOURCE)
    assert dependency.provenance.locations == (PUBLIC_LOCATION, PRIVATE_LOCATION)
    assert merged[dependency] == [vulnerability]


def test_internal_report_preserves_all_sources():
    result = {
        _dependency("Foo", PUBLIC_SOURCE, PUBLIC_LOCATION): [],
        _dependency("foo", PRIVATE_SOURCE, PRIVATE_LOCATION): [],
    }

    report = json.loads(JsonFormat(False, False).format(result, []))

    assert len(report["dependencies"]) == 1
    provenance = report["dependencies"][0]["provenance"]
    assert [source["url"] for source in provenance["sources"]] == [
        PUBLIC_SOURCE.url,
        PRIVATE_SOURCE.url,
    ]
    assert provenance["locations"] == [PUBLIC_LOCATION, PRIVATE_LOCATION]


def test_public_report_redacts_private_locations():
    result = {
        _dependency("Foo", PUBLIC_SOURCE, PUBLIC_LOCATION): [],
        _dependency("foo", PRIVATE_SOURCE, PRIVATE_LOCATION): [],
    }

    report = json.loads(
        JsonFormat(False, False, DisclosurePolicy.Public).format(result, [])
    )
    rendered = json.dumps(report)

    assert len(report["dependencies"]) == 1
    provenance = report["dependencies"][0]["provenance"]
    assert [source["url"] for source in provenance["sources"]] == [PUBLIC_SOURCE.url]
    assert provenance["locations"] == [PUBLIC_LOCATION]
    assert provenance["private_sources"] == 1
    assert provenance["private_locations"] == 1
    assert report["private_dependencies"] == 1
    assert report["private_locations"] == 1
    assert PRIVATE_SOURCE.url not in rendered
    assert PRIVATE_LOCATION not in rendered
    assert "private.example" not in rendered


def test_sanitize_message_replaces_private_locations():
    result = {_dependency("foo", PRIVATE_SOURCE, PRIVATE_LOCATION): []}

    message = sanitize_message(f"failed to download {PRIVATE_LOCATION}", result)

    assert message == "failed to download private-location"
    assert "private.example" not in message


def test_public_text_formats_redact_private_locations():
    result = {
        _dependency("Foo", PUBLIC_SOURCE, PUBLIC_LOCATION): [],
        _dependency("foo", PRIVATE_SOURCE, PRIVATE_LOCATION): [],
    }

    columns = ColumnsFormat(False, False, DisclosurePolicy.Public).format(result, [])
    markdown = MarkdownFormat(False, False, DisclosurePolicy.Public).format(result, [])
    cyclonedx = CycloneDxFormat(
        CycloneDxFormat.InnerFormat.Json,
        DisclosurePolicy.Public,
    ).format(result, [])

    assert "private.example" not in columns
    assert PRIVATE_LOCATION not in columns
    assert "private.example" not in markdown
    assert PRIVATE_LOCATION not in markdown
    assert "private.example" not in cyclonedx
    assert PRIVATE_LOCATION not in cyclonedx

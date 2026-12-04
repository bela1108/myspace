from taxii2client import summarize_api_root_capabilities


TAXII_V20 = "application/vnd.oasis.taxii+json; version=2.0"
TAXII_V21 = "application/taxii+json;version=2.1"
STIX_V20 = "application/vnd.oasis.stix+json; version=2.0"
STIX_V21 = "application/stix+json;version=2.1"


def _rule(rules, collection_id, rule, media_version):
    matches = [
        item for item in rules
        if (
            item["collection_id"] == collection_id
            and item["rule"] == rule
            and item["media_version"] == media_version
        )
    ]
    assert len(matches) == 1
    return matches[0]


def test_adjacent_media_versions_are_combined_offline():
    api_root = {
        "title": "Mixed-version API root",
        "versions": [TAXII_V20, TAXII_V21],
        "max_content_length": 1024,
    }
    collections = {
        "collections": [
            {
                "id": "collection-20",
                "title": "STIX 2.0 collection",
                "can_read": True,
                "can_write": False,
                "media_types": [STIX_V20],
            },
            {
                "id": "collection-21",
                "title": "STIX 2.1 collection",
                "can_read": True,
                "can_write": True,
                "media_types": [STIX_V21],
            },
        ]
    }

    summary = summarize_api_root_capabilities(api_root, collections)

    assert summary["api_root"]["media_versions"] == ["2.0", "2.1"]
    assert summary["executable_scope"] == {
        "read": ["2.0", "2.1"],
        "write": ["2.1"],
    }
    assert summary["unknowns"] == []

    table = summary["capability_table"]
    read_20 = _rule(table, "collection-20", "read", "2.0")
    write_20 = _rule(table, "collection-20", "write", "2.0")
    read_21 = _rule(table, "collection-21", "read", "2.1")
    write_21 = _rule(table, "collection-21", "write", "2.1")
    assert read_20["status"] == "supported"
    assert read_20["operation"] == "read"
    assert write_20["status"] == "unsupported"
    assert write_20["operation"] == "write"
    assert read_21["status"] == "supported"
    assert write_21["status"] == "supported"

    for filter_name in ("type", "id", "version", "added_after"):
        rule = _rule(
            table, "collection-20", "filter:{}".format(filter_name), "2.0"
        )
        assert rule["status"] == "standard-convention"
        assert rule["supported"] is None
        assert rule["manual_evidence_required"] is True


def test_read_only_layout_limits_executable_scope():
    api_root = {
        "title": "Read-only API root",
        "versions": [TAXII_V21],
        "max_content_length": 1024,
    }
    collections = {
        "collections": [
            {
                "id": "read-only",
                "title": "Read-only collection",
                "can_read": True,
                "can_write": False,
                "media_types": [STIX_V21],
            }
        ]
    }

    summary = summarize_api_root_capabilities(api_root, collections)

    assert summary["executable_scope"] == {
        "read": ["2.1"],
        "write": [],
    }
    table = summary["capability_table"]
    write_rule = _rule(table, "read-only", "write", "2.1")
    assert write_rule["status"] == "unsupported"
    assert write_rule["manual_evidence_required"] is False

    filter_rules = [
        rule for rule in table
        if rule["rule"].startswith("filter:")
    ]
    assert len(filter_rules) == 4
    assert {rule["operation"] for rule in filter_rules} == {"read"}
    assert all(rule["manual_evidence_required"] for rule in filter_rules)


def test_missing_collection_documentation_is_explicitly_unknown():
    api_root = {
        "title": "Undocumented API root",
        "versions": [TAXII_V21],
        "max_content_length": 1024,
    }
    collections = {
        "collections": [
            {
                "id": "undocumented",
                "title": "Undocumented collection",
            }
        ]
    }

    summary = summarize_api_root_capabilities(api_root, collections)

    assert summary["executable_scope"] == {"read": [], "write": []}
    unknowns = {(item["scope"], item["field"]) for item in summary["unknowns"]}
    assert unknowns == {
        ("collection", "media_types"),
        ("collection", "can_read"),
        ("collection", "can_write"),
    }

    table = summary["capability_table"]
    assert len(table) == 6
    assert all(rule["manual_evidence_required"] for rule in table)
    assert {rule["status"] for rule in table} == {"unknown"}
    assert _rule(table, "undocumented", "read", "2.1")["reason"] == (
        "collection omits media type documentation"
    )
    assert _rule(table, "undocumented", "filter:type", "2.1")["reason"] == (
        "collection does not include a boolean can_read"
    )


def test_unrecognized_media_types_remain_unknown():
    api_root = {
        "title": "Custom media type API root",
        "versions": [TAXII_V21, "application/taxii+json;version=3.0"],
    }
    collections = {
        "collections": [
            {
                "id": "custom-media",
                "title": "Custom media type collection",
                "can_read": True,
                "can_write": False,
                "media_types": ["application/x-custom+json;version=1.0"],
            }
        ]
    }

    summary = summarize_api_root_capabilities(api_root, collections)

    assert summary["api_root"]["media_versions"] == ["2.1"]
    assert summary["api_root"]["unknown_media_types"] == [
        "application/taxii+json;version=3.0"
    ]
    assert summary["executable_scope"] == {"read": [], "write": []}
    unknown_values = {
        item.get("value") for item in summary["unknowns"] if "value" in item
    }
    assert unknown_values == {
        "application/taxii+json;version=3.0",
        "application/x-custom+json;version=1.0",
    }

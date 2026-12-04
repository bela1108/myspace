import datetime

import pytest

import yaml
from yaml.provenance import (
    DEFAULT_APPROVAL_KEY,
    ProvenanceSafeLoader,
    safe_load_all_with_provenance,
    safe_load_with_provenance,
)


MERGE_DOC = "\n".join([
    'base: &base',
    '  x-approval: CR-1',
    '  region: cn',
    '  retries: 3',
    '  nested:',
    '    flag: on',
    'other: &other',
    '  x-approval: CR-2',
    '  region: eu',
    '  retries: 3',
    'release:',
    '  <<: [*base, *other]',
    '  name: demo',
    '',
])


def test_provenance_loader_matches_safe_load():
    data, provenance = safe_load_with_provenance(MERGE_DOC, source_name='mem')
    assert data == yaml.safe_load(MERGE_DOC)
    assert isinstance(data['release'], dict)
    assert provenance.source_name == 'mem'


def test_legacy_config_without_approval_still_loads():
    legacy = "\n".join([
        'defaults: &defaults',
        '  timeout: 10',
        'live:',
        '  <<: *defaults',
        '  timeout: 30',
        '',
    ])
    data, provenance = safe_load_with_provenance(legacy)
    assert data == yaml.safe_load(legacy)
    inherited = provenance.field('live', 'timeout')
    assert inherited.source.approval_id is None
    assert inherited.source.anchor is None
    assert inherited.overridden is True
    assert [entry.inherited for entry in inherited.history] == [True, False]


def test_merge_inheritance_records_anchor_and_approval():
    _data, provenance = safe_load_with_provenance(MERGE_DOC)
    region = provenance.field('release', 'region')
    # Cross-anchor keys are distinct nodes, so the last listed merge wins,
    # matching SafeConstructor.flatten_mapping.
    assert region.value == 'eu'
    assert region.source.anchor == 'other'
    assert region.source.approval_id == 'CR-2'
    assert region.source.inherited is True
    assert region.source.via == ['other']
    assert region.source.location.line == 9
    assert [entry.approval_id for entry in region.history] == [
        'CR-1', 'CR-2']
    assert region.overridden is True


def test_local_field_does_not_inherit_merge_approval():
    _data, provenance = safe_load_with_provenance(MERGE_DOC)
    name = provenance.field('release', 'name')
    assert name.value == 'demo'
    assert name.source.inherited is False
    assert name.source.approval_id is None
    assert name.source.anchor is None
    assert name.overridden is False


def test_nested_inherited_leaf_keeps_ancestor_approval():
    _data, provenance = safe_load_with_provenance(MERGE_DOC)
    flag = provenance.field('release', 'nested', 'flag')
    assert flag.value is True
    assert flag.source.inherited is True
    assert flag.source.via == ['base']
    assert flag.source.approval_id == 'CR-1'


def test_merge_order_changes_approval_but_not_value():
    baselines = "\n".join([
        'policy_eu: &policy_eu',
        '  x-approval: CR-EU-77',
        '  export_pii: allow',
        'policy_us: &policy_us',
        '  x-approval: CR-US-12',
        '  export_pii: allow',
        '',
    ])
    order_a = baselines + 'release:\n  <<: [*policy_eu, *policy_us]\n'
    order_b = baselines + 'release:\n  <<: [*policy_us, *policy_eu]\n'

    data_a, prov_a = safe_load_with_provenance(order_a)
    data_b, prov_b = safe_load_with_provenance(order_b)

    assert data_a['release']['export_pii'] == \
        data_b['release']['export_pii'] == 'allow'
    assert prov_a.approval_for('release', 'export_pii') == 'CR-US-12'
    assert prov_b.approval_for('release', 'export_pii') == 'CR-EU-77'


def test_external_declarations_override_inline_approval_key():
    doc = "\n".join([
        'base: &base',
        '  export_pii: allow',
        'release:',
        '  <<: *base',
        '',
    ])
    declarations = {'base': {'id': 'TICKET-99', 'owner': 'security'}}
    _data, provenance = safe_load_with_provenance(
        doc, declarations=declarations)
    receipt = provenance.field('release', 'export_pii')
    assert receipt.source.approval_id == 'TICKET-99'
    assert receipt.source.approval == {
        'id': 'TICKET-99', 'owner': 'security'}


def test_tracked_scalar_and_collection_types():
    doc = "\n".join([
        'scalars:',
        '  string_value: text',
        '  int_value: 7',
        '  float_value: 2.5',
        '  bool_value: true',
        '  null_value: null',
        '  date_value: 2026-12-05',
        'sequence:',
        '  - one',
        '  - two',
        'mapping:',
        '  inside: yes',
        '',
    ])
    data, provenance = safe_load_with_provenance(doc)
    assert isinstance(data['scalars']['date_value'], datetime.date)
    assert provenance.field('scalars', 'int_value').value == 7
    assert provenance.field('scalars', 'null_value').value is None
    assert provenance.field('sequence', 0).value == 'one'
    assert provenance.field('mapping', 'inside').value is True
    assert provenance._containers[()] is data
    assert provenance._containers[('scalars',)] is data['scalars']
    assert provenance._containers[('sequence',)] is data['sequence']


def test_set_omap_and_pairs_have_no_inner_field_receipts():
    doc = "\n".join([
        'tagged_set: !!set',
        '  ? alpha',
        '  ? beta',
        'tagged_omap: !!omap',
        '  - first: 1',
        '',
    ])
    data, provenance = safe_load_with_provenance(doc)
    assert data['tagged_set'] == {'alpha', 'beta'}
    # The tagged collections themselves are located, but their internal
    # elements are not exposed as field-level receipts.
    assert provenance.field('tagged_set', 'alpha') is None
    assert provenance.field('tagged_omap', 'first') is None
    assert ('tagged_set', 'alpha') not in provenance._fields
    assert ('tagged_omap', 0, 'first') not in provenance._fields


def test_load_all_tracks_each_document():
    stream = "\n".join([
        'a: &a',
        '  x-approval: CR-A',
        '  x: 1',
        '---',
        'b: &b',
        '  x-approval: CR-B',
        '  y: 2',
        '',
    ])
    results = list(safe_load_all_with_provenance(stream))
    assert len(results) == 2
    first_data, first_prov = results[0]
    second_data, second_prov = results[1]
    assert first_data == {'a': {'x-approval': 'CR-A', 'x': 1}}
    # A local field inside an anchored, approval-bearing mapping inherits the
    # approval of the mapping that physically declares it.
    assert second_prov.approval_for('b', 'y') == 'CR-B'
    assert first_prov.field('a', 'x').source.approval_id == 'CR-A'


def test_reused_anchor_name_is_isolated_between_documents():
    stream = "\n".join([
        'v: &shared',
        '  x-approval: A1',
        '  k: 1',
        '---',
        'v: &shared',
        '  x-approval: B2',
        '  k: 1',
        '',
    ])
    results = list(safe_load_all_with_provenance(stream))
    assert results[0][1].approval_for('v', 'k') == 'A1'
    assert results[1][1].approval_for('v', 'k') == 'B2'


def test_default_approval_key_constant():
    assert DEFAULT_APPROVAL_KEY == 'x-approval'


def test_loader_reuses_safe_construction_and_rejects_unsafe_tags():
    loader = ProvenanceSafeLoader('a: 1\n')
    try:
        assert loader.get_single_data() == {'a': 1}
    finally:
        loader.dispose()
    unsafe = ProvenanceSafeLoader(
        '!!python/object/apply:os.getcwd []\n')
    try:
        with pytest.raises(yaml.constructor.ConstructorError):
            unsafe.get_single_data()
    finally:
        unsafe.dispose()

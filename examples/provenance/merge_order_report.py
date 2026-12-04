"""In-memory demonstration of YAML source receipts.

Two public feature-flag configurations are merged in opposite orders.  The
effective flag values end up identical, but the approved statement that
introduces a permission exception differs.  The report below makes that
difference explicit without touching the filesystem.
"""

import yaml


# Each public baseline is an anchored mapping carrying the approved statement
# (x-approval) that grants its permission exceptions.
PUBLIC_BASELINES = """
policy_eu: &policy_eu
  x-approval: CR-EU-77
  data_region: eu
  export_pii: allow

policy_us: &policy_us
  x-approval: CR-US-12
  data_region: eu
  export_pii: allow
"""


ORDER_A = PUBLIC_BASELINES + """
release_a:
  <<: [*policy_eu, *policy_us]
  feature: checkout
"""

ORDER_B = PUBLIC_BASELINES + """
release_b:
  <<: [*policy_us, *policy_eu]
  feature: checkout
"""


WATCHED_FIELDS = ('export_pii', 'data_region')


def build(document, source_name):
    data, provenance = yaml.safe_load_with_provenance(
        document, source_name=source_name)
    root_key = next(key for key in data if key.startswith('release'))
    return data[root_key], provenance, root_key


def describe(provenance, root_key, field):
    receipt = provenance.field(root_key, field)
    source = receipt.source
    return {
        'value': receipt.value,
        'approval': source.approval_id,
        'anchor': source.anchor,
        'inherited': source.inherited,
        'line': source.location.line,
        'via': list(source.via),
        'override_chain': [
            {
                'approval': entry.approval_id,
                'anchor': entry.anchor,
                'inherited': entry.inherited,
            }
            for entry in receipt.history
        ],
    }


def main():
    value_a, prov_a, root_a = build(ORDER_A, 'mem://release-a')
    value_b, prov_b, root_b = build(ORDER_B, 'mem://release-b')

    def business_values(view):
        return {
            key: val for key, val in view.items()
            if key != yaml.DEFAULT_APPROVAL_KEY
        }

    business_a = business_values(value_a)
    business_b = business_values(value_b)
    print('effective business values identical:', business_a == business_b)
    print('release A effective flags:', value_a)
    print('release B effective flags:', value_b)
    print()

    rows = []
    for field in WATCHED_FIELDS:
        info_a = describe(prov_a, root_a, field)
        info_b = describe(prov_b, root_b, field)
        rows.append((field, info_a, info_b))

    for field, info_a, info_b in rows:
        print('field: %s' % field)
        print('  order A value=%r approval=%s anchor=%s line=%s chain=%s' % (
            info_a['value'], info_a['approval'], info_a['anchor'],
            info_a['line'],
            [step['approval'] for step in info_a['override_chain']]))
        print('  order B value=%r approval=%s anchor=%s line=%s chain=%s' % (
            info_b['value'], info_b['approval'], info_b['anchor'],
            info_b['line'],
            [step['approval'] for step in info_b['override_chain']]))
        same_value = info_a['value'] == info_b['value']
        different_approval = info_a['approval'] != info_b['approval']
        print('  same value: %s | different approval source: %s' % (
            same_value, different_approval))
        print()

    # The reviewer-facing assertion: equal effective value, distinct grants.
    assert business_a == business_b
    for field, info_a, info_b in rows:
        assert info_a['value'] == info_b['value']
        assert info_a['approval'] != info_b['approval']
        assert len(info_a['override_chain']) == 2
    print('CONCLUSION: both releases resolve to the same effective values,')
    print('but each permission exception is attributed to a different')
    print('approved statement because of the merge order.')


if __name__ == '__main__':
    main()

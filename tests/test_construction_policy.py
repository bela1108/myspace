import pytest

import yaml
from yaml.policy import StandardYAMLNodePolicy


STANDARD_TAGS = (
    'tag:yaml.org,2002:null',
    'tag:yaml.org,2002:bool',
    'tag:yaml.org,2002:int',
    'tag:yaml.org,2002:float',
    'tag:yaml.org,2002:str',
    'tag:yaml.org,2002:seq',
    'tag:yaml.org,2002:map',
)


def counting_loader():
    events = []

    class CountingLoader(yaml.SafeLoader):
        pass

    for tag in STANDARD_TAGS:
        constructor = CountingLoader.yaml_constructors[tag]

        def counted_constructor(loader, node, constructor=constructor, tag=tag):
            events.append((tag, id(node), node.start_mark.line, node.start_mark.column))
            return constructor(loader, node)

        CountingLoader.add_constructor(tag, counted_constructor)

    def counted_custom_constructor(loader, node):
        events.append((node.tag, id(node), node.start_mark.line, node.start_mark.column))
        return node.value

    CountingLoader.add_constructor('!forbidden', counted_custom_constructor)

    return CountingLoader, events


def test_policy_accepts_standard_tags_and_visits_shared_node_once():
    Loader, events = counting_loader()
    source = """
shared: &shared
  enabled: true
  count: 7
  ratio: 1.5
  empty: null
  values: [one, two]
first: *shared
second: *shared
"""

    data = yaml.load(source, Loader=Loader)

    shared = {
        'enabled': True,
        'count': 7,
        'ratio': 1.5,
        'empty': None,
        'values': ['one', 'two'],
    }
    assert data == {'shared': shared, 'first': shared, 'second': shared}
    assert data['first'] is data['shared']
    assert data['second'] is data['shared']
    assert len(events) == 17
    assert len(events) == len({event[1] for event in events})
    observed_tags = [event[0] for event in events]
    assert observed_tags == [
        'tag:yaml.org,2002:map',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:map',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:bool',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:int',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:float',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:null',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:seq',
        'tag:yaml.org,2002:str',
        'tag:yaml.org,2002:str',
    ]


def test_policy_rejects_custom_tag_before_any_constructor_runs():
    Loader, events = counting_loader()
    source = """
shared: &shared
  enabled: true
  denied: !forbidden value
first: *shared
"""

    with pytest.raises(yaml.constructor.ConstructorError) as exc_info:
        yaml.load(source, Loader=Loader)

    error = exc_info.value
    assert "custom tag '!forbidden' is not allowed" in str(error)
    assert error.problem_mark.line == 3
    assert error.problem_mark.column == 10
    assert events == []


def test_policy_checks_shared_subtree_and_keeps_node_position():
    Loader, events = counting_loader()
    source = """
shared: &shared
  enabled: true
  denied: !forbidden value
first: *shared
"""
    node = yaml.compose(source, Loader=Loader)
    shared_node = node.value[0][1]
    forbidden_node = shared_node.value[1][1]

    with pytest.raises(yaml.constructor.ConstructorError) as exc_info:
        Loader(source).construct_document(node)

    assert exc_info.value.problem_mark is forbidden_node.start_mark
    assert events == []


def test_policy_explicitly_rejects_configured_custom_tag():
    node = yaml.compose("value: !forbidden x")
    forbidden_node = node.value[0][1]
    policy = StandardYAMLNodePolicy(rejected_tags=['!forbidden'])

    with pytest.raises(yaml.constructor.ConstructorError) as exc_info:
        policy.check_document(node)

    assert exc_info.value.problem_mark is forbidden_node.start_mark
    assert "custom tag '!forbidden' is explicitly rejected" in str(exc_info.value)


def test_composer_and_resolver_prepare_standard_nodes_for_policy():
    Loader, events = counting_loader()
    source = """
items:
  - 7
  - 1.5
  - true
  - text
"""

    node = yaml.compose(source, Loader=Loader)

    assert isinstance(node, yaml.MappingNode)
    assert node.tag == 'tag:yaml.org,2002:map'
    sequence = node.value[0][1]
    assert isinstance(sequence, yaml.SequenceNode)
    assert sequence.tag == 'tag:yaml.org,2002:seq'
    assert [child.tag for child in sequence.value] == [
        'tag:yaml.org,2002:int',
        'tag:yaml.org,2002:float',
        'tag:yaml.org,2002:bool',
        'tag:yaml.org,2002:str',
    ]

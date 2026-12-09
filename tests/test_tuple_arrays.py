"""Positional array (tuple) schema checks, exercised without tokenizer/model downloads."""

from lmformatenforcer import JsonSchemaParser


def accepts(schema, text):
    parser = JsonSchemaParser(schema)
    for character in text:
        if character not in parser.get_allowed_characters():
            return False
        parser = parser.add_character(character)
    return parser.can_end()


def test_prefix_items_honor_each_position_type_and_enum():
    schema = {
        "type": "array",
        "minItems": 3,
        "maxItems": 3,
        "prefixItems": [
            {"type": "integer", "enum": [0, 1]},
            {"type": "string", "enum": ["don", "ron"]},
            {"type": "boolean"},
        ],
        "items": False,
    }
    assert accepts(schema, '[0,"don",true]')
    assert accepts(schema, ' [ 0 , "ron" , false ] ')
    assert not accepts(schema, '[0,"don"]')
    assert not accepts(schema, '[0,"don",true,false]')
    assert not accepts(schema, '["don",0,true]')
    assert not accepts(schema, '[2,"don",true]')
    assert not accepts(schema, '[0,"d",true]')
    assert not accepts(schema, '[0,"don",1]')


def test_new_three_slot_tool_schema_is_not_old_four_slot_schema():
    prefix_items = [
        {"type": "integer"},
        {"type": "string"},
        {"type": "boolean"},
    ]
    new_schema = {
        "type": "array",
        "minItems": 3,
        "maxItems": 3,
        "prefixItems": prefix_items,
    }
    old_schema = {
        "type": "array",
        "minItems": 4,
        "maxItems": 4,
        "prefixItems": prefix_items + [{"type": "boolean"}],
    }
    assert accepts(new_schema, '[0,"don",true]')
    assert not accepts(old_schema, '[0,"don",true]')
    assert accepts(old_schema, '[0,"don",true,false]')


def test_tuple_position_is_complete_after_last_slot():
    schema = {
        "type": "array",
        "prefixItems": [
            {"type": "integer"},
            {"type": "string"},
            {"type": "boolean"},
        ],
    }
    assert accepts(schema, '[0,"don",true]')
    assert not accepts(schema, '[0,"don"]')
    assert not accepts(schema, '[0]')


def test_explicit_min_items_can_make_trailing_positions_optional():
    schema = {
        "type": "array",
        "minItems": 1,
        "prefixItems": [{"type": "integer"}, {"type": "string"}],
    }
    assert accepts(schema, '[1]')
    assert accepts(schema, '[1,"a"]')
    assert not accepts(schema, '[1, ]')
    assert not accepts(schema, '[1,]')


def test_nested_tuple_positions_do_not_skip_slots():
    schema = {
        "type": "array",
        "minItems": 3,
        "maxItems": 3,
        "prefixItems": [
            {"type": "integer"},
            {"type": "array", "items": {"type": "integer"}, "minItems": 1},
            {"type": "string", "enum": ["don"]},
        ],
    }
    assert accepts(schema, '[0,[1,2],"don"]')
    assert not accepts(schema, '[0,[],"don"]')
    assert not accepts(schema, '[0,[1,2],"do"]')
    assert not accepts(schema, '[0,[1,2]]')
    assert not accepts(schema, '[0,[1,2],"don",4]')


def test_nested_array_items_still_count_against_parent_limits():
    schema = {
        "type": "array",
        "items": {"type": "array", "items": {"type": "integer"}},
        "maxItems": 3,
    }
    assert accepts(schema, '[[1],[2],[3]]')
    assert not accepts(schema, '[[1],[2],[3],[4]]')


def test_draft07_tuple_items_and_additional_items():
    schema = {
        "type": "array",
        "items": [{"type": "integer"}, {"type": "string"}],
        "additionalItems": False,
    }
    assert accepts(schema, '[1,"a"]')
    assert not accepts(schema, '[1]')
    assert not accepts(schema, '[1,"a",2]')


def test_incomplete_last_value_cannot_be_closed_early():
    schema = {"type": "array", "items": {"type": "string"}}
    assert accepts(schema, '["abc"]')
    assert not accepts(schema, '["abc]')
    assert not accepts(schema, '[,]')
    assert not accepts(schema, '["abc",]')


def test_common_prefix_continuations_are_not_masked():
    schema = {
        "type": "array",
        "minItems": 1,
        "maxItems": 1,
        "prefixItems": [{"type": "string", "enum": ["don", "donder"]}],
    }
    parser = JsonSchemaParser(schema)
    for character in '["don':
        assert character in parser.get_allowed_characters()
        parser = parser.add_character(character)
    allowed = parser.get_allowed_characters()
    assert '"' in allowed
    assert 'd' in allowed

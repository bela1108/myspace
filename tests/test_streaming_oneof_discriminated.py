import itertools
import json
import random
import tracemalloc

import pytest

from lmformatenforcer import JsonSchemaParser, UnionParser
from lmformatenforcer.characterlevelparser import CharacterLevelParserConfig
from lmformatenforcer.consts import COMPLETE_ALPHABET

DISCRIMINATED_TOOL_SCHEMA = {
    "oneOf": [
        {
            "type": "object",
            "properties": {
                "action": {"const": "queue"},
                "a": {"type": "string", "minLength": 2},
                "b": {"type": "integer", "minimum": 3},
            },
            "required": ["action", "a"],
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {
                "action": {"const": "query"},
                "a": {"type": "string", "minLength": 0},
                "b": {"type": "integer", "maximum": 2},
            },
            "required": ["action", "b"],
            "additionalProperties": False,
        },
    ]
}

PARSER_CONFIG = CharacterLevelParserConfig(alphabet=COMPLETE_ALPHABET)
FOUR_MIB = 4 * 1024 * 1024


CANONICAL_REQUESTS = [
    ({"action": "queue", "a": "ok"}, True),
    ({"action": "queue", "a": "xy", "b": 3}, True),
    ({"b": 4, "a": "ok", "action": "queue"}, True),
    ({"action": "query", "b": 0}, True),
    ({"action": "query", "b": 1}, True),
    ({"action": "query", "b": 2, "a": ""}, True),
    ({"b": 4, "action": "query"}, False),
    ({"action": "query", "b": 3}, False),
    ({"a": "x", "action": "queue"}, False),
    ({"action": "queue", "b": 4}, False),
    ({"action": "query", "a": "ok"}, False),
    ({"action": "watch", "a": "ok"}, False),
    ({"action": "queue", "a": "ok", "extra": 1}, False),
    ({"action": "query", "b": "2"}, False),
]


def replay_text(text, schema=DISCRIMINATED_TOOL_SCHEMA):
    parser = JsonSchemaParser(schema, config=PARSER_CONFIG)
    for character in text:
        allowed_characters = parser.get_allowed_characters()
        if character not in allowed_characters:
            return False, parser
        parser = parser.add_character(character)
    return parser.can_end(), parser


def feed_prefix(prefix, schema=DISCRIMINATED_TOOL_SCHEMA):
    parser = JsonSchemaParser(schema, config=PARSER_CONFIG)
    for character in prefix:
        assert character in parser.get_allowed_characters()
        parser = parser.add_character(character)
    return parser


def reference_validation(request):
    if not isinstance(request, dict):
        return False
    if not set(request).issubset({"action", "a", "b"}):
        return False

    has_queue_fields = {"action", "a"}.issubset(request)
    queue_match = (
        request.get("action") == "queue"
        and has_queue_fields
        and isinstance(request["a"], str)
        and len(request["a"]) >= 2
        and ("b" not in request or (type(request["b"]) is int and request["b"] >= 3))
    )

    has_query_fields = {"action", "b"}.issubset(request)
    query_match = (
        request.get("action") == "query"
        and has_query_fields
        and type(request["b"]) is int
        and request["b"] <= 2
        and ("a" not in request or isinstance(request["a"], str))
    )

    return queue_match ^ query_match


@pytest.mark.parametrize("case_request,expected", CANONICAL_REQUESTS)
def test_field_order_does_not_change_conclusion(case_request, expected):
    for key_order in set(itertools.permutations(case_request)):
        ordered_request = {key: case_request[key] for key in key_order}
        text = json.dumps(ordered_request, separators=(",", ":"))
        accepted, _ = replay_text(text)

        assert accepted is expected, text
        assert reference_validation(json.loads(text)) is expected, text


@pytest.mark.parametrize("chunk_width", [1, 2, 7, 17, 1000])
@pytest.mark.parametrize(
    "case_request,expected", CANONICAL_REQUESTS[:6] + CANONICAL_REQUESTS[6:10]
)
def test_chunk_width_preserves_full_request_conclusion(
    chunk_width, case_request, expected
):
    text = json.dumps(case_request, separators=(",", ":"))
    parser = JsonSchemaParser(DISCRIMINATED_TOOL_SCHEMA, config=PARSER_CONFIG)

    for start in range(0, len(text), chunk_width):
        for character in text[start : start + chunk_width]:
            if character not in parser.get_allowed_characters():
                assert expected is False
                return
            parser = parser.add_character(character)

    assert parser.can_end() is expected


def test_b4_before_action_keeps_queue_candidate_alive():
    ambiguous_prefix = feed_prefix('{"b":4')

    assert isinstance(ambiguous_prefix, UnionParser)
    assert len(ambiguous_prefix.parsers) == 2
    assert "," in ambiguous_prefix.get_allowed_characters()

    after_value_separator = ambiguous_prefix.add_character(",")
    assert isinstance(after_value_separator, JsonSchemaParser)
    assert '"' in after_value_separator.get_allowed_characters()

    queue_request = '{"b":4,"a":"ok","action":"queue"}'
    query_request = '{"b":4,"action":"query"}'

    assert replay_text(queue_request)[0] is True
    assert replay_text(query_request)[0] is False


def test_b2_before_action_prunes_queue_branch_after_separator():
    ambiguous_prefix = feed_prefix('{"b":2')
    assert isinstance(ambiguous_prefix, UnionParser)
    assert len(ambiguous_prefix.parsers) == 2

    after_value_separator = ambiguous_prefix.add_character(",")
    assert isinstance(after_value_separator, JsonSchemaParser)

    assert replay_text('{"b":2,"action":"query"}')[0] is True
    assert replay_text('{"b":2,"a":"ok","action":"queue"}')[0] is False


def test_missing_queue_field_keeps_legal_completion_prefix():
    prefix = feed_prefix('{"a":"xy"')
    assert "," in prefix.get_allowed_characters()

    completed = '{"a":"xy","action":"queue"}'
    assert replay_text(completed)[0] is True


@pytest.mark.parametrize(
    "schema,text,expected",
    [
        ({"type": "integer", "minimum": 0, "maximum": 2}, "0", True),
        ({"type": "integer", "minimum": 0, "maximum": 2}, "2", True),
        ({"type": "integer", "minimum": 0, "maximum": 2}, "3", False),
        ({"type": "integer", "minimum": 3}, "3", True),
        ({"type": "integer", "minimum": 3}, "2", False),
        ({"type": "number", "exclusiveMinimum": 0, "maximum": 1}, "0", False),
        ({"type": "number", "exclusiveMinimum": 0, "maximum": 1}, "1", True),
        ({"type": "number", "multipleOf": 0.001}, "0.1", True),
        ({"type": "number", "multipleOf": 0.001}, "0.1001", False),
    ],
)
def test_numeric_constraints_are_part_of_streaming_state(schema, text, expected):
    assert replay_text(text, schema=schema)[0] is expected


def _build_interleaved_prefix_groups(group_count=1500):
    rng = random.Random(20261210)
    prefix_pool = []

    for request, expected_full in CANONICAL_REQUESTS:
        for key_order in set(itertools.permutations(request)):
            text = json.dumps(
                {key: request[key] for key in key_order}, separators=(",", ":")
            )
            cuts = {
                1,
                2,
                3,
                5,
                7,
                11,
                17,
                max(1, len(text) // 2),
                len(text) - 1,
                len(text),
            }
            for cut in cuts:
                prefix_pool.append((expected_full, text[:cut], text))

    rng.shuffle(prefix_pool)
    groups = [prefix_pool[index % len(prefix_pool)] for index in range(group_count)]
    rng.shuffle(groups)
    return groups


def test_1500_interleaved_prefix_groups_stay_within_memory_budget():
    groups = _build_interleaved_prefix_groups()
    assert len(groups) == 1500
    assert any(expected for expected, _, _ in groups)
    assert any(not expected for expected, _, _ in groups)

    tracemalloc.start()
    try:
        for expected_full, prefix, full_text in groups:
            accepted, _ = replay_text(prefix)
            assert isinstance(accepted, bool)
            if prefix == full_text:
                assert accepted is expected_full

        _, peak_memory = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert peak_memory < FOUR_MIB, peak_memory

"""Streaming checks for numbered ``patternProperties`` keys and intersecting rules."""

import json
import random
import tracemalloc

import pytest

from lmformatenforcer import JsonSchemaParser, TokenEnforcer, TokenEnforcerTokenizerData
from lmformatenforcer.characterlevelparser import CharacterLevelParserConfig

SCHEMA = {
    "type": "object",
    "properties": {"meta": {"type": "string"}},
    "patternProperties": {
        "^score_[0-9]+$": {"type": "number", "maximum": 1},
        "^score_0+$": {"type": "integer", "minimum": 0},
    },
    "additionalProperties": False,
}

ESCAPED_KEY_DOCUMENT = '{"sco' + chr(92) + 'u0072e_02":0.5}'
ESCAPED_R_TOKEN = chr(92) + "u0072"


def drive(document, chunk_size=1):
    parser = JsonSchemaParser(SCHEMA, config=CharacterLevelParserConfig())
    for start in range(0, len(document), chunk_size):
        for character in document[start:start + chunk_size]:
            if character not in parser.get_allowed_characters():
                return False
            parser = parser.add_character(character)
    return parser.can_end()


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 17, 64])
@pytest.mark.parametrize(
    ("document", "expected"),
    [
        ('{"meta":"a","score_07":0.31}', True),
        ('{"score_00":1}', True),
        ('{"score_00":1.0}', True),
        ('{"score_00":0}', True),
        ('{"score_00":0.0}', True),
        ('{"score_07":1}', True),
        ('{"score_1499":0.999}', True),
        (ESCAPED_KEY_DOCUMENT, True),
        ('{"score_00":0.3}', False),
        ('{"score_00":1.5}', False),
        ('{"score_00":-1}', False),
        ('{"score_00":2}', False),
        ('{"score_1":1.2}', False),
        ('{"score_x":0.5}', False),
        ('{"score_07":"0.31"}', False),
    ],
)
def test_pattern_key_and_intersecting_value_rules(document, expected, chunk_size):
    assert drive(document, chunk_size) is expected


def test_json_escape_has_same_candidate_semantics_as_literal_key():
    assert drive('{"score_02":0.5}') is True
    assert drive(ESCAPED_KEY_DOCUMENT) is True
    assert drive('{"sco' + chr(92) + 'u0078e_02":0.5}') is False


def _assert_token_sequence_allowed(words, token_ids):
    tokenizer_data = TokenEnforcerTokenizerData(
        [(token_id, word, False) for token_id, word in enumerate(words)],
        lambda token_ids: "".join(words[token_id] for token_id in token_ids),
        eos_token_id=99,
        use_bitmask=False,
        vocab_size=100,
    )
    enforcer = TokenEnforcer(tokenizer_data, JsonSchemaParser(SCHEMA))
    prefix = []
    for token_id in token_ids:
        allowed_tokens = enforcer.get_allowed_tokens(prefix)
        assert allowed_tokens.is_token_allowed(token_id)
        prefix.append(token_id)
    final_tokens = enforcer.get_allowed_tokens(prefix)
    assert final_tokens.is_token_allowed(99)


def test_tokenizer_cuts_do_not_change_pattern_key_result():
    words = ["{", '"sc', "ore_0", "7", '":', "0.", "31", "}"]
    assert "".join(words) == '{"score_07":0.31}'
    _assert_token_sequence_allowed(words, list(range(len(words))))

    escaped_words = ["{", '"sco', ESCAPED_R_TOKEN, "e_02", '":', "0.5", "}"]
    assert "".join(escaped_words) == ESCAPED_KEY_DOCUMENT
    _assert_token_sequence_allowed(escaped_words, list(range(len(escaped_words))))


def test_1500_interleaved_numbered_keys_stay_under_memory_budget_and_release_values():
    number_of_keys = 1500
    order = list(range(number_of_keys))
    random.Random(20261210).shuffle(order)

    document_parts = ["{"]
    for position, index in enumerate(order):
        key = f"score_{index:04d}"
        value = 0 if index == 0 else index % 2
        document_parts.extend([json.dumps(key, separators=(",", ":")), ":", str(value)])
        if position < number_of_keys - 1:
            document_parts.append(",")
    document_parts.append("}")
    document = "".join(document_parts)

    tracemalloc.start()
    try:
        parser = JsonSchemaParser(SCHEMA, config=CharacterLevelParserConfig())
        for character in document:
            assert character in parser.get_allowed_characters()
            parser = parser.add_character(character)
            if character == ",":
                stack_types = [type(state).__name__ for state in parser.object_stack]
                assert "NumberParsingState" not in stack_types
                assert "IntersectionParser" not in stack_types
                assert "PatternKeyParsingState" not in stack_types
        assert parser.can_end()
        peak_memory = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak_memory < 4 * 1024 * 1024, peak_memory

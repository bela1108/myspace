import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from lmformatenforcer import JsonSchemaParser, TokenEnforcer, TokenEnforcerTokenizerData


BACKSLASH = "\\"
POSITION_NAMES = [
    "🐈箱",
    "仓库A",
    "仓库B",
    "caffè",
    r"q\t",
    r"\uD83D\uDC08箱",
]
ENUM_SCHEMA = {"type": "string", "enum": POSITION_NAMES}
OBJECT_SCHEMA = {
    "type": "object",
    "properties": {"position": ENUM_SCHEMA},
    "required": ["position"],
    "additionalProperties": False,
}
CHUNK_WIDTHS = [1, 2, 3, 7, 17]


def unicode_escape(code_point: int, lowercase: bool = False) -> str:
    digits = f"{code_point:04x}" if lowercase else f"{code_point:04X}"
    return BACKSLASH + "u" + digits


def replay_accepted(schema, text: str, chunk_width: int = 1) -> bool:
    parser = JsonSchemaParser(schema)
    try:
        for start in range(0, len(text), chunk_width):
            for character in text[start : start + chunk_width]:
                if character not in parser.get_allowed_characters():
                    return False
                parser = parser.add_character(character)
        return parser.can_end()
    except Exception:
        return False


def feed_prefix(schema, text: str) -> JsonSchemaParser:
    parser = JsonSchemaParser(schema)
    for character in text:
        assert character in parser.get_allowed_characters()
        parser = parser.add_character(character)
    return parser


@pytest.mark.parametrize("chunk_width", CHUNK_WIDTHS)
@pytest.mark.parametrize("name", POSITION_NAMES)
def test_literal_and_json_escaped_enum_values_are_equivalent(name, chunk_width):
    literal = json.dumps(name, ensure_ascii=False, separators=(",", ":"))
    ascii_escaped = json.dumps(name, ensure_ascii=True, separators=(",", ":"))

    assert replay_accepted(ENUM_SCHEMA, literal, chunk_width) is True
    assert replay_accepted(ENUM_SCHEMA, ascii_escaped, chunk_width) is True


@pytest.mark.parametrize("chunk_width", CHUNK_WIDTHS)
def test_surrogate_pair_may_be_split_into_json_escapes(chunk_width):
    uppercase_pair = '"' + unicode_escape(0xD83D) + unicode_escape(0xDC08) + '箱"'
    lowercase_pair = (
        '"'
        + unicode_escape(0xD83D, lowercase=True)
        + unicode_escape(0xDC08, lowercase=True)
        + '箱"'
    )
    mixed = (
        '"'
        + unicode_escape(0xD83D)
        + unicode_escape(0xDC08)
        + unicode_escape(0x7BB1)
        + '"'
    )

    assert json.loads(uppercase_pair) == "🐈箱"
    assert replay_accepted(ENUM_SCHEMA, uppercase_pair, chunk_width) is True
    assert replay_accepted(ENUM_SCHEMA, lowercase_pair, chunk_width) is True
    assert replay_accepted(ENUM_SCHEMA, mixed, chunk_width) is True


@pytest.mark.parametrize("chunk_width", CHUNK_WIDTHS)
@pytest.mark.parametrize(
    "text",
    [
        '"' + unicode_escape(0xD83D) + '"',
        '"' + unicode_escape(0xD83D) + '箱"',
        '"' + unicode_escape(0xD83D) + unicode_escape(0xDC00) + '"',
        '"' + unicode_escape(0xD83D) + unicode_escape(0xDC09) + '"',
        '"' + BACKSLASH + 'u12"',
        '"' + BACKSLASH + 'x"',
        '"🐈箱龙"',
        '"猫狗"',
    ],
)
def test_incomplete_or_invalid_escapes_cannot_complete_label(text, chunk_width):
    assert replay_accepted(ENUM_SCHEMA, text, chunk_width) is False


def test_half_of_literal_label_is_not_terminal():
    parser = feed_prefix(ENUM_SCHEMA, '"🐈')
    assert parser.can_end() is False
    top = parser.object_stack[-1]
    assert top.seen_closing_quote is False
    assert '"' not in top.get_allowed_characters()
    assert "箱" in top.get_allowed_characters()


def test_half_surrogate_escape_is_not_terminal():
    prefix = '"' + unicode_escape(0xD83D)
    parser = feed_prefix(ENUM_SCHEMA, prefix)
    assert parser.can_end() is False
    top = parser.object_stack[-1]
    assert top.enum_scan.phase == "high_surrogate"
    assert top.get_allowed_characters() == BACKSLASH


def test_enum_backslash_is_data_not_another_escape_layer():
    name_with_backslash = r"q\t"
    encoded = json.dumps(name_with_backslash, separators=(",", ":"))
    assert encoded == '"q' + BACKSLASH + BACKSLASH + 't"'

    parser = JsonSchemaParser(ENUM_SCHEMA)
    for character in encoded:
        assert character in parser.get_allowed_characters()
        parser = parser.add_character(character)

    assert parser.can_end() is True
    assert parser.object_stack[-1].parsed_string == name_with_backslash

    escape_like_name = r"\uD83D\uDC08箱"
    encoded_escape_like = json.dumps(escape_like_name, separators=(",", ":"))
    assert replay_accepted(ENUM_SCHEMA, encoded_escape_like) is True
    assert json.loads(encoded_escape_like) == escape_like_name


@pytest.mark.parametrize("chunk_width", CHUNK_WIDTHS)
def test_enum_inside_object_and_escaped_key_are_equivalent(chunk_width):
    literal_object = json.dumps(
        {"position": "🐈箱"}, ensure_ascii=False, separators=(",", ":")
    )
    escaped_object = json.dumps(
        {"position": "🐈箱"}, ensure_ascii=True, separators=(",", ":")
    )
    escaped_key = (
        '{"'
        + "".join(unicode_escape(ord(char)) for char in "position")
        + '":"'
        + unicode_escape(0xD83D)
        + unicode_escape(0xDC08)
        + unicode_escape(0x7BB1)
        + '"}'
    )
    backslash_object = json.dumps({"position": r"q\t"}, separators=(",", ":"))

    assert replay_accepted(OBJECT_SCHEMA, literal_object, chunk_width) is True
    assert replay_accepted(OBJECT_SCHEMA, escaped_object, chunk_width) is True
    assert replay_accepted(OBJECT_SCHEMA, escaped_key, chunk_width) is True
    assert replay_accepted(OBJECT_SCHEMA, backslash_object, chunk_width) is True


def test_parallel_replay_of_1500_short_names_releases_each_parser_state():
    widths = [1, 2, 7, 17]

    def replay_job(index: int) -> bool:
        name = POSITION_NAMES[index % len(POSITION_NAMES)]
        text = json.dumps(name, ensure_ascii=(index % 2 == 0), separators=(",", ":"))
        return replay_accepted(ENUM_SCHEMA, text, widths[index % len(widths)])

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(replay_job, range(1500)))

    assert len(results) == 1500
    assert all(results)


def test_token_enforcer_accepts_multi_character_escape_tokens():
    escaped_text = '"' + unicode_escape(0xD83D) + unicode_escape(0xDC08) + '箱"'
    chunks = ['"', unicode_escape(0xD83D), unicode_escape(0xDC08), "箱", '"']
    assert "".join(chunks) == escaped_text
    eos_token_id = len(chunks)
    tokenizer_data = TokenEnforcerTokenizerData(
        regular_tokens=[
            (token_id, chunk, False) for token_id, chunk in enumerate(chunks)
        ],
        decoder=lambda token_ids: "".join(chunks[token_id] for token_id in token_ids),
        eos_token_id=eos_token_id,
        use_bitmask=False,
        vocab_size=eos_token_id + 1,
    )
    enforcer = TokenEnforcer(tokenizer_data, JsonSchemaParser(ENUM_SCHEMA))

    prefix = []
    for token_id in range(len(chunks)):
        allowed_tokens = enforcer.get_allowed_tokens(tuple(prefix))
        assert allowed_tokens.is_token_allowed(token_id)
        prefix.append(token_id)

    final_tokens = enforcer.get_allowed_tokens(tuple(prefix))
    assert final_tokens.is_token_allowed(eos_token_id)

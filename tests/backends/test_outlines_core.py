import re
import sys
from unittest.mock import patch

import numpy as np
import llama_cpp
import pytest
import transformers
from outlines_core import Index, Vocabulary

import outlines
from outlines.backends.outlines_core import (
    GuideStateManager,
    OutlinesCoreBackend,
    OutlinesCoreLogitsProcessor,
)
from tests.backends.test_backends_utils import simulate_model_calling_processor

try:
    import mlx_lm

    HAS_MLX = True
except ImportError:
    HAS_MLX = False


def model_transformers():
    return outlines.from_transformers(
        transformers.AutoModelForCausalLM.from_pretrained("erwanf/gpt2-mini"),
        transformers.AutoTokenizer.from_pretrained("erwanf/gpt2-mini"),
    )


def model_llamacpp():
    return outlines.from_llamacpp(
        llama_cpp.Llama.from_pretrained(
            repo_id="M4-ai/TinyMistral-248M-v2-Instruct-GGUF",
            filename="TinyMistral-248M-v2-Instruct.Q4_K_M.gguf",
            chat_format="qwen",
        )
    )


def model_mlxlm():
    return outlines.from_mlxlm(*mlx_lm.load("mlx-community/SmolLM-135M-Instruct-4bit"))


@pytest.fixture
def json_schema():
    return (
        '{"type": "object", "properties": {"name": {"type": "string"}, '
        + '"age": {"type": "integer"}}, "required": ["name", "age"], '
        + '"additionalProperties": false}'
    )


@pytest.fixture
def regex():
    return r"[0-9]{3}"


@pytest.fixture
def cfg():
    return """
?start: sum

?sum: product
| sum "+" product   -> add
| sum "-" product   -> sub

?product: atom
| product "*" atom  -> mul
| product "/" atom  -> div

?atom: NUMBER           -> number
| "-" atom         -> neg
| "(" sum ")"

%import common.NUMBER
%import common.WS_INLINE

%ignore WS_INLINE
"""


def test_outlines_core_processor_torch(regex):
    model = model_transformers()
    tokenizer = model.tokenizer
    hf_tokenizer = model.hf_tokenizer
    backend = OutlinesCoreBackend(model)
    index = Index(regex, backend.vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "torch")
    for _ in range(2):
        input_ids = simulate_model_calling_processor(
            processor, "torch", len(tokenizer.get_vocab()), tokenizer.eos_token_id, 2
        )
        assert re.match(regex, hf_tokenizer.decode(input_ids[0]))
        assert re.match(regex, hf_tokenizer.decode(input_ids[1]))


def test_outlines_core_processor_numpy(regex):
    model = model_llamacpp()
    tokenizer = model.tokenizer
    backend = OutlinesCoreBackend(model)
    index = Index(regex, backend.vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")
    for _ in range(2):
        input_ids = simulate_model_calling_processor(
            processor, "numpy", len(tokenizer.vocabulary), tokenizer.eos_token_id, 2
        )
        assert re.match(regex, tokenizer.decode(input_ids[0])[0])
        assert re.match(regex, tokenizer.decode(input_ids[1])[0])


def test_guide_state_manager_tracks_beam_rows_by_history():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    manager = GuideStateManager(index)
    baseline = 1

    manager.synchronize([[0], [0]], baseline)
    manager.advance_row(0, 1)
    manager.advance_row(1, 3)
    single_ab = Guide(index)
    single_ab.advance(1, return_tokens=False)
    single_cd = Guide(index)
    single_cd.advance(3, return_tokens=False)

    manager.synchronize([[0, 3], [0, 1]], baseline)

    assert manager.guides[0].get_tokens() == single_cd.get_tokens()
    assert manager.guides[1].get_tokens() == single_ab.get_tokens()


def test_guide_state_manager_matches_single_prefix_after_all_transitions():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    manager = GuideStateManager(index)
    baseline = 1
    paths = [
        ([1], [1, 2], [1], [1, 2, 5]),
        ([3], [3, 4], [3], [3, 4, 5]),
    ]

    for histories in paths:
        manager.synchronize(
            [[0, *history] for history in histories],
            baseline,
        )
        for row_index, history in enumerate(histories):
            reference = Guide(index)
            for token_id in history:
                reference.advance(token_id, return_tokens=False)
            assert manager.guides[row_index].get_state() == reference.get_state()
            assert manager.guides[row_index].get_tokens() == reference.get_tokens()


def test_guide_state_manager_duplicates_rolls_back_and_resizes():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    manager = GuideStateManager(index)
    baseline = 1

    manager.synchronize([[0], [0]], baseline)
    manager.advance_row(0, 1)
    manager.advance_row(1, 3)
    manager.synchronize([[0, 1], [0, 1]], baseline)

    assert manager.states[0].guide is not manager.states[1].guide
    manager.advance_row(0, 2)
    manager.advance_row(1, 2)

    manager.synchronize([[0, 1], [0, 1]], baseline)
    one_step_guide = Guide(index)
    one_step_guide.advance(1, return_tokens=False)
    assert manager.guides[0].get_state() == one_step_guide.get_state()
    assert manager.guides[1].get_state() == one_step_guide.get_state()

    pending = manager.synchronize(
        [[0, 1], [0, 1], [0, 3], [0]],
        baseline,
    )
    assert pending == [None, None, None, None]
    assert len(manager.guides) == 4
    assert manager.guides[2].get_tokens() == [4]
    assert manager.guides[3].get_tokens() == [3, 1]

    pending = manager.synchronize([[0, 1], [0]], baseline)
    assert pending == [None, None]
    assert len(manager.guides) == 2


def test_guide_state_manager_copies_branch_after_continuation():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    manager = GuideStateManager(index)
    baseline = 1

    manager.synchronize([[0], [0]], baseline)
    manager.advance_row(0, 1)
    manager.advance_row(1, 3)
    pending = manager.synchronize([[0, 1, 2], [0, 1]], baseline)

    assert pending == [2, None]
    manager.advance_row(0, 2)
    assert manager.states[0].guide is not manager.states[1].guide
    assert manager.guides[0].get_tokens() == [5]
    assert manager.guides[1].get_tokens() == [2]


def test_guide_state_manager_rebuilds_when_rollback_window_is_exhausted(monkeypatch):
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    monkeypatch.setattr(
        "outlines.backends.outlines_core.Guide",
        lambda guide_index: Guide(guide_index, max_rollback=1),
    )
    manager = GuideStateManager(index)
    baseline = 1

    manager.synchronize([[0]], baseline)
    manager.advance_row(0, 1)
    manager.advance_row(0, 2)
    manager.synchronize([[0, 1]], baseline)

    one_step_guide = Guide(index)
    one_step_guide.advance(1, return_tokens=False)
    assert manager.guides[0].get_state() == one_step_guide.get_state()


def test_guide_state_manager_never_advances_finished_guides():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    manager = GuideStateManager(index)
    baseline = 1

    manager.synchronize([[0]], baseline)
    for token_id in (1, 2, 5):
        manager.advance_row(0, token_id)

    assert manager.is_finished(0)
    finished_state = manager.guides[0].get_state()
    manager.advance_row(0, 5)

    assert manager.guides[0].get_state() == finished_state


def test_guide_state_manager_workspace_remains_compact_for_short_beams():
    vocabulary = Vocabulary(10, {str(token_id): [token_id] for token_id in range(9)})
    index = Index("[0-9]{3}", vocabulary)
    manager = GuideStateManager(index)
    candidate_count = 3_200
    histories = [[0, row_index % 9] for row_index in range(candidate_count)]

    manager.synchronize(histories, baseline_length=1)

    metadata_size = sum(
        sys.getsizeof(state) + state.history.buffer_info()[1]
        for state in manager.states
    )
    assert metadata_size < 6 * 1024 * 1024


def test_processor_restores_guides_after_beam_reorder():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")

    def allowed_tokens(input_ids):
        logits = np.zeros((input_ids.shape[0], 6), dtype=np.float32)
        processed = processor(input_ids, logits)
        return [
            np.flatnonzero(np.isfinite(row)).tolist() for row in processed
        ]

    first = np.array([[0], [0]], dtype=np.int64)
    assert allowed_tokens(first) == [[1, 3], [1, 3]]

    second = np.array([[0, 1], [0, 3]], dtype=np.int64)
    assert allowed_tokens(second) == [[2], [4]]

    reordered = np.array([[0, 3], [0, 1]], dtype=np.int64)
    assert allowed_tokens(reordered) == [[4], [2]]


def test_processor_does_not_advance_finished_candidate():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")
    input_ids = np.array([[0]], dtype=np.int64)
    processor(input_ids, np.zeros((1, 6), dtype=np.float32))

    for token_id in (1, 2, 5):
        input_ids = np.concatenate(
            [input_ids, np.array([[token_id]], dtype=np.int64)], axis=1
        )
        processor(input_ids, np.zeros((1, 6), dtype=np.float32))

    finished_guide = processor._guide_manager.guides[0]
    assert finished_guide.is_finished()
    finished_state = finished_guide.get_state()

    processor(input_ids, np.zeros((1, 6), dtype=np.float32))
    assert finished_guide.get_state() == finished_state


def test_processor_reset_uses_fresh_guide_manager():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")
    logits = np.zeros((1, 6), dtype=np.float32)

    processor(np.array([[0]], dtype=np.int64), logits)
    processor(np.array([[0, 1]], dtype=np.int64), logits)
    assert processor._guide_manager.states[0].length == 1

    processor.reset()
    processor(np.array([[0]], dtype=np.int64), logits)

    assert processor._guide_manager.states[0].length == 0


def test_processor_keeps_finished_candidate_finished_after_reorder():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")
    input_ids = np.array([[0]], dtype=np.int64)
    processor(input_ids, np.zeros((1, 6), dtype=np.float32))

    for token_id in (1, 2, 5):
        input_ids = np.concatenate(
            [input_ids, np.array([[token_id]], dtype=np.int64)], axis=1
        )
        processor(input_ids, np.zeros((1, 6), dtype=np.float32))

    finished_guide = processor._guide_manager.guides[0]
    finished_state = finished_guide.get_state()
    processor(input_ids.copy(), np.zeros((1, 6), dtype=np.float32))

    assert finished_guide.is_finished()
    assert finished_guide.get_state() == finished_state


def test_finished_candidate_can_move_rows_without_advancing():
    vocabulary = Vocabulary(6, {"a": [1], "b": [2], "c": [3], "d": [4], "e": [5]})
    index = Index("(ab|cd)e", vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "numpy")
    logits = np.zeros((2, 6), dtype=np.float32)

    processor(np.array([[0], [0]], dtype=np.int64), logits)
    processor(np.array([[0, 1], [0, 3]], dtype=np.int64), logits)
    processor(np.array([[0, 1, 2], [0, 3, 4]], dtype=np.int64), logits)
    processor(
        np.array([[0, 1, 2, 5], [0, 3, 4, 5]], dtype=np.int64),
        logits,
    )

    finished_guides = list(processor._guide_manager.guides)
    assert all(guide.is_finished() for guide in finished_guides)
    finished_states = [guide.get_state() for guide in finished_guides]

    processor(
        np.array([[0, 3, 4, 5], [0, 1, 2, 5]], dtype=np.int64),
        logits,
    )

    assert [
        guide.get_state() for guide in processor._guide_manager.guides
    ] == [finished_states[1], finished_states[0]]
    assert all(
        guide.is_finished() for guide in processor._guide_manager.guides
    )


@pytest.mark.skipif(not HAS_MLX, reason="MLX tests require Apple Silicon")
def test_outlines_core_processor_mlx():
    model = model_mlxlm()
    tokenizer = model.mlx_tokenizer
    backend = OutlinesCoreBackend(model)
    index = Index(r"[0-9]{3}", backend.vocabulary)
    processor = OutlinesCoreLogitsProcessor(index, "mlx")
    for _ in range(2):
        input_ids = simulate_model_calling_processor(
            processor, "mlx", len(tokenizer.vocabulary), tokenizer.eos_token_id, 2
        )
        assert re.match(regex, tokenizer.decode(input_ids[0]))
        assert re.match(regex, tokenizer.decode(input_ids[1]))


def test_create_vocabulary_preserves_duplicate_token_ids():
    vocab = {
        "hello": 1,
        "world": 2,
        "<0x20>": 3,
        "▁": 4,
    }

    def token_to_str(token):
        if token in ("<0x20>", "▁"):
            return " "
        return token

    vocabulary = OutlinesCoreBackend.create_outlines_core_vocabulary(
        vocab=vocab,
        eos_token_id=0,
        eos_token="hello",
        token_to_str=token_to_str,
    )

    # 4 original IDs - 1 popped (hello) + 1 EOS added by Vocabulary = 4
    assert len(vocabulary) == 4


models = [
    (model_transformers(), "torch"),
    (model_llamacpp(), "numpy"),
]
if HAS_MLX:
    models.append((model_mlxlm(), "mlx"))


@pytest.mark.parametrize("model, tensor_library_name", models)
def test_outlines_core_backend(model, tensor_library_name, json_schema, regex, cfg):
    # initialization
    backend = OutlinesCoreBackend(model)
    assert isinstance(backend.vocabulary, Vocabulary)
    assert backend.tensor_library_name == tensor_library_name

    # json schema
    processor = backend.get_json_schema_logits_processor(json_schema)
    assert isinstance(processor, OutlinesCoreLogitsProcessor)
    generator = outlines.Generator(model, backend="outlines_core", processor=processor)
    response = generator("Hello, how are you?")
    assert "name" in response

    # regex
    processor = backend.get_regex_logits_processor(regex)
    assert isinstance(processor, OutlinesCoreLogitsProcessor)
    generator = outlines.Generator(model, backend="outlines_core", processor=processor)
    response = generator("Hello, how are you?")
    assert len(response) == 3
    assert int(response)

    # cfg
    with pytest.raises(
        NotImplementedError,
        match="Outlines Core does not support context-free grammar.",
    ):
        backend.get_cfg_logits_processor(cfg)

    # batch + multiple generations
    processor = backend.get_json_schema_logits_processor(json_schema)
    generator = outlines.Generator(model, backend="outlines_core", processor=processor)
    for _ in range(2):
        if tensor_library_name == "torch":
            response = generator.batch(
                ["Create a character", "Hello, how are you?"], max_new_tokens=200
            )
            assert len(response) == 2
            for r in response:
                assert r[0] == "{"
                assert "name" in r
        else:
            response = generator("Create a character", max_tokens=20)
            assert response[0] == "{"
            assert "name" in response


def test_create_vocabulary_preserves_distinct_decoded_strings():
    """Test that tokens decoding to distinct strings each get their own entry
    and that eos_token is correctly excluded from the vocabulary.
    """
    vocab = {
        "▁hello": 1,
        "hello": 2,
        "▁the": 3,
        "<eos>": 0,
    }
    eos_token_id = 0
    eos_token = "<eos>"

    # token_to_str strips the leading "▁" (sentencepiece style)
    def token_to_str(token):
        return token.replace("▁", " ") if token.startswith("▁") else token

    # Capture the formatted_vocab dict passed to Vocabulary
    captured = {}

    def mock_vocabulary(eos_id, fmt_vocab):
        captured.update(fmt_vocab)
        return Vocabulary(eos_id, fmt_vocab)

    with patch(
        "outlines.backends.outlines_core.Vocabulary",
        side_effect=mock_vocabulary,
    ):
        OutlinesCoreBackend.create_outlines_core_vocabulary(
            vocab, eos_token_id, eos_token, token_to_str
        )

    assert captured[" hello"] == [1]
    assert captured["hello"] == [2]
    assert captured[" the"] == [3]
    assert eos_token not in captured
    assert len(captured) == 3
    assert sum(len(ids) for ids in captured.values()) == 3


def test_create_vocabulary_duplicate_decoded_strings():
    """Test that when token_to_str maps multiple tokens to the SAME string,
    all their IDs are accumulated in a single list.
    """
    # Both tokens decode to the exact same string "hi"
    vocab = {
        "▁hi": 1,
        " hi": 2,
        "hi": 3,
        "<eos>": 0,
    }
    eos_token_id = 0
    eos_token = "<eos>"

    # token_to_str strips the leading "▁" (sentencepiece style)
    def token_to_str(token):
        return token.replace("▁", " ") if token.startswith("▁") else token

    captured = {}

    def mock_vocabulary(eos_id, fmt_vocab):
        captured.update(fmt_vocab)
        return Vocabulary(eos_id, fmt_vocab)

    with patch(
        "outlines.backends.outlines_core.Vocabulary",
        side_effect=mock_vocabulary,
    ):
        OutlinesCoreBackend.create_outlines_core_vocabulary(
            vocab, eos_token_id, eos_token, token_to_str
        )

    assert sorted(captured[" hi"]) == [1, 2]
    assert captured["hi"] == [3]
    assert len(captured) == 2
    assert sum(len(ids) for ids in captured.values()) == 3


def test_json_schema_logits_processor_applies_whitespace_pattern():
    """A user-provided whitespace_pattern is forwarded to the regex builder.

    Regression: the pattern was dropped before reaching the backend, so setting
    it had no effect on the whitespace of the generated JSON.
    """
    backend = object.__new__(OutlinesCoreBackend)
    schema = '{"type": "object", "properties": {"a": {"type": "integer"}}}'

    with (
        patch(
            "outlines.backends.outlines_core.build_regex_from_schema",
            return_value=r"\{\}",
        ) as build_regex,
        patch.object(
            backend, "get_regex_logits_processor", return_value="processor"
        ),
    ):
        backend.get_json_schema_logits_processor(schema, whitespace_pattern="")

    build_regex.assert_called_once_with(schema, "")


def test_json_schema_logits_processor_defaults_whitespace_pattern_to_none():
    """When no whitespace_pattern is given, None is forwarded to the builder."""
    backend = object.__new__(OutlinesCoreBackend)
    schema = '{"type": "object"}'

    with (
        patch(
            "outlines.backends.outlines_core.build_regex_from_schema",
            return_value=r"\{\}",
        ) as build_regex,
        patch.object(
            backend, "get_regex_logits_processor", return_value="processor"
        ),
    ):
        backend.get_json_schema_logits_processor(schema)

    build_regex.assert_called_once_with(schema, None)

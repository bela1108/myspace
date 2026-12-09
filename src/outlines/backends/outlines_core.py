"""Backend class for Outlines Core."""

from array import array
import copy
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from outlines_core import Guide, Index, Vocabulary
from outlines_core.json_schema import build_regex_from_schema

from outlines.backends.base import BaseBackend
from outlines.models import SteerableModel
from outlines.models.llamacpp import LlamaCpp
from outlines.models.mlxlm import MLXLM
from outlines.models.transformers import Transformers
from outlines.processors.base_logits_processor import (
    OutlinesLogitsProcessor,
    TensorType,
)


@dataclass
class _GuideState:
    guide: Guide
    length: int
    history: array
    last_token: Optional[int]


class GuideStateManager:
    """Keep Outlines Core guides aligned with beam rows."""

    def __init__(self, index: Index):
        self.index = index
        self._states: List[_GuideState] = []

    @property
    def guides(self) -> List[Guide]:
        return [state.guide for state in self._states]

    @property
    def states(self) -> List[_GuideState]:
        return self._states

    def reset(self) -> None:
        self._states = []

    def synchronize(
        self, histories: List[List[int]], baseline_length: int
    ) -> List[Optional[int]]:
        if not self._states:
            self._states = [
                self._build_state(history[baseline_length:]) for history in histories
            ]
            return [None] * len(histories)

        previous_by_history = self._history_index()
        synchronized_states: List[_GuideState] = []
        pending_tokens: List[Optional[int]] = []
        reused_histories = set()

        for row_index, history in enumerate(histories):
            target_length = len(history) - baseline_length
            previous = (
                self._states[row_index]
                if row_index < len(self._states)
                else None
            )
            if self._is_continuation(previous, history, baseline_length, target_length):
                synchronized_states.append(previous)
                pending_tokens.append(history[-1])
                reused_histories.add(self._history_key(previous.history))
                continue

            generated_tokens = history[baseline_length:]
            history_key = self._history_key(generated_tokens)
            state = self._synchronize_row(
                generated_tokens,
                history_key,
                previous_by_history,
                reused_histories,
            )
            synchronized_states.append(state)
            pending_tokens.append(None)

        self._states = synchronized_states
        return pending_tokens

    def advance_row(self, row_index: int, token_id: int) -> None:
        state = self._states[row_index]
        guide = state.guide
        if guide.is_finished():
            return

        guide.advance(token_id=token_id, return_tokens=False)
        state.length += 1
        state.last_token = token_id
        state.history.append(token_id)

    def is_finished(self, row_index: int) -> bool:
        return self._states[row_index].guide.is_finished()

    def _synchronize_row(
        self,
        generated_tokens: List[int],
        history_key: bytes,
        previous_by_history: Dict[bytes, List[_GuideState]],
        reused_histories: set[bytes],
    ) -> _GuideState:
        previous = next(iter(previous_by_history.get(history_key, [])), None)

        if previous is None:
            return self._build_state(generated_tokens)

        if history_key in reused_histories:
            guide = copy.copy(previous.guide)
        else:
            guide = previous.guide
            reused_histories.add(history_key)

        guide_state = _GuideState(
            guide=guide,
            length=previous.length,
            history=array("i", previous.history),
            last_token=previous.last_token,
        )
        self._restore_state(guide_state, generated_tokens)
        return guide_state

    def _build_state(
        self,
        generated_tokens: List[int],
    ) -> _GuideState:
        guide = Guide(self.index)
        for token_id in generated_tokens:
            try:
                guide.advance(token_id=token_id, return_tokens=False)
            except Exception as exc:
                raise ValueError(
                    f"Token {token_id} is not valid for the constraint"
                ) from exc

        return _GuideState(
            guide=guide,
            length=len(generated_tokens),
            history=array("i", generated_tokens),
            last_token=generated_tokens[-1] if generated_tokens else None,
        )

    def _restore_state(
        self,
        state: _GuideState,
        generated_tokens: List[int],
    ) -> None:
        target_length = len(generated_tokens)
        if state.length > target_length:
            rollback_steps = state.length - target_length
            if state.guide.get_allowed_rollback() >= rollback_steps:
                state.guide.rollback_state(rollback_steps)
            else:
                state.guide = Guide(self.index)
                state.length = 0
            state.last_token = (
                generated_tokens[-1] if generated_tokens else None
            )

        for token_id in generated_tokens[state.length:]:
            state.guide.advance(token_id=token_id, return_tokens=False)
            state.length += 1
            state.last_token = token_id

        state.history = array("i", generated_tokens)

    @staticmethod
    def _is_continuation(
        state: Optional[_GuideState],
        history: List[int],
        baseline_length: int,
        target_length: int,
    ) -> bool:
        if state is None:
            return False
        if target_length != state.length + 1:
            return False
        if state.length == 0:
            return True
        return history[baseline_length + state.length - 1] == state.last_token

    def _history_index(self) -> Dict[bytes, List[_GuideState]]:
        index: Dict[bytes, List[_GuideState]] = {}
        for state in self._states:
            index.setdefault(self._history_key(state.history), []).append(state)
        return index

    @staticmethod
    def _history_key(tokens) -> bytes:
        if isinstance(tokens, array):
            return tokens.tobytes()
        return array("i", tokens).tobytes()


class OutlinesCoreLogitsProcessor(OutlinesLogitsProcessor):
    """Logits processor for Outlines Core."""

    def __init__(self, index: Index, tensor_library_name: str):
        """
        Parameters
        ----------
        index: Index
            The Outlines Core `Index` instance to use to create the Outlines
            Core `Guide` instances that will be used to bias the logits
        tensor_library_name: str
            The tensor library name to use for the logits processor.

        """
        self.index = index
        self.tensor_library_name = tensor_library_name
        self.is_first_token = True
        self._guide_manager = GuideStateManager(index)
        self._baseline_length: Optional[int] = None
        super().__init__(tensor_library_name)

    def reset(self) -> None:
        """Reset the logits processor."""
        self.is_first_token = True
        self._guide_manager.reset()
        self._baseline_length = None

    def _setup(self, batch_size: int, vocab_size: int) -> None:
        """Set the guides, bitmasks and some functions used in the
        `process_logits` method.

        This method is called when the first token is generated instead of
        at initialization because we need to know the batch size and the device
        of the logits.

        Parameters
        ----------
        batch_size: int
            The batch size.
        vocab_size: int
            The vocabulary size.

        """
        if self.tensor_library_name == "torch":
            from outlines_core.kernels.torch import allocate_token_bitmask

            self.allocate_token_bitmask = allocate_token_bitmask
            self.bias_logits = self._bias_logits_torch

        elif self.tensor_library_name == "numpy":
            from outlines_core.kernels.numpy import allocate_token_bitmask

            self.allocate_token_bitmask = allocate_token_bitmask
            self.bias_logits = self._bias_logits_numpy

        elif self.tensor_library_name == "mlx":  # pragma: no cover
            from outlines_core.kernels.mlx import allocate_token_bitmask

            self.allocate_token_bitmask = allocate_token_bitmask
            self.bias_logits = self._bias_logits_mlx

        else:  # pragma: no cover
            raise ValueError(f"Unsupported tensor library: {self.tensor_library_name}")

        self._guide_manager = GuideStateManager(self.index)
        self._baseline_length = None
        self._bitmasks = [
            self.allocate_token_bitmask(vocab_size) for _ in range(batch_size)
        ]

    def _bias_logits_mlx(  # pragma: no cover
        self, batch_size: int, logits: TensorType
    ) -> TensorType:
        """Bias the logits for MLX tensors."""
        from outlines_core.kernels.mlx import (
            apply_token_bitmask,
            fill_next_token_bitmask,
        )

        biased_logits_array = []
        for i in range(batch_size):
            fill_next_token_bitmask(self._guide_manager.guides[i], self._bitmasks[i])
            biased_logits = apply_token_bitmask(
                self.tensor_adapter.unsqueeze(logits[i]), # type: ignore
                self._bitmasks[i],  # type: ignore
            )
            biased_logits_array.append(biased_logits)

        return self.tensor_adapter.concatenate(biased_logits_array)

    def _bias_logits_torch(self, batch_size: int, logits: TensorType) -> TensorType:
        """Bias the logits for Torch tensors."""
        from outlines_core.kernels.torch import (
            apply_token_bitmask_inplace,
            fill_next_token_bitmask,
        )

        for i in range(batch_size):
            fill_next_token_bitmask(self._guide_manager.guides[i], self._bitmasks[i])
            self._bitmasks[i] = self.tensor_adapter.to_device(
                self._bitmasks[i], self.tensor_adapter.get_device(logits)
            )
            apply_token_bitmask_inplace(
                self.tensor_adapter.unsqueeze(logits[i]),  # type: ignore
                self._bitmasks[i],
            )
            self._bitmasks[i] = self.tensor_adapter.to_device(self._bitmasks[i], "cpu")

        return logits

    def _bias_logits_numpy(self, batch_size: int, logits: TensorType) -> TensorType:
        """Bias the logits for Numpy tensors."""
        from outlines_core.kernels.numpy import (
            apply_token_bitmask_inplace,
            fill_next_token_bitmask,
        )

        for i in range(batch_size):
            fill_next_token_bitmask(self._guide_manager.guides[i], self._bitmasks[i])
            apply_token_bitmask_inplace(
                self.tensor_adapter.unsqueeze(logits[i]),  # type: ignore
                self._bitmasks[i],
            )

        return logits

    def process_logits(self, input_ids: TensorType, logits: TensorType) -> TensorType:
        """Use the guides to bias the logits.

        Parameters
        ----------
        input_ids
            The ids of the tokens of the existing sequences.
        logits
            The logits for the current generation step.

        Returns
        -------
        TensorType
            The biased logits.

        """
        batch_size = self.tensor_adapter.shape(input_ids)[0]
        vocab_size = self.tensor_adapter.shape(logits)[1]

        if self.is_first_token:
            self._setup(batch_size, vocab_size)
            self.is_first_token = False
        histories = [
            list(sequence)
            for sequence in self.tensor_adapter.to_list(input_ids)
        ]
        if self._baseline_length is None:
            self._baseline_length = len(histories[0])
        self._synchronize_bitmasks(batch_size, vocab_size)
        pending_tokens = self._guide_manager.synchronize(
            histories, self._baseline_length
        )
        for row_index, token_id in enumerate(pending_tokens):
            if token_id is not None:
                self._guide_manager.advance_row(row_index, token_id)

        return self.bias_logits(batch_size, logits)

    def _synchronize_bitmasks(self, batch_size: int, vocab_size: int) -> None:
        if len(self._bitmasks) > batch_size:
            self._bitmasks = self._bitmasks[:batch_size]
            return

        while len(self._bitmasks) < batch_size:
            self._bitmasks.append(self.allocate_token_bitmask(vocab_size))


class OutlinesCoreBackend(BaseBackend):
    """Backend for Outlines Core."""

    def __init__(self, model: SteerableModel):
        """
        Parameters
        ----------
        model
            The Outlines model of the user.

        """
        if isinstance(model, Transformers):
            tokenizer = model.tokenizer
            vocabulary = tokenizer.get_vocab()
            eos_token_id = tokenizer.eos_token_id
            eos_token = tokenizer.eos_token
            token_to_str = tokenizer.convert_token_to_string
        elif isinstance(model, LlamaCpp):
            tokenizer = model.tokenizer  # type: ignore
            vocabulary = tokenizer.vocabulary
            eos_token_id = tokenizer.eos_token_id
            eos_token = tokenizer.eos_token
            token_to_str = tokenizer.convert_token_to_string
        elif isinstance(model, MLXLM):  # pragma: no cover
            tokenizer = model.mlx_tokenizer  # type: ignore
            vocabulary = tokenizer.get_vocab()
            eos_token_id = tokenizer.eos_token_id
            eos_token = tokenizer.eos_token
            token_to_str = lambda token: tokenizer.convert_tokens_to_string([token])  # type: ignore
        else:  # pragma: no cover
            raise ValueError(f"Unsupported model type: {type(model)}")

        self.eos_token_id = eos_token_id
        self.vocabulary = self.create_outlines_core_vocabulary(
            vocabulary, eos_token_id, eos_token, token_to_str
        )
        self.tensor_library_name = model.tensor_library_name

    def get_json_schema_logits_processor(
        self, json_schema: str, whitespace_pattern: str | None = None
    ):
        """Create a logits processor from a JSON schema.

        Parameters
        ----------
        json_schema: str
            The JSON schema to create a logits processor from.
        whitespace_pattern: str | None
            The pattern to use to control the whitespace allowed between JSON
            tokens. `None` uses the outlines_core default.

        Returns
        -------
        LogitsProcessor
            The logits processor to use to constrain the generation.

        """
        regex = build_regex_from_schema(json_schema, whitespace_pattern)
        return self.get_regex_logits_processor(regex)

    def get_regex_logits_processor(self, regex: str):
        """Create a logits processor from a regex.

        Parameters
        ----------
        regex: str
            The regex to create a logits processor from.

        Returns
        -------
        LogitsProcessor
            The logits processor to use to constrain the generation.

        """
        index = Index(regex, self.vocabulary)
        return OutlinesCoreLogitsProcessor(index, self.tensor_library_name)

    def get_cfg_logits_processor(self, grammar):
        raise NotImplementedError(
            "Outlines Core does not support context-free grammar."
        )

    @staticmethod
    def create_outlines_core_vocabulary(
        vocab: Dict[str, int],
        eos_token_id: int,
        eos_token: str,
        token_to_str: Callable[[str], str],
    ) -> Vocabulary:
        """Create an Outlines Core Vocabulary instance.

        Parameters
        ----------
        vocab: Dict[str, int]
            The vocabulary to create an Outlines Core vocabulary from.
        eos_token_id: int
            The EOS token ID.
        eos_token: str
            The EOS token.
        token_to_str: Callable[[str], str]
            The function to convert a token to a string.

        Returns
        -------
        Vocabulary
            The Outlines Core Vocabulary instance.

        """
        formatted_vocab: Dict[str, List[int]] = {}
        for token, token_id in vocab.items():
            # This step is necessary to transform special tokens into their
            # string representation, in particular for spacing. We need those
            # string representations as outlines core first builds an FSM from
            # the regex provided that only contains regular strings.
            token_as_str = token_to_str(token)
            formatted_vocab.setdefault(token_as_str, []).append(token_id)
        eos_token_as_str = token_to_str(eos_token)
        formatted_vocab.pop(eos_token_as_str, None)
        return Vocabulary(eos_token_id, formatted_vocab)

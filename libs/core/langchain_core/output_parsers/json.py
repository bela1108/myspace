"""Parser for JSON output."""

from __future__ import annotations

import json
from json import JSONDecodeError
from typing import TYPE_CHECKING, Annotated, Any, TypeVar

import jsonpatch  # type: ignore[import-untyped]
import pydantic
from pydantic import SkipValidation
from pydantic.v1 import BaseModel
from typing_extensions import override

from langchain_core.exceptions import OutputParserException
from langchain_core.messages import BaseMessage, BaseMessageChunk
from langchain_core.output_parsers._refusal import raise_if_refused
from langchain_core.output_parsers.format_instructions import JSON_FORMAT_INSTRUCTIONS
from langchain_core.output_parsers.transform import BaseCumulativeTransformOutputParser
from langchain_core.outputs import ChatGeneration, ChatGenerationChunk, Generation
from langchain_core.utils.json import (
    parse_and_check_json_markdown,
    parse_json_markdown,
    parse_partial_json,
)
from langchain_core.utils.json_stream import (
    JsonStreamPatchEvent,
    JsonStreamPatchParser,
    stream_json_patches,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Iterator

# Union type needs to be last assignment to PydanticBaseModel to make mypy happy.
PydanticBaseModel = BaseModel | pydantic.BaseModel

TBaseModel = TypeVar("TBaseModel", bound=PydanticBaseModel)


class JsonOutputParser(BaseCumulativeTransformOutputParser[Any]):
    """Parse the output of an LLM call to a JSON object.

    Probably the most reliable output parser for getting structured data that does *not*
    use function calling.

    When used in streaming mode, it will yield partial JSON objects containing all the
    keys that have been returned so far.

    In streaming, if `diff` is set to `True`, yields `JSONPatch` operations describing
    the difference between the previous and the current object. Numbers are committed
    once a delimiter seals them, so a partial value such as `1` is not published
    before it can no longer become `1e-7`.
    """

    pydantic_object: Annotated[type[TBaseModel] | None, SkipValidation()] = None  # type: ignore[valid-type]
    """The Pydantic object to use for validation.

    If `None`, no validation is performed.
    """

    @override
    def _diff(self, prev: Any | None, next: Any) -> Any:
        return jsonpatch.make_patch(prev, next).patch

    def _can_stream_incrementally(self) -> bool:
        """Whether this parser can use the single-pass diff implementation."""
        return self.diff and type(self) is JsonOutputParser

    @staticmethod
    def _chunk_text(chunk: str | BaseMessage) -> str:
        """Extract the text delta from a streamed chunk."""
        if isinstance(chunk, BaseMessageChunk):
            return ChatGenerationChunk(message=chunk).text
        if isinstance(chunk, BaseMessage):
            message = BaseMessageChunk(**chunk.model_dump())
            return ChatGenerationChunk(message=message).text
        return chunk

    @override
    def _transform(self, input: Iterator[str | BaseMessage]) -> Iterator[Any]:
        if not self._can_stream_incrementally():
            yield from super()._transform(input)
            return
        parser = JsonStreamPatchParser()
        for chunk in input:
            text = self._chunk_text(chunk)
            if text:
                patches = parser.feed(text)
                if patches:
                    yield patches
        patches = parser.finish()
        if patches:
            yield patches

    @override
    async def _atransform(
        self, input: AsyncIterator[str | BaseMessage]
    ) -> AsyncIterator[Any]:
        if not self._can_stream_incrementally():
            async for item in super()._atransform(input):
                yield item
            return
        parser = JsonStreamPatchParser()
        async for chunk in input:
            text = self._chunk_text(chunk)
            if text:
                patches = parser.feed(text)
                if patches:
                    yield patches
        patches = parser.finish()
        if patches:
            yield patches

    @staticmethod
    def _get_schema(pydantic_object: type[TBaseModel]) -> dict[str, Any]:
        if issubclass(pydantic_object, pydantic.BaseModel):
            return pydantic_object.model_json_schema()
        return pydantic_object.schema()

    @override
    def parse_result(self, result: list[Generation], *, partial: bool = False) -> Any:
        """Parse the result of an LLM call to a JSON object.

        Args:
            result: The result of the LLM call.
            partial: Whether to parse partial JSON objects.

                If `True`, the output will be a JSON object containing all the keys that
                have been returned so far.

                If `False`, the output will be the full JSON object.

        Returns:
            The parsed JSON object.

        Raises:
            ModelRefusalError: If the model refused to answer.
            OutputParserException: If the output is not valid JSON.
        """
        if isinstance(result[0], ChatGeneration):
            raise_if_refused(result[0].message)
        text = result[0].text
        text = text.strip()
        if partial:
            try:
                return parse_json_markdown(text)
            except JSONDecodeError:
                return None
        else:
            try:
                return parse_json_markdown(text)
            except JSONDecodeError as e:
                msg = f"Invalid json output: {text}"
                raise OutputParserException(msg, llm_output=text) from e

    def parse(self, text: str) -> Any:
        """Parse the output of an LLM call to a JSON object.

        Args:
            text: The output of the LLM call.

        Returns:
            The parsed JSON object.
        """
        return self.parse_result([Generation(text=text)])

    def get_format_instructions(self) -> str:
        """Return the format instructions for the JSON output.

        Returns:
            The format instructions for the JSON output.
        """
        if self.pydantic_object is None:
            return "Return a JSON object."
        # Copy schema to avoid altering original Pydantic schema.
        schema = dict(self._get_schema(self.pydantic_object).items())

        # Remove extraneous fields.
        reduced_schema = schema
        if "title" in reduced_schema:
            del reduced_schema["title"]
        if "type" in reduced_schema:
            del reduced_schema["type"]
        # Ensure json in context is well-formed with double quotes.
        schema_str = json.dumps(reduced_schema, ensure_ascii=False)
        return JSON_FORMAT_INSTRUCTIONS.format(schema=schema_str)

    @property
    def _type(self) -> str:
        return "simple_json_output_parser"


# For backwards compatibility
SimpleJsonOutputParser = JsonOutputParser


__all__ = [
    "JsonOutputParser",
    "JsonStreamPatchEvent",
    "JsonStreamPatchParser",
    "SimpleJsonOutputParser",  # For backwards compatibility
    "parse_and_check_json_markdown",  # For backwards compatibility
    "parse_partial_json",  # For backwards compatibility
    "stream_json_patches",
]

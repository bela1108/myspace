from __future__ import annotations

import inspect
import re
from collections import defaultdict
from typing import Callable, Literal, Union

import pydantic

from ollama._types import Tool


def _parse_docstring(doc_string: Union[str, None]) -> dict[str, str]:
  parsed_docstring = defaultdict(str)
  if not doc_string:
    return parsed_docstring

  key = str(hash(doc_string))
  for line in doc_string.splitlines():
    lowered_line = line.lower().strip()
    if lowered_line.startswith('args:'):
      key = 'args'
    elif lowered_line.startswith(('returns:', 'yields:', 'raises:')):
      key = '_'

    else:
      # maybe change to a list and join later
      parsed_docstring[key] += f'{line.strip()}\n'

  last_key = None
  for line in parsed_docstring['args'].splitlines():
    line = line.strip()
    if ':' in line:
      # Split the line on either:
      # 1. A parenthetical expression like (integer) - captured in group 1
      # 2. A colon :
      # Followed by optional whitespace. Only split on first occurrence.
      parts = re.split(r'(?:\(([^)]*)\)|:)\s*', line, maxsplit=1)

      arg_name = parts[0].strip()
      last_key = arg_name

      # Get the description - will be in parts[1] if parenthetical or parts[-1] if after colon
      arg_description = parts[-1].strip()
      if len(parts) > 2 and parts[1]:  # Has parenthetical content
        arg_description = parts[-1].split(':', 1)[-1].strip()

      parsed_docstring[last_key] = arg_description

    elif last_key and line:
      parsed_docstring[last_key] += ' ' + line

  return parsed_docstring


def convert_function_to_tool(func: Callable) -> Tool:
  doc_string_hash = str(hash(inspect.getdoc(func)))
  parsed_docstring = _parse_docstring(inspect.getdoc(func))
  schema = type(
    func.__name__,
    (pydantic.BaseModel,),
    {
      '__annotations__': {k: v.annotation if v.annotation != inspect._empty else str for k, v in inspect.signature(func).parameters.items()},
      '__signature__': inspect.signature(func),
      '__doc__': parsed_docstring[doc_string_hash],
    },
  ).model_json_schema()

  for k, v in schema.get('properties', {}).items():
    # If type is missing, the default is string
    types = {t.get('type', 'string') for t in v.get('anyOf')} if 'anyOf' in v else {v.get('type', 'string')}
    if 'null' in types:
      schema['required'].remove(k)
      types.discard('null')

    schema['properties'][k] = {
      'description': parsed_docstring[k],
      'type': ', '.join(types),
    }

  tool = Tool(
    type='function',
    function=Tool.Function(
      name=func.__name__,
      description=schema.get('description', ''),
      parameters=Tool.Function.Parameters(**schema),
    ),
  )

  return Tool.model_validate(tool)


class ThinkTagParser:
  """
  Incrementally separates '<think>...</think>' reasoning leaked into a
  content stream by older thinking models from the actual content.

  Fragments are fed with 'feed()' which returns the newly decidable
  '(content, thinking)' pair. Feeding the same reply in any fragmentation
  yields the same concatenated content and thinking.

  Only the first '<think>...</think>' pair is treated as a think block;
  any later mention of the tags (for example inside backtick-quoted text)
  is preserved as content verbatim. Text is emitted as soon as it can no
  longer be part of a tag, so at most 'len(ThinkTagParser.OPEN_TAG) - 1'
  characters are ever withheld.

  >>> parser = ThinkTagParser()
  >>> parser.feed('a<thi')
  ('a', '')
  >>> parser.feed('nk>secret</think>')
  ('', 'secret')
  >>> parser.feed('done')
  ('done', '')
  >>> parser.close()
  ('', '')
  """

  OPEN_TAG = '<think>'
  CLOSE_TAG = '</think>'

  # Upper bound for the not-yet-decidable buffer; a partial tag is the only
  # text ever withheld, and the longest tag is CLOSE_TAG.
  MAX_PENDING = 32

  def __init__(self) -> None:
    self._state: Literal['content', 'thinking', 'done'] = 'content'
    self._pending = ''

  @property
  def pending(self) -> str:
    """Buffered text that could still become part of a tag."""
    return self._pending

  def feed(self, text: str) -> tuple[str, str]:
    """
    Feeds a fragment of the reply and returns the newly decidable
    '(content, thinking)' pair.
    """
    self._pending += text
    content: list[str] = []
    thinking: list[str] = []

    while self._pending:
      if self._state == 'done':
        content.append(self._pending)
        self._pending = ''
        break

      tag = self.OPEN_TAG if self._state == 'content' else self.CLOSE_TAG
      out = content if self._state == 'content' else thinking

      index = self._pending.find('<')
      if index < 0:
        out.append(self._pending)
        self._pending = ''
      elif index > 0:
        out.append(self._pending[:index])
        self._pending = self._pending[index:]
      elif self._pending.startswith(tag):
        self._state = 'thinking' if self._state == 'content' else 'done'
        self._pending = self._pending[len(tag) :]
      elif len(self._pending) < len(tag) and tag.startswith(self._pending):
        # Could still become a tag; wait for more input.
        break
      else:
        out.append('<')
        self._pending = self._pending[1:]

    return ''.join(content), ''.join(thinking)

  def close(self) -> tuple[str, str]:
    """
    Flushes whatever is still buffered at the end of the stream and returns
    it as a '(content, thinking)' pair. A partial tag is emitted verbatim.
    """
    content, thinking = '', ''
    if self._pending:
      if self._state == 'thinking':
        thinking = self._pending
      else:
        content = self._pending
      self._pending = ''
    return content, thinking

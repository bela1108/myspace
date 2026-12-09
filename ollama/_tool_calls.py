from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from ollama._types import ResponseError


@dataclass(frozen=True)
class AssembledToolCall:
  order: int
  key: str
  call_id: Any
  index: Any
  name: str
  arguments: Dict[str, Any]

  def as_message_tool_call(self) -> Dict[str, Any]:
    return {'function': {'name': self.name, 'arguments': self.arguments}}


@dataclass(frozen=True)
class ToolCallAssemblyIssue:
  order: int
  key: str
  call_id: Any
  index: Any
  name: Optional[str]
  reason: str

  def describe(self) -> str:
    identifiers: List[str] = []
    if self.call_id is not None:
      identifiers.append(f'id={self.call_id!r}')
    if self.index is not None:
      identifiers.append(f'index={self.index!r}')
    if self.name:
      identifiers.append(f'function={self.name!r}')
    if not identifiers:
      identifiers.append(f'position={self.order + 1}')
    return f'tool call #{self.order + 1} ({"; ".join(identifiers)}): {self.reason}'


class ToolCallAssemblyError(ResponseError):
  def __init__(self, issues: Sequence[ToolCallAssemblyIssue]) -> None:
    self.issues = list(issues)
    details = ' | '.join(issue.describe() for issue in self.issues)
    super().__init__(f'Could not assemble streaming tool arguments: {details}')


@dataclass
class _CallState:
  order: int
  key: str
  call_id: Any = None
  index: Any = None
  name: Optional[str] = None
  argument_text: str = ''
  arguments: Optional[Dict[str, Any]] = None
  completed: bool = False
  failed_reason: Optional[str] = None

  def issue(self, reason: str) -> ToolCallAssemblyIssue:
    return ToolCallAssemblyIssue(
      order=self.order,
      key=self.key,
      call_id=self.call_id,
      index=self.index,
      name=self.name,
      reason=reason,
    )


class ToolCallStreamMerger:
  """Merge fragmented tool argument strings while preserving call identity."""

  def __init__(self) -> None:
    self._states: Dict[str, _CallState] = {}
    self._order: List[str] = []
    self._issues: List[ToolCallAssemblyIssue] = []

  @property
  def issues(self) -> Tuple[ToolCallAssemblyIssue, ...]:
    return tuple(self._issues)

  def accept_tool_call(
    self,
    raw_call: Mapping[str, Any],
    position: int = 0,
  ) -> List[AssembledToolCall]:
    function = raw_call.get('function')
    function = function if isinstance(function, Mapping) else {}

    call_id = raw_call.get('id', function.get('id'))
    index = raw_call.get('index', function.get('index'))
    name = function.get('name')
    key = self._identity_key(call_id, index, position)

    state = self._states.get(key)
    if state is None:
      state = _CallState(
        order=len(self._order),
        key=key,
        call_id=call_id,
        index=index,
        name=name if isinstance(name, str) else None,
      )
      self._states[key] = state
      self._order.append(key)
    else:
      if state.call_id is None and call_id is not None:
        state.call_id = call_id
      if state.index is None and index is not None:
        state.index = index
      if state.name is None and isinstance(name, str):
        state.name = name

    if state.completed:
      return []

    arguments = function.get('arguments')
    if isinstance(arguments, Mapping):
      state.arguments = dict(arguments)
      state.completed = True
      return [self._assembled(state)]

    if arguments is None:
      return []

    if not isinstance(arguments, str):
      reason = f'arguments has unsupported type {type(arguments).__name__}; expected a JSON object string or object'
      state.failed_reason = reason
      state.completed = True
      self._issues.append(state.issue(reason))
      return []

    state.argument_text += arguments
    try:
      parsed_arguments = json.loads(state.argument_text)
    except json.JSONDecodeError:
      return []

    if not isinstance(parsed_arguments, Mapping):
      reason = f'assembled arguments are {type(parsed_arguments).__name__}, not a JSON object'
      state.failed_reason = reason
      state.completed = True
      self._issues.append(state.issue(reason))
      return []

    state.arguments = dict(parsed_arguments)
    state.completed = True
    return [self._assembled(state)]

  def finish(self) -> Tuple[ToolCallAssemblyIssue, ...]:
    for key in self._order:
      state = self._states[key]
      if state.completed:
        continue

      if state.argument_text:
        try:
          json.loads(state.argument_text)
        except json.JSONDecodeError as exc:
          reason = f'incomplete or invalid JSON arguments: {exc.msg} at character {exc.pos}'
        else:
          reason = 'assembled arguments are not a JSON object'
      else:
        reason = 'tool call ended without complete arguments'

      issue = state.issue(reason)
      state.failed_reason = reason
      state.completed = True
      self._issues.append(issue)

    return self.issues

  @staticmethod
  def _identity_key(call_id: Any, index: Any, position: int) -> str:
    if call_id is not None and str(call_id) != '':
      return f'id:{call_id}'
    if index is not None and str(index) != '':
      return f'index:{index}'
    return f'position:{position}'

  @staticmethod
  def _assembled(state: _CallState) -> AssembledToolCall:
    return AssembledToolCall(
      order=state.order,
      key=state.key,
      call_id=state.call_id,
      index=state.index,
      name=state.name or '',
      arguments=state.arguments or {},
    )


def chat_response_parts(
  part: Mapping[str, Any],
  merger: ToolCallStreamMerger,
  response_cls: type,
) -> Iterator[Any]:
  message = part.get('message')
  tool_calls = message.get('tool_calls') if isinstance(message, Mapping) else None

  if not isinstance(message, Mapping) or not isinstance(tool_calls, Sequence) or isinstance(tool_calls, (str, bytes)) or not any(_has_string_arguments(call) for call in tool_calls):
    yield response_cls(**part)
    return

  if _has_visible_message_content(message):
    plain_message = {key: value for key, value in message.items() if key != 'tool_calls'}
    yield response_cls(**{**part, 'message': plain_message})

  for position, raw_call in enumerate(tool_calls):
    if not isinstance(raw_call, Mapping):
      yield response_cls(**part)
      return

    for assembled in merger.accept_tool_call(raw_call, position):
      tool_message = {
        'role': message.get('role') or 'assistant',
        'tool_calls': [assembled.as_message_tool_call()],
      }
      yield response_cls(**{**part, 'message': tool_message})


def _has_string_arguments(raw_call: Any) -> bool:
  function = raw_call.get('function') if isinstance(raw_call, Mapping) else None
  return isinstance(function, Mapping) and isinstance(function.get('arguments'), str)


def _has_visible_message_content(message: Mapping[str, Any]) -> bool:
  return any(message.get(key) not in (None, '', [], {}) for key in ('content', 'thinking', 'images', 'tool_name'))

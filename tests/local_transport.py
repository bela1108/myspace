# Copyright 2026 The vt-py authors. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""In-process transport doubles used by the report tests.

No real HTTP server (and therefore no TCP socket) is needed: a fake session is
injected into ``vt.Client`` and answers from an in-memory route table. A
second double drives an iterator directly, letting the tests exercise partial
failures while iterating without any network access.
"""

import json as json_module
import typing

import vt


class FakeResponse:
  """Mimics the aiohttp response surface used by ``vt.ClientResponse``."""

  def __init__(self, payload: typing.Any, status: int = 200):
    self._payload = payload
    self.status = status
    self.headers = {}
    self.content_type = "application/json"

  async def json(self) -> typing.Any:
    return self._payload

  async def text(self) -> str:
    return json_module.dumps(self._payload)


class FakeSession:
  """Session double serving registered JSON responses keyed by full URL."""

  def __init__(
      self,
      routes: typing.Dict[str, typing.Any],
      host: str = "http://local.test",
  ):
    self._routes = routes
    self._host = host
    self.requests: typing.List[typing.Tuple[str, str]] = []

  async def get(
      self,
      url: str,
      params: typing.Optional[typing.Dict] = None,
      proxy: typing.Optional[str] = None,
  ) -> FakeResponse:
    del params, proxy  # Unused by the double.
    self.requests.append(("GET", url))
    if url not in self._routes:
      return FakeResponse(
          {"error": {"code": "NotFoundError", "message": "no route"}},
          status=404,
      )
    return FakeResponse(self._routes[url])

  async def close(self) -> None:
    return None


class LocalTransportClient(vt.Client):
  """Client whose session is an in-memory :class:`FakeSession`.

  Construction skips the real ``aiohttp`` connector entirely, so no event
  loop or network permission is required.
  """

  def __init__(self, routes: typing.Dict[str, typing.Any]):
    self._host = "http://local.test"
    self._apikey = "dummy_api_key"
    self._agent = "local-transport-test"
    self._session = FakeSession(routes, host=self._host)
    self._trust_env = False
    self._timeout = 0
    self._proxy = None
    self._user_headers = None
    self._verify_ssl = False
    self._connector = None

  @property
  def fake_session(self) -> FakeSession:
    return self._session


class CollectionTransport:
  """Feeds prebuilt batches straight into :class:`vt.Iterator`.

  The iterator only depends on ``get_json_async``; implementing that single
  coroutine is enough to drive full sync/async iteration locally.
  """

  def __init__(self, batches: typing.List[typing.Dict]):
    self._batches = list(batches)
    self.calls = 0

  async def get_json_async(
      self,
      path: str,
      *path_args: typing.Any,
      params: typing.Optional[typing.Dict] = None,
  ) -> typing.Dict:
    del path, path_args, params  # Unused by the double.
    response = self._batches[min(self.calls, len(self._batches) - 1)]
    self.calls += 1
    return response

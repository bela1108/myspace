# This file is part of CycloneDX Python Library
#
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
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Canonical JSON and hashing primitives for witnesses."""

from hashlib import sha256
from hmac import new as hmac_new
from json import dumps as json_dumps
from typing import Any


def canonical_json(data: Any) -> str:
    return json_dumps(data, ensure_ascii=False, separators=(',', ':'), sort_keys=True)


def digest(data: Any) -> str:
    return f'sha256:{sha256(canonical_json(data).encode("utf-8")).hexdigest()}'


def keyed_digest(secret: bytes, domain: str, data: Any) -> str:
    message = f'{domain}\x00{canonical_json(data)}'.encode('utf-8')
    return f'hmac-sha256:{hmac_new(secret, message, sha256).hexdigest()}'

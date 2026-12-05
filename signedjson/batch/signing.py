# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C.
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

"""Adapter that signs documents with the effective signers of a policy.

The signing itself reuses :func:`signedjson.sign.sign_json`.  A batch caller
supplies a key resolver mapping signer names to :class:`SigningKey` objects,
keeping key storage separate from policy and ticket logic.
"""

import copy
from typing import Any, Callable, Dict, Sequence

from signedjson.batch.policy import SigningPolicy
from signedjson.batch.ticket import ReviewTicket
from signedjson.sign import sign_json

KeyResolver = Callable[[str], Any]


class DocumentSigner(object):
    """Sign a fresh copy of a document for every currently eligible signer.

    Args:
        resolve_key: Callable returning a :class:`SigningKey` for a signer
            name.  Raising is propagated to the processor so the ticket is
            recorded as a retriable batch failure rather than a rejection.
    """

    def __init__(self, resolve_key):
        # type: (KeyResolver) -> None
        self._resolve_key = resolve_key

    def sign_document(self, ticket, document, policy, effective_signers, batch_id):
        # type: (ReviewTicket, Dict[str, Any], SigningPolicy, Sequence[str], object)
        #      -> Dict[str, Any]
        if not effective_signers:
            raise ValueError(
                "No effective signer remains for ticket %r under policy %r"
                % (ticket.ticket_id, policy.version)
            )
        signed_document = copy.deepcopy(document)
        for signer in effective_signers:
            signing_key = self._resolve_key(signer)
            sign_json(signed_document, signer, signing_key)
        signed_document.setdefault("unsigned", {})[
            "signing_policy"
        ] = {
            "version": policy.version,
            "fingerprint": policy.fingerprint,
        }
        signed_document["unsigned"]["batch_id"] = batch_id
        signed_document["unsigned"]["source_ticket"] = ticket.ticket_id
        signed_document["unsigned"][
            "representation_digest"
        ] = ticket.representation_digest
        return signed_document

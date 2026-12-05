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

"""Nightly batch processing of signed JSON documents.

The :mod:`signedjson.batch` package binds pre-review tickets to an immutable,
verifiable signing policy version and to the canonical representation of the
document that was reviewed.  It distinguishes two kinds of post-review change
to the signer list:

* publishing a new policy version only affects *future* batches, while
  tickets already reviewed keep their bound policy snapshot; and
* revoking a signer's eligibility takes effect *immediately*, overriding
  every previously bound policy snapshot so that a reviewed sensitive
  document can never be published.
"""

from signedjson.batch.policy import (
    POLICY_VERSION_1,
    SigningPolicy,
    SigningPolicyError,
    policy_fingerprint,
)
from signedjson.batch.migration import (
    LEGACY_SCHEMA_VERSION,
    MigrationError,
    SCHEMA_VERSION,
    migrate_legacy_records,
)
from signedjson.batch.processor import (
    BatchProcessingError,
    BatchResult,
    NightlyBatchProcessor,
    TicketStore,
)
from signedjson.batch.registry import PolicyRegistry, RevocationRecord
from signedjson.batch.signing import DocumentSigner
from signedjson.batch.ticket import (
    APPROVED,
    PENDING,
    PUBLISHED,
    REJECTED,
    REVOKED,
    RejectionReason,
    ReviewTicket,
    ReviewTicketError,
    canonical_representation,
    representation_hash,
)

__all__ = [
    "APPROVED",
    "BatchProcessingError",
    "BatchResult",
    "LEGACY_SCHEMA_VERSION",
    "NightlyBatchProcessor",
    "PENDING",
    "POLICY_VERSION_1",
    "PolicyRegistry",
    "PUBLISHED",
    "REJECTED",
    "REVOKED",
    "RejectionReason",
    "ReviewTicket",
    "ReviewTicketError",
    "RevocationRecord",
    "SCHEMA_VERSION",
    "SigningPolicy",
    "SigningPolicyError",
    "TicketStore",
    "DocumentSigner",
    "MigrationError",
    "canonical_representation",
    "migrate_legacy_records",
    "policy_fingerprint",
    "representation_hash",
]

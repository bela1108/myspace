# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient.audience import (
    AudienceApproval,
    AudienceApprover,
    AudienceDecision,
    AudienceEvidence,
    AudienceRequest,
    MetadataEvidence,
    TrustedMetadataEvidence,
)
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [
    "AudienceApproval",
    "AudienceApprover",
    "AudienceDecision",
    "AudienceEvidence",
    "AudienceRequest",
    "FetcherInterface",
    "MetadataEvidence",
    "TargetFile",
    "TrustedMetadataEvidence",
    "Updater",
    "UpdaterConfig",
    "Urllib3Fetcher",
]

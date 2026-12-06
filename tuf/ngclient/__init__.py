# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.forensics import (
    EvidenceBundle,
    MetadataArchive,
    PathCandidate,
    PathLineage,
    ReconstructionReport,
    TargetArtifact,
    load_bundle_directory,
    reconstruct_bundle,
)
from tuf.ngclient.updater import Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [  # noqa: PLE0604
    EvidenceBundle.__name__,
    MetadataArchive.__name__,
    PathCandidate.__name__,
    PathLineage.__name__,
    ReconstructionReport.__name__,
    TargetArtifact.__name__,
    FetcherInterface.__name__,
    Urllib3Fetcher.__name__,
    TargetFile.__name__,
    Updater.__name__,
    UpdaterConfig.__name__,
    load_bundle_directory.__name__,
    reconstruct_bundle.__name__,
]

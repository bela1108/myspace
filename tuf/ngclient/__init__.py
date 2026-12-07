# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.migration import (
    MigrationAudit,
    MigrationCredential,
    MigrationCredentialSet,
    MigrationStatus,
    ReleaseEvidence,
    TargetIdentity,
    compute_release_evidence,
    load_credentials,
    verify_migration_credential,
)
from tuf.ngclient.updater import TargetInfo, TargetInfoDetails, Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [  # noqa: PLE0604
    MigrationAudit.__name__,
    MigrationCredential.__name__,
    MigrationCredentialSet.__name__,
    MigrationStatus.__name__,
    ReleaseEvidence.__name__,
    TargetIdentity.__name__,
    TargetInfo.__name__,
    TargetInfoDetails.__name__,
    compute_release_evidence.__name__,
    FetcherInterface.__name__,
    Urllib3Fetcher.__name__,
    TargetFile.__name__,
    Updater.__name__,
    UpdaterConfig.__name__,
    load_credentials.__name__,
    verify_migration_credential.__name__,
]

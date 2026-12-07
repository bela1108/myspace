# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Compatibility import for delegation migration credentials.

The implementation lives in :mod:`tuf.ngclient.migration`; this module makes
the feature discoverable under its full descriptive name.
"""

from tuf.ngclient.migration import (  # noqa: F401
    MigrationAudit,
    MigrationCredential,
    MigrationCredentialError,
    MigrationCredentialSet,
    MigrationError,
    MigrationStatus,
    ReleaseEvidence,
    TargetIdentity,
    compute_release_evidence,
    load_credentials,
    verify_migration_credential,
)

#: Descriptive alias used by some integrations.
DelegationMigrationCredential = MigrationCredential
DelegationMigrationEvidence = ReleaseEvidence

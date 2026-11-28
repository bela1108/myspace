#!/usr/bin/env python
# vim: set et ai ts=4 sts=4 sw=4:
"""Regenerate the three-store trust migration fixtures.

The stores are intentionally tiny trust stores built from the certificates
already used by the PyJKS tests. The passwords and approvals are fixtures; do
not reuse them for a real migration.
"""

from __future__ import print_function

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "tests", "keystores", "migration")
PASSWORD = "fixture-password"

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import jks
from tests import expected


def fingerprint(cert):
    return hashlib.sha256(cert).hexdigest().lower()


def write_store(path, entries):
    certificates = [
        jks.TrustedCertEntry.new(alias, cert)
        for alias, cert in entries
    ]
    store = jks.KeyStore.new("jks", certificates)
    store.save(path, PASSWORD)


def main():
    certs = expected.RSA2048_3certs.certs
    if not os.path.isdir(OUT):
        os.makedirs(OUT)

    write_store(os.path.join(OUT, "g0.jks"), [("legacy-root", certs[0])])
    write_store(os.path.join(OUT, "g1.jks"), [
        ("legacy-root", certs[0]),
        ("client-root", certs[1]),
    ])
    write_store(os.path.join(OUT, "g2.jks"), [("future-root", certs[2])])

    manifest = {
        "ledger_version": 1,
        "name": "fixture-rollback-across-paused-release-queue",
        "fixture": True,
        "paused_after": "g1",
        "current": "g2",
        "approvals_file": "approvals.json",
        "generations": [
            {
                "id": "g0",
                "depends_on": None,
                "store": "g0.jks",
                "store_type": "jks",
                "store_password": PASSWORD,
            },
            {
                "id": "g1",
                "depends_on": "g0",
                "store": "g1.jks",
                "store_type": "jks",
                "store_password": PASSWORD,
            },
            {
                "id": "g2",
                "depends_on": "g1",
                "store": "g2.jks",
                "store_type": "jks",
                "store_password": PASSWORD,
            },
        ],
    }

    approvals = {
        "fixture": True,
        "approvals": [
            {
                "id": "legacy-root-still-needed",
                "status": "approved",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[0]),
                "generation": "g1",
                "alias": "legacy-root",
                "scope": "legacy-clients",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
            {
                "id": "client-root-still-needed",
                "status": "approved",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[1]),
                "generation": "g1",
                "alias": "client-root",
                "scope": "legacy-clients",
                "valid_from": "2026-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
            {
                "id": "future-root-pending",
                "status": "pending",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[2]),
                "generation": "g2",
                "alias": "future-root",
                "scope": "future-clients",
                "valid_until": "2030-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
            {
                "id": "future-root-expired",
                "status": "approved",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[2]),
                "generation": "g2",
                "alias": "future-root",
                "scope": "future-clients",
                "valid_until": "2025-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
            {
                "id": "future-root-revoked",
                "status": "revoked",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[2]),
                "generation": "g2",
                "alias": "future-root",
                "scope": "future-clients",
                "valid_until": "2030-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
            {
                "id": "legacy-root-expired-copy",
                "status": "approved",
                "fixture": True,
                "certificate_sha256": fingerprint(certs[0]),
                "generation": "g1",
                "alias": "legacy-root",
                "scope": "legacy-clients",
                "valid_until": "2025-01-01T00:00:00Z",
                "approved_by": "fixture-release-board",
            },
        ],
    }

    with open(os.path.join(OUT, "ledger.json"), "w") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
    with open(os.path.join(OUT, "approvals.json"), "w") as handle:
        json.dump(approvals, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print("wrote fixtures to %s" % OUT)
    for index, cert in enumerate(certs):
        print("  cert%d %s" % (index, fingerprint(cert)))


if __name__ == "__main__":
    main()

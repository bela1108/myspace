#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convenience entry point for the offline signed-JSON consistency audit.

Examples (from the repository root, using the project virtualenv):

    .venv/bin/python offline_audit.py demo --rebuild
    .venv/bin/python offline_audit.py audit-all --root audit_work --check-expectations
    .venv/bin/python offline_audit.py audit-pair copy_a.json copy_b.json \
        --entity evidence-issuer \
        --verify-key audit_work/keys/verify_key.ed25519-temp-test-066.b64 \
        --key-version temp-test-066 --materials-dir audit_work/cases/case_02_approval_changed/materials \
        --out-md pair_report.md --out-json pair_result.json

The implementation lives in the ``investigation_audit`` package.
"""

from investigation_audit.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())

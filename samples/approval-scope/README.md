# Approval-sharing scope review (sample)

This sample exercises the `in_toto.approval_scope` offline review added
for the dual-line approval-sharing scenario:

- One change (`CHG-20261202-42`) is built first on the `prerelease`
  line (`dist/myapp-1.4.0-rc1.tar.gz`) and then on the `release`
  line (`dist/myapp-1.4.0.tar.gz`).
- Both lines present the SAME signed approval `APR-2026-009` from
  `alice@example.com`. The approval scope covers the prerelease layout set
  `layout-prerelease-v1` and the prerelease source digest of
  `src/app.py`.
- The offline sharing policy permits only the unchanged `src/license.txt`
  fact to cross from `prerelease` to `release` (permit
  `SHR-LICENSE`).

## Flagship negative scenario

In `bundles/flagship-negative/bundle.json` the release line builds
`src/app.py` from a DIFFERENT source digest than the approval pins (the
release `sha256:bb...` versus the prerelease `sha256:aa...`). The
reviewer:

1. identifies the approver from the verified RSA signature
   (`alice@example.com`, keyid `2f685fa7546f1856b123223ab086b3def14c89d24eef18f49c32508c2f60e241`);
2. reports that the release layout `layout-release-v1` is not covered by
   the approval layout set (`LAYOUT_NOT_COVERED_BY_APPROVAL`);
3. treats `src/license.txt` on the release line as
   `shared_permitted` via `SHR-LICENSE`;
4. flags exactly one release package item without usable attestation:
   `dist/myapp-1.4.0.tar.gz::src/app.py`
   (`ITEM_WITHOUT_USABLE_ATTESTATION`, reason
   `same_name_different_digest`).

The CLI exits `1`. The generated human report is
`reports/flagship-negative-report.txt` and the machine report is
`reports/flagship-negative-report.json`.

## Positive control

`bundles/flagship-positive/bundle.json` uses one approval that explicitly
covers both layout sets and both `src/app.py` digests, and the policy
permits the shared license. The review is `pass`, every item is
`usable` and the CLI exits `0`
(`reports/flagship-positive-report.txt` and
`reports/flagship-positive-report.json`).

## Regenerate the fixtures and reports

    .venv/bin/python samples/approval-scope/generate_samples.py

## Run the CLI on a generated bundle

    .venv/bin/python -m in_toto.approval_scope --bundle samples/approval-scope/bundles/flagship-negative/bundle.json --key samples/approval-scope/bundles/flagship-negative/approver_public.pem

Add `--format json` for the JSON report, or `--output report.json`
to write the full report to a file. Without `--key` the approval
signature status is reported as `not_checked`; the scope and digest
checks still run.

The `approver_public.pem` files are copies of the in-toto test RSA
public key (`tests/pems/rsa_public.pem`); the sample bundle signatures
are produced by the matching test private key and are not real approvals.

## 验收要点

同一变更的预发布线与正式线复用同一批准时，复核输出会：

- 写明批准人（签名验证后的 `alice@example.com` 与 keyid）、批准覆盖的
  材料摘要与布局集合；
- 跨线只承认共享策略中显式许可的事实（本样例仅 `src/license.txt`，
  许可号 `SHR-LICENSE`）；
- 同名 `src/app.py` 在正式线使用不同源摘要时，明确指出正式包
  `dist/myapp-1.4.0.tar.gz` 中的项 `src/app.py` 缺少可用证明，
  报告码为 `ITEM_WITHOUT_USABLE_ATTESTATION`。

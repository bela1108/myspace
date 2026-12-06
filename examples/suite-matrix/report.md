# Suite Matrix Adjudication Report

- Matrix: `atlas-mesh`
- Generated at: 2026-12-06T17:46:01.387413+00:00
- Waiver: `WAIVER-ATLAS-2026-007`
- Gate: **FAIL** (approved: `atlas-mesh:accel`; blocked: `atlas-mesh:lite`)

Suite boundaries are preserved across directory dependencies, environment resolution and approval output. Vulnerability descriptions are merged across suites below; release eligibility stays per combination.

## Build Environments

| Suite | Builder | Implementation | Python | Platform | Status | Reasons |
| --- | --- | --- | --- | --- | --- | --- |
| `atlas-mesh:accel` | github-actions | cpython | 3.12.13 | linux-x86_64 | recognized |  |
| `atlas-mesh:lite` | atlas-build-cluster | atlas-py | unknown | atlas-node-7 | **unrecognized** | unknown Python implementation: 'atlas-py'; unparseable Python version: 'unknown'; unrecognized platform tag: 'atlas-node-7' |

## Per-Combination Adjudication

### `atlas-mesh:accel` — PASS - release eligible

- Label: GPU-accelerated data plane (extra accel)
- Extra combination: `accel`
- Boundary: `examples/suite-matrix/pyproject.toml` -> `examples/suite-matrix/environments/accel.toml` -> `examples/suite-matrix/waiver-accel.toml`
- Approval scope #0 from `WAIVER-ATLAS-2026-007`: covers ADV-ATLAS-2026-007, CVE-2026-51824; active=True

| Package | Independent use | Vulnerability | Disposition | Waiver |
| --- | --- | --- | --- | --- |
| `edge-mesh`@1.8.0 | gpu-dataplane (extra=accel) | `ADV-ATLAS-2026-007` | waived | WAIVER-ATLAS-2026-007 |

### `atlas-mesh:lite` — FAIL - blocked

- Label: CPU-only control plane (extra lite)
- Extra combination: `lite`
- Boundary: `examples/suite-matrix/pyproject.toml` -> `examples/suite-matrix/environments/lite.toml` -> `examples/suite-matrix/waiver-accel.toml (no scope targets this combination)`
- Approval scope: none targets this combination

| Package | Independent use | Vulnerability | Disposition | Waiver |
| --- | --- | --- | --- | --- |
| `edge-mesh`@1.8.0 | cpu-control-plane (extra=lite) | `ADV-ATLAS-2026-007` | open | - |

Blockers:
- atlas-mesh:lite: unrecognized build environment (unknown Python implementation: 'atlas-py'; unparseable Python version: 'unknown'; unrecognized platform tag: 'atlas-node-7'); the resolved environment cannot be verified
- atlas-mesh:lite: open vulnerability ADV-ATLAS-2026-007 in edge-mesh==1.8.0 is not covered by an active waiver scope

## Merged Vulnerability Summary

### `ADV-ATLAS-2026-007` (aliases: `CVE-2026-51824`)

Merged description: edge-mesh 1.8.0 的邻居通告握手帧解析存在越界读：畸形帧可导致进程崩溃，并可能泄露相邻内存。该物理包在 accel 组合中承担 GPU 数据面转发（gpu-dataplane），在 lite 组合中承担 CPU 控制面路由（cpu-control-plane），两条相互独立的调用路径都会触发同一条漏洞记录。
Fix versions: 1.9.0

Per-combination eligibility (not merged):
- `atlas-mesh:accel`: edge-mesh@1.8.0 role=gpu-dataplane extra=accel -> **waived** via `WAIVER-ATLAS-2026-007`
- `atlas-mesh:lite`: edge-mesh@1.8.0 role=cpu-control-plane extra=lite -> **open**
- Eligibility map `atlas-mesh:accel`: waived:WAIVER-ATLAS-2026-007
- Eligibility map `atlas-mesh:lite`: open

## Signed Waiver

- ID: `WAIVER-ATLAS-2026-007`
- Title: Risk acceptance for ADV-ATLAS-2026-007 in the accel (GPU) combination only
- Signer: R. Chen, Risk Acceptance Board
- Signed at: 2026-12-02T09:30:00+08:00
- Signature marker: sha256:7c1f9a2e0b4d4a6e8f1c3d5b7a9e0f2c4d6b8a1e3f5c7d9b0a2e4f6c8d1b3a5

## Gate Reasons

- atlas-mesh:lite: unrecognized build environment (unknown Python implementation: 'atlas-py'; unparseable Python version: 'unknown'; unrecognized platform tag: 'atlas-node-7'); the resolved environment cannot be verified
- atlas-mesh:lite: open vulnerability ADV-ATLAS-2026-007 in edge-mesh==1.8.0 is not covered by an active waiver scope

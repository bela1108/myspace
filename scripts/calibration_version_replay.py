#!/usr/bin/env python3
"""Offline acceptance replay for versioned calibration constants."""

from __future__ import annotations

import argparse
import gc
import json
import os
import sys
import time
from pathlib import Path
from statistics import median
from typing import Any

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPOSITORY_ROOT))

import numpy as np  # noqa: E402

import opt_einsum as oe  # noqa: E402

EQUATION = "ab,bc,cd->ad"
MIB = 1024 * 1024


def array_bytes(array: Any) -> int:
    nbytes = getattr(array, "nbytes", None)
    if nbytes is not None:
        return int(nbytes)
    element_size = getattr(array, "element_size", None)
    numel = getattr(array, "numel", None)
    if element_size is not None and numel is not None:
        return int(element_size() * numel())
    return 0


def to_numpy(result: Any) -> np.ndarray:
    if hasattr(result, "detach"):
        result = result.detach().cpu()
    return np.asarray(result)


def build_fixtures(dimension: int, request_count: int, switch_count: int, seed: int):
    rng = np.random.default_rng(seed)
    versions = []
    for revision in range(switch_count + 1):
        matrix_a = rng.normal(size=(dimension, dimension)) * (1.0 + 0.1 * revision)
        matrix_b = rng.normal(size=(dimension, dimension)) * (1.0 - 0.025 * revision)
        versions.append((f"v{revision}", matrix_a, matrix_b))
    inputs = [rng.normal(size=(dimension, dimension)) for _ in range(request_count)]
    return versions, inputs


def make_architecture_arrays(architecture, versions, inputs):
    if architecture == "numpy":
        return versions, inputs, "auto"
    if architecture == "object":
        object_versions = [
            (version_id, matrix_a.astype(object), matrix_b.astype(object))
            for version_id, matrix_a, matrix_b in versions
        ]
        return object_versions, [item.astype(object) for item in inputs], "object"
    if architecture == "torch":
        import torch

        torch_versions = [
            (version_id, torch.from_numpy(matrix_a), torch.from_numpy(matrix_b))
            for version_id, matrix_a, matrix_b in versions
        ]
        return torch_versions, [torch.from_numpy(item) for item in inputs], "torch"
    raise ValueError(f"Unknown tensor architecture: {architecture}")


def run_architecture(architecture, args):
    numpy_versions, numpy_inputs = build_fixtures(args.dimension, args.inputs, args.switches, args.seed)
    versions, inputs, backend = make_architecture_arrays(architecture, numpy_versions, numpy_inputs)

    initial_id, initial_a, initial_b = versions[0]
    expression = oe.contract_expression(
        EQUATION, initial_a, initial_b, (args.dimension, args.dimension), constants=[0, 1]
    )
    registry = expression.enable_constant_versions(initial_id)

    switch_points = [int((index + 1) * args.inputs / (args.switches + 1)) for index in range(args.switches)]
    switch_revision = {point: revision for revision, point in enumerate(switch_points, 1)}
    active_revision = 0
    max_error = 0.0
    max_switch_error = 0.0
    decisions = 0
    allowed_decisions = 0

    for request_index, request_input in enumerate(inputs):
        if request_index in switch_revision:
            active_revision = switch_revision[request_index]
            version_id, matrix_a, matrix_b = versions[active_revision]
            expression.register_constant_version(version_id, [matrix_a, matrix_b], activate=True)

            fresh = oe.contract_expression(
                EQUATION, matrix_a, matrix_b, (args.dimension, args.dimension), constants=[0, 1]
            )
            switched = to_numpy(expression(request_input, backend=backend))
            fresh_result = to_numpy(fresh(request_input, backend=backend))
            switch_error = float(np.max(np.abs(switched - fresh_result)))
            max_switch_error = max(max_switch_error, switch_error)
            if switch_error > args.tolerance:
                raise AssertionError(f"{architecture} switch {version_id} first request error: {switch_error}")

        result = to_numpy(expression(request_input, backend=backend))
        _, reference_a, reference_b = numpy_versions[active_revision]
        reference = reference_a @ reference_b @ numpy_inputs[request_index]
        error = float(np.max(np.abs(result - reference)))
        max_error = max(max_error, error)
        if error > args.tolerance:
            raise AssertionError(f"{architecture} request {request_index} error: {error}")

        score = float(np.linalg.norm(result))
        threshold = float(1000.0 + 10.0 * request_index)
        decisions += 1
        allowed_decisions += int(score <= threshold)
        if not np.isfinite(score):
            raise AssertionError(f"{architecture} non-finite score at {request_index}")

    return {
        "architecture": architecture,
        "requests": args.inputs,
        "switches": args.switches,
        "dimension": args.dimension,
        "max_reference_error": max_error,
        "max_switch_first_request_error": max_switch_error,
        "release_decisions": decisions,
        "release_allowed": allowed_decisions,
        "versions_seen": registry.version_ids(),
    }


def measure_hot_path(args):
    dimension = args.performance_dimension
    versions, inputs = build_fixtures(dimension, args.inputs, 0, args.seed + 1)
    _, matrix_a, matrix_b = versions[0]
    baseline = oe.contract_expression(EQUATION, matrix_a, matrix_b, (dimension, dimension), constants=[0, 1])
    versioned = oe.contract_expression(EQUATION, matrix_a, matrix_b, (dimension, dimension), constants=[0, 1])
    versioned.enable_constant_versions("v0")

    for request_input in inputs[: min(32, len(inputs))]:
        baseline(request_input)
        versioned(request_input)

    def median_time(expression):
        samples = []
        for _ in range(args.rounds):
            start = time.perf_counter()
            for request_input in inputs:
                expression(request_input)
            samples.append(time.perf_counter() - start)
        return median(samples)

    baseline_seconds = median_time(baseline)
    versioned_seconds = median_time(versioned)
    ratio = baseline_seconds / versioned_seconds
    if ratio < args.min_hot_ratio:
        raise AssertionError(f"Hot-path ratio {ratio:.3%} below {args.min_hot_ratio:.0%}")
    return {
        "dimension": dimension,
        "baseline_median_seconds": baseline_seconds,
        "versioned_median_seconds": versioned_seconds,
        "hot_path_ratio": ratio,
        "required_ratio": args.min_hot_ratio,
    }


def measure_rollback_memory(args):
    dimension = args.memory_dimension
    rng = np.random.default_rng(args.seed + 2)
    expression = oe.contract_expression(
        EQUATION,
        rng.normal(size=(dimension, dimension)),
        rng.normal(size=(dimension, dimension)),
        (dimension, dimension),
        constants=[0, 1],
    )
    registry = expression.enable_constant_versions("v0")
    request_input = rng.normal(size=(dimension, dimension))
    for revision in range(1, args.switches + 1):
        expression.register_constant_version(
            f"v{revision}",
            [rng.normal(size=(dimension, dimension)), rng.normal(size=(dimension, dimension))],
            activate=True,
        )
        expression(request_input)

    gc.collect()
    retained_bytes = sum(
        array_bytes(array) for version in registry._versions.values() for _, array in version.constants
    )
    for version_id in (registry.active_id, registry.previous_id):
        for prepared_ops in expression._version_preparations.get(version_id, {}).values():
            retained_bytes += sum(array_bytes(op) for op in prepared_ops[0] if op is not None)

    limit_bytes = int(args.memory_limit_mib * MIB)
    if retained_bytes >= limit_bytes:
        raise AssertionError(f"Rollback state uses {retained_bytes} bytes; limit is {limit_bytes}")
    return {"dimension": dimension, "retained_bytes": retained_bytes, "limit_bytes": limit_bytes}


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=int, default=256)
    parser.add_argument("--switches", type=int, default=8)
    parser.add_argument("--dimension", type=int, default=32)
    parser.add_argument("--performance-dimension", type=int, default=64)
    parser.add_argument("--memory-dimension", type=int, default=64)
    parser.add_argument("--rounds", type=int, default=7)
    parser.add_argument("--seed", type=int, default=20261209)
    parser.add_argument("--tolerance", type=float, default=1e-8)
    parser.add_argument("--min-hot-ratio", type=float, default=0.90)
    parser.add_argument("--memory-limit-mib", type=float, default=6.0)
    parser.add_argument("--architectures", default="numpy,torch,object")
    parser.add_argument("--report", type=Path, default=None)
    return parser.parse_args()


def main():
    args = parse_args()
    arguments = {key: (str(value) if isinstance(value, Path) else value) for key, value in vars(args).items()}
    report = {"arguments": arguments, "architectures": [], "skipped": []}
    for architecture in (name.strip() for name in args.architectures.split(",") if name.strip()):
        if architecture == "torch":
            try:
                import torch  # noqa: F401
            except ImportError:
                message = "SKIP torch architecture: torch is not installed"
                print(message)
                report["skipped"].append(message)
                continue
        summary = run_architecture(architecture, args)
        report["architectures"].append(summary)
        print(
            f"REPLAY_OK architecture={architecture} requests={summary['requests']} "
            f"switches={summary['switches']} max_error={summary['max_reference_error']:.3e} "
            f"max_switch_error={summary['max_switch_first_request_error']:.3e}"
        )

    hot_path = measure_hot_path(args)
    report["hot_path"] = hot_path
    print(
        f"HOT_PATH_OK ratio={hot_path['hot_path_ratio']:.4f} "
        f"baseline={hot_path['baseline_median_seconds']:.6f}s "
        f"versioned={hot_path['versioned_median_seconds']:.6f}s"
    )

    memory = measure_rollback_memory(args)
    report["rollback_memory"] = memory
    print(
        f"MEMORY_OK retained={memory['retained_bytes']} bytes "
        f"({memory['retained_bytes'] / MIB:.3f} MiB) limit={args.memory_limit_mib:.1f} MiB"
    )

    if args.report is not None:
        args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"REPORT_WRITTEN {args.report}")
    print("CALIBRATION_VERSION_REPLAY_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

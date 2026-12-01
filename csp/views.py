"""JSON interface for compiling and verifying staged CSP configurations.

These views are optional glue around csp.policy_compiler; include csp.urls
in a project URLconf to expose:

    POST /csp/compile/   compile one stage into an immutable snapshot
    POST /csp/verify/    compare a baseline stage with a candidate stage
"""

from __future__ import annotations

import json
from typing import Any

from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_POST

from csp.policy_compiler import MODES, PolicySnapshot, compile_policy, verify_policies


def _json_object(request: HttpRequest) -> dict[str, Any]:
    try:
        payload = json.loads(request.body.decode("utf-8") or "{}")
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"请求体不是合法 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("请求体必须是 JSON 对象")
    return payload


def _compile_section(section: dict[str, Any]) -> PolicySnapshot:
    mode = section.get("mode", "enforce")
    if mode not in MODES:
        raise ValueError(f"mode 必须是 {MODES!r} 之一，收到 {mode!r}")
    stage = section.get("stage")
    config = section.get("config")
    if config is None:
        config = section.get("directives")
    if config is None:
        config = section.get("policy")
    if config is None:
        raise ValueError("缺少配置：请提供 config（指令映射）、directives 或 policy（原始头字符串）")
    return compile_policy(config, mode=mode, stage=stage)


@require_POST
def compile_csp_view(request: HttpRequest) -> JsonResponse:
    """Compile one stage config and return its immutable snapshot description."""
    try:
        payload = _json_object(request)
        snapshot = _compile_section(payload)
    except (ValueError, TypeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"snapshot": snapshot.to_dict()})


@require_POST
def verify_csp_view(request: HttpRequest) -> JsonResponse:
    """Compare baseline/candidate stages and report semantic relaxation."""
    try:
        payload = _json_object(request)
        baseline_section = payload.get("baseline")
        candidate_section = payload.get("candidate")
        if not isinstance(baseline_section, dict) or not isinstance(candidate_section, dict):
            raise ValueError("请求体必须包含 baseline 与 candidate 两个配置段")
        baseline = _compile_section(baseline_section)
        candidate = _compile_section(candidate_section)
        report = verify_policies(baseline, candidate)
    except (ValueError, TypeError) as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    return JsonResponse({"report": report.to_dict()})

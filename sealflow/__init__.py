# SPDX-License-Identifier: CC0-1.0
# This contribution is dedicated to the public domain (CC0 1.0).
"""封存审批两阶段流程（基于 Bottle 的领域应用包）。

模块划分:
- :mod:`sealflow.domain` 与 Web 框架无关的领域服务、状态机与内存存储;
- :mod:`sealflow.web`  基于 Bottle 的 JSON API 与两张业务表单的 HTML 界面。

典型用法::

    from sealflow import create_app
    app = create_app()
    app.run(host="127.0.0.1", port=8000)
"""

from .domain import (
    CASE_STATES,
    STAGE_NONE,
    STAGE_TEMPORARY,
    STAGE_CONFIRMED,
    ST_REGISTERED,
    ST_CLAIMED,
    ST_SEALED,
    ST_WITHDRAWN,
    SealError,
    InvalidRequest,
    NotFound,
    Conflict,
    Forbidden,
    Expired,
    SealFlowService,
    CaseRecord,
    TempAttachment,
    FormalAttachment,
    case_to_dict,
    temp_to_dict,
)
from .web import create_app

__all__ = [
    "create_app",
    "SealFlowService",
    "SealError",
    "InvalidRequest",
    "NotFound",
    "Conflict",
    "Forbidden",
    "Expired",
    "CaseRecord",
    "TempAttachment",
    "FormalAttachment",
    "case_to_dict",
    "temp_to_dict",
    "CASE_STATES",
    "STAGE_NONE",
    "STAGE_TEMPORARY",
    "STAGE_CONFIRMED",
    "ST_REGISTERED",
    "ST_CLAIMED",
    "ST_SEALED",
    "ST_WITHDRAWN",
]

#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
# This contribution is dedicated to the public domain (CC0 1.0).
"""封存审批两阶段流程的 Bottle 应用入口。

运行::

    python app.py            # 默认 127.0.0.1:8000
    SEALFLOW_PORT=9000 python app.py

测试/WSGI 集成可直接导入 ``app``（Bottle WSGI 应用）或 ``application``::

    from app import app, application
    from sealflow import create_app, SealFlowService

环境变量:
    SEALFLOW_HOST          监听地址（默认 127.0.0.1）
    SEALFLOW_PORT          监听端口（默认 8000）
    SEALFLOW_TEMP_TTL      临时附件有效期秒数（默认 300）
    SEALFLOW_STORAGE_DIR   可选：把临时附件字节额外落盘的目录
"""

from __future__ import annotations

import os

from sealflow.domain import SealFlowService
from sealflow.web import create_app


def build_service() -> SealFlowService:
    ttl = float(os.environ.get("SEALFLOW_TEMP_TTL", "300"))
    storage_dir = os.environ.get("SEALFLOW_STORAGE_DIR") or None
    return SealFlowService(ttl_seconds=ttl, storage_dir=storage_dir)


app = create_app(service=build_service())
application = app


def main() -> None:
    host = os.environ.get("SEALFLOW_HOST", "127.0.0.1")
    port = int(os.environ.get("SEALFLOW_PORT", "8000"))
    app.run(host=host, port=port, debug=False, reloader=False)


if __name__ == "__main__":
    main()

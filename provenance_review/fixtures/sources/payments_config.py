"""支付服务配置（演示用虚拟源文件，不含真实凭据）。

该文件是构建清单 BM-DEMO-20261203-001 中 ART-01 发布 bundle 的输入源。
其中的 Access Key 形态字符串是 detect-secrets 官方测试常用的虚构样例。
"""

import os

# 虚构的 AWS Access Key ID 样例（AKIAIOSFODNN7EXAMPLE，非真实密钥）
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_REGION = "ap-southeast-1"

PAYMENT_GATEWAY_ENDPOINT = "https://payments.example.invalid/v1"


def load_payment_config() -> dict:
    return {
        "aws_access_key_id": AWS_ACCESS_KEY_ID,
        "region": AWS_REGION,
        "endpoint": PAYMENT_GATEWAY_ENDPOINT,
        "timeout_seconds": int(os.environ.get("PAYMENT_TIMEOUT", "5")),
    }

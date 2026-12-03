"""通知服务代码生成模板（演示用虚拟源文件，不含真实凭据）。

构建时 codegen 步骤把模板常量渲染到
artifacts/generated/runtime.config.json（清单 ART-02）。
历史线索 LEAD-HIST-2024-0719 的旧路径指向本文件，
仓库重构后同摘要出现在生成目录中的运行时配置。
"""

# 虚构的 Slack Bot Token 形态样例（detect-secrets 测试夹具值，非真实凭据）
SLACK_BOT_TOKEN = "xoxb-34532454-e039d02840a0b9379c"
SLACK_CHANNEL = "#ops-demo"
NOTIFIER_SERVICE = "notifier"


def render_runtime_config() -> dict:
    return {
        "service": NOTIFIER_SERVICE,
        "slack_bot_token": SLACK_BOT_TOKEN,
        "slack_channel": SLACK_CHANNEL,
    }

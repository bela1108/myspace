import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCRIPT = REPO_ROOT / "examples" / "archive_receipt_replay.py"


def test_archive_demo_replays_legacy_receipt_and_reports_recovery() -> None:
    result = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    output = result.stdout

    assert "场景 A" in output
    assert "场景 B" in output
    assert "场景 C" in output
    assert "myspace-receipt-v1" in output
    assert "LegacyReceiptCodecV1" in output
    assert "解码配置" in output
    assert "签名验证  : 通过" in output
    assert "未识别格式 / 解码器已退役" in output
    assert "下游发布闸门 : 拦截" in output
    assert "AssertionError" not in output

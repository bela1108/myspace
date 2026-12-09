"""确保无论以何种方式启动 pytest，都能导入仓库根目录下的 ``archive_audit``。"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

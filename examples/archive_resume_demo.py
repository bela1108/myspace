#!/usr/bin/env python3
"""端到端演示：加密归档申请单在任务中断后的续跑与无密钥收据。

剧情（对应任务要求）：

1. 一张申请单选择两份正常 OOXML 小样（仓库自带的 example.docx / example.xlsx），
   策略为 ECMA-376 Agile 标准加密（AES-256-CBC / SHA-512 / spin=100000）。
2. 第一次运行对第二份小样注入“任务中断”故障：只成功归档第一份并出具确认；
   第二份在转换途中中断，台账中没有它的收据。
3. 操作员重跑（用全新的 Runner / ReceiptLedger 句柄打开同一工作目录，模拟新进程）：
   - 第一份已是 booked 状态，直接返回台账中的原确认号，不重新转换、不产生第二张确认；
   - 第二份重新转换，经过密码验证、Agile 完整性 HMAC 与解密回读 SHA-256 比对
     （全部通过）后才入账并出具收据。
4. 收据只绑定策略指纹、源标识、结果完整性与唯一不可重复的归档确认，不含口令或密钥；
   台账为原子状态快照 + 哈希链收据日志，可独立校验。

用法：
    python examples/archive_resume_demo.py
    python examples/archive_resume_demo.py --workdir ./demo-run --password-env ARCHIVE_DEMO_PASSWORD
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from msoffcrypto.archive_job import (  # noqa: E402
    ArchiveJobRunner,
    ArchivePolicy,
    MsoffcryptoArchiveConverter,
    ReceiptService,
    TaskInterrupted,
    verify_workdir,
)

SAMPLE_DOCX = REPO_ROOT / "tests" / "outputs" / "example.docx"
SAMPLE_XLSX = REPO_ROOT / "tests" / "outputs" / "example.xlsx"
DEFAULT_DEMO_PASSWORD = "Demo-Archive-2026!"
APPLICATION_ID = "app-myspace-py150-081-demo"


class OneShotInterruptConverter:
    """包装真实转换器，对指定源的第一次转换注入中断故障。"""

    def __init__(self, target_name: str) -> None:
        self.real = MsoffcryptoArchiveConverter()
        self.target_name = target_name
        self.fired = False

    def convert(self, source_path, password, out_path, policy):
        if Path(source_path).name == self.target_name and not self.fired:
            self.fired = True
            raise TaskInterrupted(f"故障注入：{self.target_name} 转换途中任务中断")
        self.real.convert(source_path, password, out_path, policy)

    def verify(self, archive_path, password, expected_source_sha256):
        return self.real.verify(archive_path, password, expected_source_sha256)


def stage_samples(workdir: Path) -> tuple[Path, Path]:
    sources = workdir / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    docx = sources / "sample-word.docx"
    xlsx = sources / "sample-sheet.xlsx"
    shutil.copy2(SAMPLE_DOCX, docx)
    shutil.copy2(SAMPLE_XLSX, xlsx)
    return docx, xlsx


def scan_for_password(workdir: Path, password: str) -> list[Path]:
    leaks = []
    needle = password.encode("utf-8")
    for path in workdir.rglob("*"):
        if path.is_file() and needle in path.read_bytes():
            leaks.append(path)
    return leaks


def print_receipts(service: ReceiptService) -> None:
    for receipt in service.list_receipts():
        binding_ok = ReceiptService.verify_receipt(receipt)
        print(
            f"  收据 seq={receipt.seq} 确认号={receipt.confirmation_id}\n"
            f"    策略: {receipt.policy['policy_id']} fp={receipt.policy_fingerprint[:24]}...\n"
            f"    源标识: {receipt.source['name']} size={receipt.source['size']} sha256={receipt.source['sha256'][:24]}...\n"
            f"    归档完整性: {receipt.archive['name']} size={receipt.archive['size']} sha256={receipt.archive['sha256'][:24]}...\n"
            f"    验证: verified={receipt.verification['verified']} "
            f"password={receipt.verification['password_verified']} "
            f"hmac={receipt.verification['payload_integrity_verified']} "
            f"roundtrip={receipt.verification['roundtrip_sha256'][:24]}...\n"
            f"    绑定哈希: {receipt.binding_hash[:24]}... binding_check={'OK' if binding_ok else 'FAIL'}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="加密归档申请单中断续跑与无密钥收据演示")
    parser.add_argument("--workdir", help="任务工作目录（默认在临时目录下新建）")
    parser.add_argument("--password", help="演示口令（仅内存使用，不写入台账）")
    parser.add_argument(
        "--password-env",
        default="ARCHIVE_DEMO_PASSWORD",
        help="从该环境变量读取演示口令（未提供 --password 时）",
    )
    args = parser.parse_args(argv)

    password = args.password or os.environ.get(args.password_env) or DEFAULT_DEMO_PASSWORD
    if args.workdir:
        workdir = Path(args.workdir).expanduser().resolve()
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        workdir = Path(
            tempfile.mkdtemp(prefix="archive-resume-demo-", dir=os.environ.get("TMPDIR") or None)
        )

    policy = ArchivePolicy()
    print("=" * 78)
    print("加密归档申请单 · 任务中断续跑演示  (ds20261201-myspace-py150-081)")
    print(f"工作目录: {workdir}")
    print(f"转换策略: {policy.policy_id} 指纹={policy.fingerprint()}")
    print(f"小样来源: {SAMPLE_DOCX.name}, {SAMPLE_XLSX.name}")
    print("说明: 口令仅在内存中用于加密/校验，收据与台账不保存任何密钥材料。")
    print("=" * 78)

    docx, xlsx = stage_samples(workdir)

    # ---- 第一次运行：注入故障，只成功一份 ----
    print("\n[第一次运行] 提交申请单并处理两份小样（对第二份注入中断）")
    fault_converter = OneShotInterruptConverter("sample-sheet.xlsx")
    runner1 = ArchiveJobRunner(workdir, converter=fault_converter)
    application = runner1.submit([docx, xlsx], application_id=APPLICATION_ID)
    report1 = runner1.run(application, password=password, fail_fast=True)

    word_first = report1.outcomes[0]
    sheet_first = report1.outcomes[1] if len(report1.outcomes) > 1 else None
    assert word_first.status == "booked", f"首份小样应成功，实际 {word_first.status}: {word_first.error}"
    assert sheet_first is not None and sheet_first.status == "failed"
    assert sheet_first.interrupted
    cfm_word = word_first.confirmation_id
    print(f"  - {word_first.name}: 转换+验证通过，已入账，归档确认 {cfm_word} (seq=1)")
    print(f"  - {sheet_first.name}: 注入中断 -> {sheet_first.error}")
    print(f"  第一次运行结果: 成功 1 份 / 未完成 1 份；任务中断标志={report1.interrupted}")
    receipts_after_run1 = ReceiptService(workdir).list_receipts()
    assert len(receipts_after_run1) == 1, "第一次运行应只有一张收据"

    # ---- 重跑：新 Runner/台账句柄，模拟操作员在中断后继续 ----
    print("\n[操作员重跑] 以全新 Runner 打开同一工作目录（等价于新进程续跑）")
    runner2 = ArchiveJobRunner(workdir)
    resumed_application = runner2.ledger.load_application()
    assert resumed_application is not None
    report2 = runner2.run(resumed_application, password=password)

    assert report2.all_booked(), f"重跑后应全部入账: {[(o.name, o.status, o.error) for o in report2.outcomes]}"
    word_rerun = next(o for o in report2.outcomes if o.name == "sample-word.docx")
    sheet_rerun = next(o for o in report2.outcomes if o.name == "sample-sheet.xlsx")
    assert word_rerun.status == "already_booked"
    assert word_rerun.confirmation_id == cfm_word, "成功件重跑必须保留原确认号"
    assert sheet_rerun.status == "booked"
    cfm_sheet = sheet_rerun.confirmation_id
    assert cfm_sheet and cfm_sheet != cfm_word
    print(f"  - {word_rerun.name}: 台账命中已入账记录，保留原确认号 {cfm_word}")
    print("    未重新加密、未生成第二张确认（不可重复归档确认）。")
    print(f"  - {sheet_rerun.name}: 重新转换为标准加密归档；")
    print("    密码验证 + Agile HMAC 完整性 + 解密回读 SHA-256 全部通过后才入账；")
    print(f"    [验证后入账] 新归档确认 {cfm_sheet} (seq=2)。")

    # ---- 收据与台账核验 ----
    print("\n[收据接口] 导出无密钥收据（绑定策略/源标识/结果完整性/归档确认）:")
    service = ReceiptService(workdir)
    entries = service.verify_chain()
    receipts = service.list_receipts()
    assert len(receipts) == 2
    assert [entry["seq"] for entry in entries] == [1, 2]
    print_receipts(service)

    leaks = scan_for_password(workdir, password)
    assert not leaks, f"台账/工作目录中发现口令明文: {leaks}"
    print("\n[密钥检查] 收据、状态快照、哈希链日志与归档目录均未包含口令明文: OK")
    print(f"[哈希链校验] receipts.journal.jsonl 共 {len(entries)} 条记录，链式哈希校验: OK")
    verify_result = verify_workdir(workdir)
    print(f"[台账整体校验] {verify_result}")

    print("\n" + "=" * 78)
    print("DEMO_OK: 两份正常小样首次模拟仅成功一份；重跑后成功件保留原确认，")
    print("          另一个文件在验证后才入账，收据全程不留密钥。")
    print(f"产物目录: {workdir}")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

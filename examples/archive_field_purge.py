#!/usr/bin/env python3
"""
End-to-end scenario for optional field purging with legal-hold tombstones.

A small archive service stores sensitive fields and public status in the same
TinyDB table. This script runs the full runbook:

1. Insert records before any clearing (sensitive fields + public status).
2. Purge selected fields: hard-remove for one document, leave a legal-hold
   placeholder (tombstone) for another.
3. Update and upsert after the purge using stale "old default" sensitive
   values plus new public status.
4. Close the CachingMiddleware-backed database (flush) and reopen storage.
5. Print the still-public status of each document and the tombstone ledger,
   and assert no sensitive value is restored, including after a write that
   happens following the restart.

Run from the repository root:

    .venv/bin/python examples/archive_field_purge.py [db_path]

Without ``db_path`` a fresh database is created under the system temp dir.
The script exits non-zero if any invariant check fails.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tinydb import TinyDB, where  # noqa: E402
from tinydb.middlewares import CachingMiddleware  # noqa: E402
from tinydb.storages import JSONStorage  # noqa: E402

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

HOLD_PLACEHOLDER = '〈法定保留占位：敏感字段已按案件 CASE-2026-007 清除〉'

ALICE = {
    'name': '林晓 Alice',
    'status': 'active',
    'ssn': '110101199003071234',
    'email': 'alice.lin@example.com',
    'phone': '138-0000-0001',
}
BOB = {
    'name': '陈默 Bob',
    'status': 'active',
    'ssn': '310104198811254321',
    'email': 'bob.chen@example.com',
    'phone': '139-0000-0002',
}

# Stale defaults carried by the archive service's old document template.
OLD_DEFAULTS = {
    'ssn': '000-00-0000',
    'email': 'unknown@archive-default.invalid',
    'phone': '000-0000-0000',
}
POST_RESTART_SSN = 'POST-RESTART-SSN-999'

# Values of fields that were actually purged (or stale defaults targeting
# purged fields): these must never reappear in cache or on disk.
PURGED_SECRET_VALUES = [
    ALICE['ssn'], ALICE['email'],
    BOB['ssn'], BOB['phone'],
    OLD_DEFAULTS['ssn'], OLD_DEFAULTS['email'], OLD_DEFAULTS['phone'],
    POST_RESTART_SSN,
]

# Fields intentionally left public and therefore expected to stay visible.
RETAINED_PUBLIC_VALUES = [ALICE['phone'], BOB['email']]

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    status = 'PASS' if condition else 'FAIL'
    print(f'  [{status}] {message}')
    if not condition:
        failures.append(message)


def public_view(document: dict) -> dict:
    """Project a stored document to its publicly inspectable fields."""
    return {
        key: value
        for key, value in document.items()
        if key != '__tinydb_tombstones__'
    }


def print_public_state(title: str, table) -> dict[int, dict]:
    print(f'\n--- {title}：仍可公开的状态 ---')
    documents = {doc.doc_id: dict(doc) for doc in table.all()}
    for doc_id in sorted(documents):
        view = public_view(documents[doc_id])
        print(f'  doc_id={doc_id}')
        for key, value in view.items():
            print(f'      {key}: {value!r}')
    return documents


def print_tombstones(title: str, table) -> dict:
    print(f'\n--- {title}：墓碑（tombstone 台账） ---')
    ledger = table.tombstones()
    if not ledger:
        print('  (no tombstones)')
    for doc_id in sorted(ledger):
        print(f'  doc_id={doc_id}')
        for field_name, record in ledger[doc_id].items():
            print(
                f'      field={field_name!r} mode={record["mode"]!r} '
                f'legal_hold={record["legal_hold"]} '
                f'blocked={record["blocked_resurrections"]} '
                f'reason={record.get("reason")!r}'
            )
            print(f'          purged_at={record["purged_at"]}')
            if record['mode'] == 'placeholder':
                print(f'          placeholder={record["placeholder"]!r}')
    return ledger


def main() -> int:
    if len(sys.argv) > 1:
        db_path = Path(sys.argv[1]).expanduser().resolve()
        db_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        db_path = Path(tempfile.mkdtemp(prefix='tinydb-archive-demo-')) \
            / 'archive.db'

    print('=' * 72)
    print('TinyDB 归档服务：按字段清除 + 法定保留墓碑 + 防旧默认值恢复')
    print('=' * 72)
    print(f'数据库文件: {db_path}')
    print('存储: JSONStorage 外包 CachingMiddleware（写入先缓存、关闭时落盘）')

    # ------------------------------------------------------------------
    # 步骤 1：清除前录入
    # ------------------------------------------------------------------
    db = TinyDB(str(db_path), storage=CachingMiddleware(JSONStorage),
                ensure_ascii=False)
    table = db.table('archive')
    db.drop_table('archive')
    table = db.table('archive')

    print('\n=== 步骤 1：清除前录入（敏感字段与公开状态同表）===')
    alice_id = table.insert(ALICE)
    bob_id = table.insert(BOB)
    print(f'  插入 Alice -> doc_id={alice_id}')
    print(f'  插入 Bob   -> doc_id={bob_id}（本案纳入法定保留）')
    print_public_state('清除前', table)

    # ------------------------------------------------------------------
    # 步骤 2：可选的按字段清除 + 法定保留占位墓碑
    # ------------------------------------------------------------------
    print('\n=== 步骤 2：按字段清除（fields 可选，按文档/条件定位）===')
    purged_alice = table.purge_fields(
        ['ssn', 'email'],
        doc_ids=[alice_id],
        reason='隐私清除请求 #2026-014',
    )
    purged_bob = table.purge_fields(
        ['ssn', 'phone'],
        doc_ids=[bob_id],
        reason='法定保留案件 CASE-2026-007',
        legal_hold=True,
        placeholder=HOLD_PLACEHOLDER,
    )
    print(f'  Alice 清除字段 ssn/email，影响文档: {purged_alice}（直接删除）')
    print(f'  Bob   清除字段 ssn/phone，影响文档: {purged_bob}'
          f'（法定保留，记录占位）')

    docs_after_purge = print_public_state('清除后、更新前', table)
    ledger_after_purge = print_tombstones('清除后', table)

    check('ssn' not in public_view(docs_after_purge[alice_id]),
          'Alice 的 ssn 已从文档移除')
    check('email' not in public_view(docs_after_purge[alice_id]),
          'Alice 的 email 已从文档移除')
    check(docs_after_purge[bob_id]['ssn'] == HOLD_PLACEHOLDER,
          'Bob 的 ssn 保留法定占位值')
    check(docs_after_purge[bob_id]['phone'] == HOLD_PLACEHOLDER,
          'Bob 的 phone 保留法定占位值')
    check(ledger_after_purge[bob_id]['ssn']['legal_hold'] is True,
          'Bob 墓碑带 legal_hold 标记')

    # ------------------------------------------------------------------
    # 步骤 3：清除后更新 / upsert，载荷携带旧默认值
    # ------------------------------------------------------------------
    print('\n=== 步骤 3：清除后更新与 upsert（载荷含旧默认敏感值）===')
    table.update(
        {
            'status': 'published',
            'ssn': OLD_DEFAULTS['ssn'],
            'email': OLD_DEFAULTS['email'],
        },
        doc_ids=[alice_id],
    )
    print('  update(Alice): status -> published，同时携带旧默认 ssn/email')

    table.upsert(
        {
            'name': BOB['name'],
            'status': 'retained-public',
            'ssn': OLD_DEFAULTS['ssn'],
            'phone': OLD_DEFAULTS['phone'],
            'email': BOB['email'],
        },
        cond=where('name') == BOB['name'],
    )
    print('  upsert(Bob, cond=name): status -> retained-public，'
          '同时携带旧默认 ssn/phone')

    cache_blob = json.dumps(db._storage.cache, ensure_ascii=False, default=str)
    leaked_in_cache = [secret for secret in PURGED_SECRET_VALUES
                       if secret in cache_blob]
    check(not leaked_in_cache,
          f'缓存中间件内存图中无任何敏感/旧默认值（泄漏: {leaked_in_cache}）')

    retained_in_cache = [value for value in RETAINED_PUBLIC_VALUES
                         if value not in cache_blob]
    check(not retained_in_cache,
          f'未清除的公开字段仍在缓存中（缺失: {retained_in_cache}）')

    docs_after_update = print_public_state('清除后更新', table)
    ledger_after_update = print_tombstones('清除后更新', table)

    check(docs_after_update[alice_id]['status'] == 'published',
          'Alice 公开状态正常更新为 published')
    check('ssn' not in public_view(docs_after_update[alice_id]),
          'Alice 的 ssn 未被旧默认值恢复')
    check('email' not in public_view(docs_after_update[alice_id]),
          'Alice 的 email 未被旧默认值恢复')
    check(docs_after_update[bob_id]['status'] == 'retained-public',
          'Bob 公开状态正常更新为 retained-public')
    check(docs_after_update[bob_id]['ssn'] == HOLD_PLACEHOLDER,
          'Bob 的 ssn 仍为法定占位，未被旧默认值覆盖')
    check(docs_after_update[bob_id]['phone'] == HOLD_PLACEHOLDER,
          'Bob 的 phone 仍为法定占位，未被旧默认值覆盖')
    check(docs_after_update[bob_id]['email'] == BOB['email'],
          'Bob 未封禁字段 email 的 upsert 正常生效')
    check(ledger_after_update[alice_id]['ssn']['blocked_resurrections'] == 1,
          'Alice ssn 墓碑记录 1 次拦截恢复尝试')
    check(ledger_after_update[alice_id]['email']['blocked_resurrections'] == 1,
          'Alice email 墓碑记录 1 次拦截恢复尝试')
    check(ledger_after_update[bob_id]['ssn']['blocked_resurrections'] == 1,
          'Bob ssn 墓碑记录 1 次拦截恢复尝试')
    check(ledger_after_update[bob_id]['phone']['blocked_resurrections'] == 1,
          'Bob phone 墓碑记录 1 次拦截恢复尝试')

    # ------------------------------------------------------------------
    # 步骤 4：关闭并重新打开存储
    # ------------------------------------------------------------------
    print('\n=== 步骤 4：关闭数据库（CachingMiddleware flush 到 JSON）===')
    db.close()
    raw_on_disk = db_path.read_text(encoding='utf-8')
    leaked_on_disk = [secret for secret in PURGED_SECRET_VALUES
                       if secret in raw_on_disk]
    check(not leaked_on_disk,
          f'落盘 JSON 中无原始/旧默认敏感值（泄漏: {leaked_on_disk}）')
    check(HOLD_PLACEHOLDER in raw_on_disk,
          '落盘文件包含法定保留占位文本')
    check(all(value in raw_on_disk for value in RETAINED_PUBLIC_VALUES),
          '落盘文件保留未清除的公开字段（Alice phone / Bob email）')
    check('CASE-2026-007' in raw_on_disk,
          '落盘文件包含墓碑原因/案件号')

    print('\n=== 步骤 5：重新打开存储（CachingMiddleware + JSONStorage）===')
    reopened = TinyDB(str(db_path), storage=CachingMiddleware(JSONStorage),
                      ensure_ascii=False)
    reopened_table = reopened.table('archive')

    reopened_docs = print_public_state('重启后', reopened_table)
    reopened_ledger = print_tombstones('重启后', reopened_table)

    check(reopened_docs[alice_id]['status'] == 'published',
          '重启后 Alice 公开状态仍为 published')
    check('ssn' not in public_view(reopened_docs[alice_id]),
          '重启后 Alice ssn 仍处于清除状态')
    check(reopened_docs[bob_id]['ssn'] == HOLD_PLACEHOLDER,
          '重启后 Bob 法定占位仍然存在')
    check(reopened_ledger[bob_id]['ssn']['legal_hold'] is True,
          '重启后 legal_hold 墓碑标记持久化')
    check(reopened_ledger[alice_id]['ssn']['blocked_resurrections'] == 1,
          '重启后拦截计数随墓碑持久化')

    # A stale write after restart must still be blocked.
    print('\n--- 重启后再次用旧值更新 Alice（ssn='
          f'{POST_RESTART_SSN!r}）---')
    reopened_table.update(
        {'status': 'archived-final', 'ssn': POST_RESTART_SSN},
        doc_ids=[alice_id],
    )
    check(reopened_table.get(doc_id=alice_id)['status'] == 'archived-final',
          '重启后的公开状态更新生效（archived-final）')
    check('ssn' not in reopened_table.get(doc_id=alice_id),
          '重启后的旧值写入仍被墓碑拦截')
    reopened.close()

    raw_after_restart = db_path.read_text(encoding='utf-8')
    check(POST_RESTART_SSN not in raw_after_restart,
          '重启后被拦截的敏感值未写入磁盘')

    # Final inspection through a plain JSONStorage reopen as well.
    print('\n=== 步骤 6：用裸 JSONStorage 再次重开，做最终核对 ===')
    final_db = TinyDB(str(db_path), storage=JSONStorage, ensure_ascii=False)
    final_table = final_db.table('archive')
    final_docs = print_public_state('最终（裸 JSONStorage 重开）', final_table)
    final_ledger = print_tombstones('最终', final_table)
    check(final_docs[alice_id]['status'] == 'archived-final',
          '最终 Alice 公开状态为 archived-final')
    check('ssn' not in final_docs[alice_id]
          and 'email' not in final_docs[alice_id],
          '最终 Alice 敏感字段保持清除')
    check(final_docs[bob_id]['ssn'] == HOLD_PLACEHOLDER
          and final_docs[bob_id]['phone'] == HOLD_PLACEHOLDER,
          '最终 Bob 法定占位保持')
    check(final_ledger[alice_id]['ssn']['blocked_resurrections'] == 2,
          'Alice ssn 累计拦截 2 次（清除后更新 + 重启后更新）')
    final_db.close()

    print('\n' + '=' * 72)
    if failures:
        print(f'场景校验失败：{len(failures)} 项')
        for message in failures:
            print(f'  - {message}')
        return 1
    print('场景全部校验通过：公开状态可正常更新，敏感字段不可恢复，'
          '墓碑与占位跨缓存/重启持久存在。')
    print(f'可检查的数据库文件: {db_path}')
    print('=' * 72)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

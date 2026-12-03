# -*- coding: utf-8 -*-
"""
软删保留策略演示：撤销窗口内的公开视图 vs 保留视图。

场景：档案 (Archive) 被撤销后，内容对公开视图隐藏；但承担法定保留职责的
关联记录 (RetentionOrder) 仍可通过保留视图查询其最小标识 (主键 + 摘要)。
已提交的法定链（legal hold 及其外键引用链）不会被普通清理 purge() 抹去。

使用同一 SQLite 文件上的两个连接：
  * 连接一 (db_public)  -- 撤销窗口内读取公开视图；
  * 连接二 (db_retained) -- 撤销窗口内读取保留视图（最小标识）。
"""
import os
import tempfile
import threading

from peewee import CharField
from peewee import ForeignKeyField
from peewee import SqliteDatabase
from peewee import TextField

from playhouse.soft_delete import RETENTION_LEGAL
from playhouse.soft_delete import RetentionError
from playhouse.soft_delete import SoftDeleteModel


DB_PATH = os.path.join(tempfile.mkdtemp(prefix='peewee-retention-'),
                       'archives.db')
PRAGMAS = {'journal_mode': 'wal', 'busy_timeout': 30000}

# 同一数据库文件上的两个连接。
db_public = SqliteDatabase(DB_PATH, pragmas=PRAGMAS)
db_retained = SqliteDatabase(DB_PATH, pragmas=PRAGMAS)


class Base(SoftDeleteModel):
    class Meta:
        database = db_public


class Category(Base):
    name = CharField()


class Archive(Base):
    title = CharField()
    content = TextField()
    category = ForeignKeyField(Category, null=True, backref='archives')


class RetentionOrder(Base):
    archive = ForeignKeyField(Archive, backref='retention_orders')
    statute = CharField()


def banner(text):
    print()
    print('=' * 64)
    print(text)
    print('=' * 64)


def digest_of(row):
    return (row.revoked_digest or '-')[:12]


def render_diff(title, known_ids=()):
    """从两个连接分别读取公开视图与保留视图，并打印差分表。"""
    banner(title)
    public = {a.id: a for a in Archive.select()}  # 连接一：公开视图
    with Archive.bind_ctx(db_retained):           # 连接二：保留视图
        retained = {a.id: a for a in Archive.select_retained()}

    print('%-4s | %-22s | %s' % ('id', '公开视图 (连接一)', '保留视图 (连接二)'))
    print('-' * 64)
    for pk in sorted(set(public) | set(retained) | set(known_ids)):
        pub_cell = ('可见: %s' % public[pk].title) if pk in public \
            else '<已隐藏>'
        row = retained.get(pk)
        if row is None:
            ret_cell = '<已彻底清除>'
        elif row.is_content_masked:
            ret_cell = '最小标识: pk=%d digest=%s… retention=%s' % (
                row.id, digest_of(row), row.retention)
        else:
            ret_cell = '可见: %s' % row.title
        if pk not in public and row is None:
            pub_cell = '<已彻底清除>'
        print('%-4s | %-22s | %s' % (pk, pub_cell, ret_cell))

    only_retained = sorted(set(retained) - set(public))
    purged = sorted(set(known_ids) - set(public) - set(retained))
    print('-' * 64)
    print('差分: 仅保留视图可见 = %s; 已彻底清除 = %s'
          % (only_retained or '无', purged or '无'))
    return public, retained


def main():
    db_public.create_tables([Category, Archive, RetentionOrder])

    banner('1. 建档')
    c1 = Category.create(name='税务档案')
    a1 = Archive.create(title='A1-普通卷宗', content='机密内容-1')
    a2 = Archive.create(title='A2-涉税卷宗', content='机密内容-2', category=c1)
    a3 = Archive.create(title='A3-公开卷宗', content='公开内容-3')
    o1 = RetentionOrder.create(archive=a2, statute='税收征管法·保存期限')
    print('建档: A1/A2/A3, 类目 C1, 关联保留义务单 O1 -> A2')

    banner('2. 撤销 A1、A2 与类目 C1（撤销窗口开启）')
    for record in (a1, a2, c1):
        record.revoke()
        print('已撤销: %s(pk=%d) digest=%s…'
              % (type(record).__name__, record._pk,
                 record.revoked_digest[:12]))

    # ---- 撤销窗口：两个连接的差分 ----
    known_ids = [a1.id, a2.id, a3.id]
    render_diff('3. 撤销窗口内的视图差分', known_ids)

    banner('4. 联接与反向引用（公开视图）')
    joined = list(RetentionOrder.select().join(Archive))
    print('RetentionOrder JOIN Archive (公开): %d 行 '
          '（A2 已撤销，INNER JOIN 不泄漏）' % len(joined))
    print('生成的 SQL: %s' % (RetentionOrder.select().join(Archive).sql()[0],))
    try:
        o1_fresh = RetentionOrder.get_by_id(o1.id)
        o1_fresh.archive.title
    except Archive.DoesNotExist:
        print('外键懒加载 o1.archive -> DoesNotExist（内容已隐藏），'
              '但 o1.archive_id = %d 仍可作最小标识' % o1.archive_id)

    banner('5. 并行恢复（两个连接竞争恢复 A1，恰有一个成功）')
    results = []
    barrier = threading.Barrier(2)

    def racer():
        with db_public.connection_context():  # 每线程独立 SQLite 连接
            barrier.wait()
            results.append(Archive.get_with_revoked(a1.id).restore())

    threads = [threading.Thread(target=racer) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print('两个连接的 restore() 结果: %s（原子比较-交换，恰一成功）'
          % results)
    Archive.get_with_revoked(a1.id).revoke()  # 恢复演示完毕，重新撤销 A1
    print('A1 已重新撤销，回到撤销窗口状态')

    banner('6. 直接写入守卫')
    for action in (
            lambda: Archive.update(retention=RETENTION_LEGAL),
            lambda: Archive.update(revoked_at=None),
            lambda: Archive.delete()):
        try:
            action()
        except RetentionError as exc:
            print('已拦截: %s' % exc)

    banner('7. 提交法定保留链（事务）')
    with db_public.atomic():
        o1.place_legal_hold()
    print('O1 已置 legal hold 并提交；法定链: O1 -> A2 -> C1')
    closure = Archive._legal_hold_closure()
    print('闭包: %s' % {m.__name__: sorted(pks)
                        for m, pks in closure.items() if pks})

    banner('8. 普通清理 purge()（不能抹去已提交的法定链）')
    print('purge(Archive): 删除 %d 行（A1；A2 受法定链保护）'
          % Archive.purge())
    print('purge(Category): 删除 %d 行（C1 被 A2 传递保护）'
          % Category.purge())
    print('purge(RetentionOrder): 删除 %d 行（O1 为 legal，永不清理）'
          % RetentionOrder.purge())

    # ---- 窗口结束：最终差分 ----
    public, retained = render_diff('9. 清理后的最终差分', known_ids)
    with Archive.bind_ctx(db_retained):
        a2_min = Archive.get_with_revoked(a2.id).minimal_identifier()
    print('关联记录 O1 可查询到的 A2 最小标识: %s' % a2_min)

    db_public.close()
    db_retained.close()


if __name__ == '__main__':
    main()

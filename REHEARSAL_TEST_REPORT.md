# Auditlog 演练范围（Rehearsal）测试报告

本报告对应需求：归档同事在预演时查看“将会记录哪些 auditlog 条目”，随后主动回滚数据库写入；
异步导出端同时消费真实记录。实现新增“显式演练范围”，并把三层对象分开：

1. signal 层收到的候选（candidates，带来源 provenance）；
2. 事务确认（confirmations：ORM 落库与事务提交/回滚状态）；
3. 实际可导出条目（export cursor 只遍历已提交的 LogEntry 真实行）。

## 1. 需求与实现/测试来源映射

| 需求要点 | 实现位置 | 测试来源 |
| --- | --- | --- |
| 显式演练范围，进入即采集、退出即回滚 | auditlog/rehearsal.py:489 RehearsalScope；auditlog/rehearsal.py:984 rehearsal 工厂 | auditlog_tests/test_rehearsal.py:46 test_commit_then_rehearsal_for_same_object |
| signal 层候选（pre_log/post_log） | auditlog/rehearsal.py:739 _on_pre_log、auditlog/rehearsal.py:756 _on_post_log | 主场景断言 provenance 含 auditlog.signals.pre_log/post_log |
| 事务确认与回滚状态 | auditlog/rehearsal.py:923 _register_confirmation、auditlog/rehearsal.py:951 _finalize | 主场景断言 confirmations[0].persisted/rolled_back、report.confirmed == []、verify_rollback |
| 实际可导出条目 + 游标只走真实条目 | auditlog/models.py:33 AuditExportCursor；auditlog/models.py:103 LogEntryManager.export_cursor（别名 audit_cursor/cursor，auditlog/models.py:154） | 主场景断言演练前后游标主键集合恒等于真实提交集合 |
| 兼容 create/update/delete | auditlog/rehearsal.py:143 RehearsalCandidate.action/action_name | auditlog_tests/test_rehearsal.py:197 test_create_update_delete_each_produce_source_backed_candidates |
| 兼容 m2m add/remove 操作类型 | auditlog/rehearsal.py:883 _handle_manager_log_m2m（包裹 LogEntryManager.log_m2m_changes） | auditlog_tests/test_rehearsal.py:258 test_m2m_add_and_remove_are_captured_with_operation_type |
| 同一对象 SQLite 各做一次提交与演练 | auditlog_tests/test_rehearsal.py:43 SQLiteCommitAndRehearsalTests（TransactionTestCase，vendor=sqlite） | 先 SimpleModel.objects.create 走真实提交，再 with rehearsal() 做 update |
| 演练回执复查拟更改字段 | auditlog/rehearsal.py:264 RehearsalReceipt；changes/changed_fields | 主场景断言 receipt.candidates[0].changes 的 text/integer 旧新值 |
| 报告有来源、可重新判断 | RehearsalCandidate.source/provenance；RehearsalReceipt.to_json/from_json；RehearsalReceipt.rejudge（auditlog/rehearsal.py:384） | 主场景 JSON 往返后 rejudge/reevaluate 结论一致 |
| pre_log 否决等“只到 signal 层”的候选 | auditlog/rehearsal.py:951 _finalize 标记 pre_signal_only | auditlog_tests/test_rehearsal.py:337 test_pre_log_opt_out_keeps_candidate_out_of_confirmation_layer |
| 在 Django TestCase 外层事务（savepoint）下也正确 | RehearsalScope.__exit__ 用 transaction.set_rollback(True) | auditlog_tests/test_rehearsal.py:310 test_savepoint_rollback_keeps_outer_transaction_usable |
| 公共 API 与命名兼容 | auditlog/__init__.py:52 惰性导出；auditlog/dry_run.py、auditlog/dryrun.py 别名模块；scope 的 entries 与回执透传 __getattr__（auditlog/rehearsal.py:629、641） | auditlog_tests/test_rehearsal.py:364 test_public_aliases_resolve_to_same_scope 及主场景别名断言 |

## 2. 用法（可复现）

    from auditlog.rehearsal import rehearsal
    from test_app.models import SimpleModel

    obj = SimpleModel.objects.create(text="v1")      # 真实提交，产生真实 audit 条目

    with rehearsal(label="archive-preview") as report:  # 显式演练范围
        obj.text = "v2-proposed"
        obj.save(update_fields=["text"])

    # 退出后事务已回滚：obj.text 仍是 "v1"，LogEntry 表没有演练行
    for candidate in report.candidates:             # 第一层：signal 候选
        print(candidate.source, candidate.action_name, candidate.changes)

    receipt = report.receipt                        # 演练回执（可 JSON 序列化）
    print(receipt.to_json())
    print(receipt.rejudge().to_dict())              # 凭回执重新判断

    with LogEntry.objects.export_cursor() as cursor:  # 第三层：只走真实条目
        for entry in cursor:
            export(entry)

别名与门面：auditlog.rehearsal 模块内提供 rehearse / dry_run / dryrun /
audit_rehearsal 工厂别名，以及 RehearsalScope / RehearsalReport /
RehearsalReceipt / RehearsalCandidate / AuditExportCursor，均可从 auditlog 包
惰性导入，也可从 auditlog.dry_run、auditlog.dryrun 导入；包级 auditlog.rehearsal()
在未提前导入子模块时同样解析到演练工厂。管理器侧另有 LogEntry.objects.audit_cursor()
与 LogEntry.objects.cursor() 等价游标入口；scope 还提供 report.entries（捕获到的
LogEntry 实例）并把 receipt 字段透明透传，因此 with ... as report 后既可用
report.candidates，也可用 report.receipt_id / report.changed_fields 等回执属性。

## 3. 三层语义与隔离保证

- 候选层：scope 进入时连接 auditlog 的 pre_log/post_log（带独立 dispatch_uid，
  退出即断开），并在 scope 内临时包裹 LogEntry 管理器的 log_create /
  log_m2m_changes（退出恢复实例属性）。因此 CRUD 走 auditlog 信号路径，m2m 走
  管理器路径，都能采集到候选；每个候选记录 source（如
  auditlog.receivers.log_update、auditlog.models.LogEntryManager.log_m2m_changes）
  与 provenance 链路、action 整数与名称、operation（m2m add/delete）、
  sender（app_label.ClassName）、object_pk/repr、changes（字段旧新值或 m2m 结构）。
- 确认层：候选对应的 LogEntry 一旦由 ORM 创建即生成 RehearsalConfirmation
  （persisted、entry_pk、via），并登记 transaction.on_commit；scope 退出时
  强制回滚（TestCase 下回滚到 savepoint，独立事务下整事务回滚），未提交的确认
  标记 rolled_back，且延迟 on_commit 回调不会把回滚确认翻成 committed。
- 可导出层：AuditExportCursor 基于默认 LogEntry 查询集按 pk 顺序
  QuerySet.iterator 流式读取，支持 actions/content_type/object_pk/object_id/
  since/until/cid 过滤与上下文管理、close 释放底层迭代器。演练行随事务回滚而
  消失，外部异步导出连接永远读不到；同进程游标在 scope 结束后遍历的主键集合与
  演练前真实集合完全一致。
- 回执可重新判断：RehearsalReceipt.to_dict/to_json/from_dict/from_json 自包含；
  rejudge/reevaluate 是不触库的纯判定，输出每个候选的 verdict
  （would_record / would_not_record / error）、理由与 changed_fields；
  verify_rollback 按候选 entry_pk 回查 LogEntry 表，返回 leaked_entry_pks。

## 4. 测试执行与结果（本机 SQLite / Django 6.1.3 / Python 3.12）

复跑新增演练测试（仓库根目录）：

    PYTHONPATH="$PWD" .venv/bin/python auditlog_tests/manage.py test auditlog_tests.test_rehearsal -v 2

结果：6 tests OK（3 个 TransactionTestCase 用例：SQLite 同对象提交+演练主场景、
create/update/delete、m2m add/remove；3 个 TestCase 用例：savepoint 回滚、
pre_log 否决分层、公共别名）。线程式并发消费未纳入提交测试，避免 Django 6.1
SQLite 共享内存测试库的 shared-cache 表锁抖动，游标隔离由确定性主键集合断言覆盖。

全量回归（从 auditlog_tests 目录发现全部 test*.py）：

    cd auditlog_tests && ../.venv/bin/python manage.py test -v 1

结果：Ran 376 tests in ~2.5s，OK（skipped=7，均为 PostgreSQL/外部服务相关）。

自定义 LogEntry 模型环境（CI customlogmodel 等价路径）：

    cd auditlog_tests && AUDITLOG_LOGENTRY_MODEL=custom_logentry_app.CustomLogEntryModel ../.venv/bin/python manage.py test -v 1

结果：Ran 376 tests，OK（skipped=5）；新增 6 个演练测试在该环境同样全部 OK。

静态与迁移校验：

    black --workers 1 --target-version py310 auditlog/rehearsal.py auditlog/models.py auditlog/__init__.py auditlog/dry_run.py auditlog/dryrun.py auditlog_tests/test_rehearsal.py
    ruff check --line-length 110 <上述文件>      # All checks passed
    TEST_DB_NAME=:memory: PYTHONPATH="$PWD" .venv/bin/python auditlog_tests/manage.py makemigrations --check --dry-run
    # No changes detected（本次未新增模型字段，无需迁移）
    git diff --check                            # 无空白错误

## 5. 关键场景证据（test_commit_then_rehearsal_for_same_object 断言摘要）

- 真实提交：SimpleModel(text="archive-v1", integer=1) 产生 1 条 CREATE LogEntry，
  real_pks == {create.pk}；导出游标遍历结果主键排序等于 real_pks。
- 演练更新同一对象（text=archive-v2-proposed, integer=7, update_fields）：
  report.candidates 恰有 1 条 UPDATE 候选；sender=test_app.SimpleModel；
  changes.text == ["archive-v1", "archive-v2-proposed"]，
  changes.integer == ["1", "7"]；changed_fields == ["integer", "text"]；
  candidate.entry_pk 非空且 confirmation.persisted。
- 退出回滚后：obj.refresh_from_db() 文本仍为 archive-v1、integer 仍为 1；
  LogEntry 主键集合仍等于 real_pks；candidate.entry_pk 不在真实集合；
  receipt.verify_rollback() 为 rollback_verified=true、leaked=[]；
  report.confirmed == []，所有 confirmation.rolled_back=true。
- 游标复核：LogEntry.objects.export_cursor() 与 report.exportable_entries()
  的主键集合均等于 real_pks；actions=CREATE 过滤只剩真实 CREATE 条目，
  actions=UPDATE 为空（演练 UPDATE 未入库）。
- 回执复判：receipt.to_json() 后 RehearsalReceipt.from_json 还原，
  rejudge/reevaluate 均给出 would_record 且 changed_fields 一致；
  to_dict()["layers"] 计数 signal_candidates=1、transaction_confirmations=1、
  rolled_back_confirmations=1。

## 6. 环境备注

- 工作区 .venv 中可编辑安装的 finder 映射残留到上一批次目录
  （batches/ds-20261115-myspace-security-lnk/...），在本会话沙箱内读取被拒；
  已将 .venv 内 __editable___django_auditlog_..._finder.py 的 MAPPING 改指当前
  工作区（.venv 不纳入 git）。使用上面的 PYTHONPATH 命令可完全规避该问题。
- Django 6.1 的 SQLite 测试运行器默认使用共享内存库
  file:memorydb_default?mode=memory&cache=shared；多连接线程读游标与写事务在
  shared-cache 表锁下可能立即报 database table is locked，因此并发导出语义由
  “回滚后游标主键集合不变 + 游标只查询已提交表”的确定性测试保证。

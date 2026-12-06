# 只读副本快照准入与可见句柄切换边界

本文对应新增模块 aiosqlite/snapshot.py，以及测试 aiosqlite/tests/snapshot.py
和观察脚本 aiosqlite/tests/snapshot_demo.py。场景：内网分析员通过 aiosqlite
访问一份只读 SQLite 副本；管理员轮换时，新副本必须先通过独立字段核查，才能
成为分析员可见的快照。

## 1. 运行模型与已验证语义

aiosqlite 的一个 Connection 对应一个底层 sqlite3.Connection 和一个 worker
线程；ATTACH、游标执行、fetch、关闭全部进入 FIFO 队列在 worker 串行执行。
因此 SQL 顺序由队列保证，异步侧只管理状态。

设计前用 SQLite 3.50 实测确认：

- 总线连接以 uri=True 打开后，可用 file 协议加 mode=ro 的 URI 把副本 ATTACH
  为唯一别名；对该别名写入会被拒（attempt to write a readonly database）。
- 唯一别名 attach 新副本不影响已有游标；旧游标在 attach 后继续读旧别名。
- 别名上有活跃游标时 DETACH 会报 database is locked，旧别名必须等游标关闭后回收。
- 持久视图不能跨 ATTACH 库引用；TEMP 视图可以。重建 TEMP 视图后，切换前
  prepare 的旧游标仍绑定旧别名读旧数据，新查询经新视图读新别名。
- 别名重复 ATTACH 冲突，因此每个版本使用全局唯一别名。

## 2. 两个信息面与版本身份

- 管理员面 SnapshotManager.inspect_candidate / rotate / cancel_active。准入
  探针 probe_candidate 用独立只读 sqlite3 连接（asyncio.to_thread，不在
  serving worker 上）只查 sqlite_master 与 PRAGMA table_info，读表名和字段；
  AdmissionReport.admin_view 只含表名、字段、内容哈希与核查结论，不含行数据。
- 分析员面 AnalystSession / ReadCursor 只经 TEMP 视图访问契约表，不知道候选
  别名；作者器额外拒绝任何未发布别名的直查。

总线是 :memory: 门库；每个准入版本获得单调 epoch 与随机 token，物理别名
snap_e_<epoch>_<token> 唯一且不复用。版本身份是 (epoch, token, content_id)，
版本标签 label 仅为元数据：同标签不同内容得到不同 epoch/别名并记
duplicate_version_label 事件；同内容重复提交返回 changed=False 的 no-op。

每张契约表对应一个同名 TEMP 视图，视图显式选择契约列（候选多余列不外露），
分析员使用 orders 这类稳定表名，无需书写别名。

## 3. 状态机与提交边界

一次 rotate 的阶段（探针除外，均排队到同一 worker）：

1. probe：独立字段核查 + sha256；失败抛 AdmissionError(report)，不 attach。
2. attach 任务：ATTACH 前后可注入停顿；只读 ATTACH 成功后别名进入 authorizer
   的 staged 集合（物理已挂载、逻辑不可见）。
3. gate（可选）：按次传入的 publish_gate 事件，制造“已 attach 未发布”的
   确定观察窗口。
4. publish 任务：单个 worker 调用内事务化地 DROP 并重建各 TEMP 视图后
   COMMIT；异常则 ROLLBACK 恢复旧视图。成功后在同一 worker 步骤把别名从
   staged 移到 published，视图与策略同时切换。
5. 指针提交：publish future 返回后，事件循环侧同步赋值 manager._current 并
   登记 epoch/别名映射、记录 switch_committed；该块无 await。

视图切换与 authorizer 放行在同一串行 worker 任务内完成，指针发布在随后的同一
事件循环回调内完成，之间没有可插入分析员任务的 await 点。

## 4. 四类边界的处理

排队的 attach：attach 是经 bus._execute 入队的 callable，FIFO 使其排在先前
任务之后；test_attach_task_is_queued_after_prior_worker_tasks 用先入队的
0.15s 标记任务验证 marker 完成事件序号早于 attach_begin。attach 前后停顿由
FaultInjection 配置，用 threading.Event.wait 实现，取消 set 后立即唤醒。

游标仍引用旧副本：不等待也不强拆。analyst execute 在 worker prepare 时由
authorizer capture 记录语句实际读取的别名，ReadCursor.pinned_epochs 精确标记
并在 manager._cursors 计数；旧别名保留在 published 集合中，旧游标 fetch 或
reprepare 不受影响。ReadCursor.close 先关闭底层游标再注销；reap_retired 仅对
非当前 epoch 且无跟踪游标的别名 DETACH，locked 时保留待重试。核心测试与演示
Scenario 1 证明旧游标跨 attach→commit 完整读完 300 行、内容顺序一致，且关闭后
旧别名被回收。

取消切换：cancel_active 设置本次轮转的 threading.Event，worker 在 attach 前、
attach 后（已挂载则同任务 DETACH 清理）、publish 前三个检查点响应；cancelled
结果转换为 SwitchCancelled，except 分支再 best-effort detach。取消后当前版本
与分析员读数不变。publish COMMIT 后切换已提交，cancel_active 对 committed
状态返回 False；回退需再发起正式轮转。两条取消路径与“取消后下一版本接入”
由两个取消测试和演示 Scenario 2 覆盖。

版本同名：标签不参与唯一性。同标签异内容分配新 epoch/别名并审计；同标签同
内容幂等 no-op；并发 rotate 由 manager 内 asyncio.Lock 串行化，别名含随机
token 不会碰撞（见并发串行化测试与演示 Scenario 4）。

## 5. 信息封闭与失败恢复

SnapshotAuthorizer 在分析员模式下拒绝全部写/DDL/ATTACH/DETACH 动作码；
SQLITE_READ 仅放行 main、temp 与 published_aliases，staged 或未知别名一律
DENY 并记录 authorizer_denied。即使分析员直猜候选别名，prepare 阶段即被拒
（演示日志 action=20、reason=unpublished-alias）。副本另以 mode=ro 挂载构成
纵深防御，写拦截测试验证 INSERT 被拒且文件行数不变。管理员可见信息止于表名与
字段，探针不读用户行，也没有把行数据送往分析员面的通道。

失败恢复：字段核查/打开失败抛 AdmissionError 且无 attach，旧版本继续服务；
attach 失败归一化为 RotationError 并清理残留别名，worker 队列不受影响；publish
中途失败靠事务 ROLLBACK 恢复旧视图并清理候选别名。三类失败后下一个正式版本
均验证可接入。

## 6. 观测与运行

EventLog 提供线程安全时间线（序号、相对时间、结构化 data），wait_for 只返回
调用之后的新事件。FaultInjection 支持 attach 前后/publish 前停顿与
fail_attach、fail_publish_mid 注入；publish_gate 提供确定性切换前窗口。

运行测试：

    .venv/bin/python -m unittest aiosqlite.tests.snapshot -v
    .venv/bin/python -m aiosqlite.tests

运行观察演示（四个场景、25 项检查，全过退出码 0）：

    .venv/bin/python -m aiosqlite.tests.snapshot_demo

## 7. 变更范围与取舍

新增 aiosqlite/snapshot.py（子系统）、aiosqlite/tests/snapshot.py（12 个
unittest）、aiosqlite/tests/snapshot_demo.py（观察脚本）、本设计文档；仅在
aiosqlite/tests/__init__.py 注册新测试模块。未改动 core.py 与 cursor.py 的
既有行为。方案沿用单 worker FIFO 模型以保证顺序可推理；旧别名在钉扎游标存活
期间保留挂载（ATTACH 不复制数据），以“已有游标一定读完”为优先安全语义。

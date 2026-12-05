.. _timeline-review:

本地时间线复核（事故取证）
==========================

huey.forensics 是一个离线、证据优先的 Huey 事故时间线复核子系统。
它面向“事故后只找回部分证据”的场景：Huey 信号/审计记录、调度列表、
撤销登记、部分结果库，以及后续补来的 worker 日志。它把任务重试、
重新排队、撤消和链式调用连接成可回指证据片段的时间线，并在二次补证时
按稳定结论 id 做局部更新。

该子系统是纯标准库的只读分析层：不连接 broker、不导入运行中的
Huey 消费者、不修改任何既有 Huey 源码行为；可以直接审阅导出的证据目录。

复核纪律
--------

引擎把以下纪律固化为稳定原因码与结论状态，报告中会逐条列出：

* R1_EVIDENCE_FIRST：每条结论都回指证据片段（fid 与 源文件:行/记录
  定位，外加 SHA-256 摘要）；没有证据的环节只列为缺口或候选。
* R2_PLANNED_NOT_COMPLETION：调度列表条目与 eta / planned_at /
  scheduled_at 只是计划时间；完成时间只取 complete/executed 实测信号或
  带可信时间戳的完成记录。
* R3_CANDIDATES_PER_KEY：同一个结果键允许并存多个候选；在被独立证据
  （例如完成日志中的结果摘要）印证前，不静默选定任一候选。
* R4_PENDING_DISCIPLINE：只看到出队与重排、缺少执行/完成证据的任务
  维持 execution_pending；不得把出队推断为已执行。
* R5_IDENTITY_STRICT：任务实例身份以 task_id 为准；任务名相同不等于
  同一实例，记录绝不按名称跨实例合并。
* R6_ATTRIBUTION：认定某个 worker 处理过保密件，需要 worker 身份与具体
  任务实例、保密件引用通过显式键同时可证；无关 worker 的同名任务记录只能
  判定为 same_name_unrelated。
* R7_INCREMENTAL：补证按批次并入只增不改的证据集；结论以稳定 id 局部
  更新，保留修订历史并输出 delta。

证据目录与输入格式
------------------

build 与 update 接受文件或目录；目录会递归收集 .jsonl / .json / .log /
.txt。来源类型按文件名与内容自动分类，也可在库 API 中显式指定：

.. list-table::
   :header-rows: 1
   :widths: 22 30 48

   * - 来源类型
     - 典型文件
     - 内容约定
   * - signal_log
     - signals.jsonl
     - 每行一个 Huey 信号或队列审计事件（signal/event 字段），如
       enqueued、dequeued、scheduled、executing、complete、error、
       retrying、revoked。
   * - schedule_list
     - schedule.json
     - JSON 数组，或含 entries/records/tasks 的对象；条目含 task_id、
       task_name、planned_at（或 eta）。
   * - result_store
     - results_partial_a.json
     - 结果库导出：{"records": [{key, task_id, value, result_digest}]}，
       也接受 {key: record} 映射或 JSONL。
   * - revocation_registry
     - revocations.jsonl
     - 撤销控制记录：action=revoke、revoke_key=r:<task_id>、
       revoke_once、revoke_until。
   * - worker_log
     - worker-short.log / worker-long.jsonl
     - JSON 行或纯文本日志；文本解析器识别 ISO 时间戳、key=value 字段、
       阶段关键词和 “Worker <id> (pid=N) on <host>” 横幅。
   * - manifest
     - manifest.json
     - 批次来源与补证说明，作为来源元数据片段保留。

字段别名是宽容的：时间支持 ts/timestamp/time/logged_at 与 epoch 秒/毫秒、
ISO-8601（含 Z 与偏移）；任务 id 支持 task_id/id/嵌套 task.id；worker
支持 worker_id/pid/host/process；关联支持 parent_task_id/root_task_id/
chain_id/correlation；保密件引用支持 item_id/doc_id 等字段以及载荷中的
CONF-YYYY-XXXX-NNN 模式。朴素时间按 Asia/Shanghai 解释。

命令行用法
----------

首次复核（生成 JSON 报告、Markdown 与可续跑状态）：

.. code-block:: shell

    python -m huey.forensics build \
        -i evidence/batch-1 \
        -o review/report.json \
        --md review/report.md \
        --state review/state.json \
        --case-id case-ds073

二次补证（并入新批次，局部更新报告并写出 delta）：

.. code-block:: shell

    python -m huey.forensics update \
        --state review/state.json \
        --add evidence/batch-2 evidence/batch-3 \
        -o review/report-final.json \
        --md review/report-final.md \
        --delta review/delta.json \
        --delta-md review/delta.md

内置规范案例演示（自动构造三批证据并校验全部纪律结论）：

.. code-block:: shell

    python -m huey.forensics demo --out /tmp/huey-timeline-demo
    python examples/timeline_review_demo.py --json

库 API
------

.. code-block:: python

    from huey.forensics import ReviewSession, render_markdown

    session = ReviewSession.start(["evidence/batch-1"], batch_id="batch-1",
                                  case_id="case-ds073")
    report = session.report
    print(render_markdown(report))

    delta = session.ingest_paths(["evidence/batch-2"], batch_id="batch-2")
    session.save_state("review/state.json")

    resumed = ReviewSession.load_state("review/state.json")
    delta3 = resumed.ingest_paths(["evidence/batch-3"], batch_id="batch-3")

报告中的每个 Finding 都有稳定 id（TS:<task_id>、RK:<key>、
CH:<parent>-><child>、RV:<revoke_key>、AT:<worker_key>::<item>、
GAP:<worker_key> 等）、状态（proven/pending/ambiguous/excluded）、
证据 fid 列表与修订历史；ReviewDelta 记录新增片段、新增/更新/消解的
结论与受影响主体。

任务状态机
----------

每个任务实例（以 task_id 为键）得到有序时间线节点与执行尝试，并归为：

* completed：观察到 complete 实测事件，completed_at 取该事件时间；
* revoked / canceled / expired：对应终态信号；
* failed：失败终态之后没有重试/重排证据；
* awaiting_retry：出现 retrying 并转入 scheduled/enqueued/requeued；
* execution_pending：缺少可闭合终态，原因码包括
  dequeue_and_requeue_without_execution、dequeue_without_execution_evidence、
  executing_without_terminal_evidence、
  result_candidate_without_completion_signal 等。

连接关系
--------

* 重试：retrying 节点连接其后的 scheduled（带计划 eta）或
  enqueued/requeued，并附带前一次失败终态证据；同一 task_id 的多次尝试
  在案卷内分段。
* 重新排队：显式 requeued 记录回连最近的 dequeued/interrupted/失败节点。
* 撤消：撤销登记的 r:<task_id> 或 task_id 与 revoked 信号双向印证；
  只有请求没有生效信号时列为未证实。
* 链式调用：子任务记录携带显式 parent_task_id/chain_id 且父实例存在时
  才断言 chain；仅时间相邻（默认 120 秒窗口）只进入 possible_chains
  候选，不作为事实。

Worker 归属判定
---------------

对每个 worker x 保密件组合给出判定：

* proven：worker 身份与具体任务实例、保密件引用由显式 id 连接，且有
  executing/complete/error 等执行侧证据；
* dequeued_only：只有出队类证据，只能认定取走任务；
* same_name_unrelated：同名任务属于另一 task_id/另一保密件/另一 worker
  记录，明确排除“该 worker 处理过此保密件”的推断；
* unproven：缺少可证连接。

专用 worker 日志文件内未逐行重复身份的任务行，会继承该日志来源的 worker
身份（横幅或文件名）；中央信号归档是多进程来源，不做这种继承，避免把
相邻进程的身份错配给无身份记录。

规范案例与需求对照
------------------

huey.forensics.case_data 内置与任务描述同构的三批证据，演示脚本的
19 项自检全部通过，关键结论包括：

* 保密件任务 1111...01 首批只有 enqueue/计划 08:05/dequeue（短 worker）
  与两个冲突结果候选，维持 execution_pending、结果键 ambiguous；
* 任务 2222...02 只有 dequeue + 人工 requeue，始终 execution_pending
  （原因码 dequeue_and_requeue_without_execution）；
* 任务 3333...03 的撤销登记与 revoked 信号连接，判定 revoked；
* 4444...04 -> 5555...05 凭显式 parent_task_id 判定链式调用；时间邻近的
  6666...06 只列为候选；
* 7777...07 经历失败、retrying、计划 09:00:33 调度、第二次失败，判定
  failed，计划时间未被当作完成；
* 第二批补来的 worker-long-9c21 同名任务 9999...09 关联的是另一件
  CONF-2026-1204-099，对本案 CONF-2026-1204-007 的归属判定为
  same_name_unrelated，T1 状态不变；
* 第三批找回的 worker-short-7f3a 文本日志片段包含 T1 的 executing 与
  08:06:38 complete（摘要与结果候选 A 印证），T1 局部更新为 completed，
  短 worker 对 CONF-2026-1204-007 的归属升级为 proven，其日志缺口在
  delta 中消解；
* 增量逐批构建与一次性合并全量构建的结论状态/id 完全一致，所有引用
  均可在证据索引中解析。

运行测试
--------

.. code-block:: shell

    .venv/bin/python runtests.py forensics
    .venv/bin/python -m unittest huey.tests.test_forensics -v
    ruff check huey/forensics huey/tests/test_forensics.py \
        examples/timeline_review_demo.py

边界与限制
----------

* 工具只陈述现有证据支持的结论；证据缺失导致的“执行未决”不等于证明
  任务在物理世界中没有执行。
* 时间戳解析依赖证据本身的时区标注；朴素时间按 Asia/Shanghai 解释。
* 关联推断以显式键为最高优先级；无键的时间/同名校验只产生候选或排除项，
  不会被写成已证事实。
* 结果候选的“印证”依赖摘要字段匹配；没有摘要时多个候选始终并存。

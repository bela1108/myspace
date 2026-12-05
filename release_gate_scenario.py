#!/usr/bin/env python3
"""
End-to-end acceptance scenario for the Huey config-version release gate.

Story (值班发布隔离):

1. The on-call engineer suspends new release work pinned to config version
   ``cfg-20261205-release``.  A finished parent from the new config still has
   its success callback sitting in the queue; that callback must be isolated
   at the execution checkpoint.
2. A restricted parent (new config) is enqueued and fails.  Its ``on_error``
   outbound and a separately submitted suspended external dispatch are both
   quarantined by the shared gate decision -- the error callback must not run
   as a substitute for the suspended outbound.
3. A public sibling on the old config (``cfg-20261120-stable``) runs and
   triggers its cleanup callback as usual.
4. Replaying an old task id reuses the archived message and preserves the
   parent/child relation; the old-config public refresh completes again.
5. Only after the version is approved do the quarantined actions run.

Run with the worker virtualenv (or any Python with the repo on sys.path):

    .venv/bin/python release_gate_scenario.py

The process exits 0 and prints ``SCENARIO PASS`` when every check holds.
"""

import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from huey.exceptions import TaskException
from huey.storage import MemoryStorage
from huey.contrib.release_gate import ConfigGate
from huey.contrib.release_gate import GatedHuey
from huey.contrib.release_gate import GateSpec
from huey.contrib.release_gate import ReleaseCoordinator
from huey.contrib.release_gate import drain_queue
from huey.contrib.release_gate import ROLE_CALLBACK
from huey.contrib.release_gate import ROLE_CLEANUP
from huey.contrib.release_gate import ROLE_ERROR
from huey.contrib.release_gate import ROLE_OUTBOUND
from huey.contrib.release_gate import ROLE_PARENT
from huey.contrib.release_gate import ROLE_REFRESH

CFG_OLD = 'cfg-20261120-stable'
CFG_NEW = 'cfg-20261205-release'


class CheckRunner(object):
    def __init__(self):
        self.checks = []

    def check(self, name, condition, detail=''):
        self.checks.append((name, bool(condition)))
        if condition:
            print('  [PASS] %s' % name)
        else:
            print('  [FAIL] %s%s' % (name,
                                     (' -- ' + detail) if detail else ''))

    def summary(self):
        failed = [name for name, ok in self.checks if not ok]
        return failed


def main():
    logging.getLogger('huey').addHandler(logging.NullHandler())
    checks = CheckRunner()
    events = []

    gate = ConfigGate()
    coordinator = ReleaseCoordinator(gate=gate)
    huey = GatedHuey(
        'release-gate-scenario',
        coordinator=coordinator,
        storage_class=MemoryStorage,
        utc=False,
        results=True)

    # -- Task graph ----------------------------------------------------

    @huey.task()
    def stale_release_parent():
        events.append(('stale-parent',))
        return 'stale-parent-result'

    @huey.task()
    def stale_outbound(payload):
        events.append(('stale-outbound', payload))

    @huey.task()
    def restricted_parent(release_id):
        events.append(('restricted-parent', release_id))
        raise RuntimeError('restricted release boom')

    @huey.task()
    def restricted_error_outbound(error):
        events.append(('restricted-error-outbound', str(error)))

    @huey.task()
    def release_dispatch(release_id):
        events.append(('release-dispatch', release_id))

    @huey.task()
    def public_refresh():
        events.append(('public-refresh',))
        return 'public-result'

    @huey.task()
    def public_cleanup(payload):
        events.append(('public-cleanup', payload))

    @huey.task()
    def legacy_refresh():
        events.append(('legacy-refresh',))
        return 'legacy-value'

    @huey.task()
    def legacy_cleanup(payload):
        events.append(('legacy-cleanup', payload))

    print('== Phase 1: 旧策略下跑完的新配置父任务，回调留在队里 ==')
    stale_parent = stale_release_parent.s(id='stale-parent-001')
    stale_parent.kwargs['gate'] = GateSpec(
        CFG_NEW, 'release', ROLE_PARENT, root_id='stale-rel').to_dict()
    stale_child = coordinator.wire(
        stale_parent, stale_outbound,
        gate=GateSpec(CFG_NEW, 'release', ROLE_CALLBACK,
                      root_id='stale-rel', action='pending outbound'))
    coordinator.submit_task(stale_parent)

    # Pump only the parent: its success callback is now a queued message.
    head = huey.dequeue()
    huey.execute(head)
    checks.check('已跑完的父任务执行完成',
                 ('stale-parent',) in events)
    checks.check('父任务的回调仍留在队列中',
                 huey.pending_count() == 1,
                 'pending=%s' % huey.pending_count())

    print('== Phase 2: 值班按配置版本挂起新发布 ==')
    gate.suspend(CFG_NEW, reason='on-call freeze for release config')

    restricted = restricted_parent.s('rel-038', id='restricted-parent-038')
    restricted.kwargs['gate'] = GateSpec(
        CFG_NEW, 'release', ROLE_PARENT, root_id='rel-038',
        action='restricted release parent').to_dict()
    error_child = coordinator.wire(
        restricted, restricted_error_outbound,
        gate=GateSpec(CFG_NEW, 'release', ROLE_ERROR, root_id='rel-038',
                      action='failure outbound'),
        on='error')

    suspended_dispatch = release_dispatch.s('rel-038')
    suspended_dispatch.kwargs['gate'] = GateSpec(
        CFG_NEW, 'release', ROLE_OUTBOUND, root_id='rel-038',
        action='suspended external dispatch').to_dict()

    sibling = public_refresh.s(id='public-sibling-038')
    sibling.kwargs['gate'] = GateSpec(
        CFG_OLD, 'public', ROLE_REFRESH, root_id='sib-038',
        action='old-config public refresh').to_dict()
    cleanup_child = coordinator.wire(
        sibling, public_cleanup,
        gate=GateSpec(CFG_OLD, 'public', ROLE_CLEANUP,
                      root_id='sib-038', action='cleanup'))

    dispatch_handle = coordinator.submit_task(suspended_dispatch)
    parent_handle = coordinator.submit_task(restricted)
    sibling_handle = coordinator.submit_task(sibling)

    checks.check('受限父任务仍被准入执行（便于观测失败）',
                 parent_handle.approved)
    checks.check('被挂起的外发在调度漏斗被隔离',
                 dispatch_handle.held and dispatch_handle.hold is not None)
    checks.check('公开兄弟任务不受挂起影响', sibling_handle.approved)

    print('== Phase 3: 排空队列（真实 Huey 执行路径） ==')
    drain_queue(huey)

    checks.check('受限父任务报错且只执行一次',
                 events.count(('restricted-parent', 'rel-038')) == 1,
                 str(events))
    try:
        parent_handle.get(blocking=False)
        parent_error = None
    except TaskException as exc:
        parent_error = str(exc)
    checks.check('结果句柄仍能读到父任务的失败结果',
                 parent_error is not None and 'restricted release boom'
                 in parent_error,
                 repr(parent_error))
    checks.check('错误回调没有替代被挂起的外发',
                 ('restricted-error-outbound', 'restricted release boom')
                 not in events,
                 str(events))
    checks.check('被挂起的外发没有执行',
                 ('release-dispatch', 'rel-038') not in events)
    checks.check('队里遗留的新配置回调被执行期守卫隔离',
                 ('stale-outbound', 'stale-parent-result') not in events)
    checks.check('公开兄弟任务照常完成刷新',
                 ('public-refresh',) in events)
    checks.check('兄弟任务照常触发清理回调',
                 ('public-cleanup', 'public-result') in events)

    held_summary = sorted(
        (entry.task_name, entry.point) for entry in coordinator.quarantine
        .entries())
    checks.check('隔离台账包含三处动作（遗留回调/错误回调/外发）',
                 held_summary == sorted([
                     ('stale_outbound', 'execution'),
                     ('restricted_error_outbound', 'schedule'),
                     ('release_dispatch', 'schedule'),
                 ]),
                 str(held_summary))
    checks.check('错误回调保留父关系',
                 coordinator.lineage.parent_of(error_child.id)
                 == restricted.id)
    checks.check('兄弟清理回调保留父关系',
                 coordinator.lineage.parent_of(cleanup_child.id)
                 == sibling.id)
    checks.check('队列已清空', huey.pending_count() == 0,
                 'pending=%s' % huey.pending_count())

    print('== Phase 4: 回放旧任务 id，保留父关系，旧配置公开刷新照常 ==')
    legacy_parent = legacy_refresh.s(id='legacy-refresh-old-id')
    legacy_parent.kwargs['gate'] = GateSpec(
        CFG_OLD, 'public', ROLE_REFRESH, root_id='legacy-1').to_dict()
    legacy_cleanup_child = coordinator.wire(
        legacy_parent, legacy_cleanup,
        gate=GateSpec(CFG_OLD, 'public', ROLE_CLEANUP,
                      root_id='legacy-1'))
    coordinator.submit_task(legacy_parent)
    drain_queue(huey)
    first_refresh_count = events.count(('legacy-refresh',))

    replay_handle = coordinator.replay('legacy-refresh-old-id')
    checks.check('回放使用原任务 id',
                 replay_handle.id == 'legacy-refresh-old-id')
    checks.check('旧配置回放决策为批准', replay_handle.approved)
    drain_queue(huey)

    checks.check('回放后旧配置公开刷新再次完成',
                 events.count(('legacy-refresh',)) == first_refresh_count + 1
                 and events.count(('legacy-refresh',)) == 2,
                 str(events))
    legacy_cleanup_runs = [e for e in events
                           if e == ('legacy-cleanup', 'legacy-value')]
    checks.check('回放保留父关系且清理链路同步重放',
                 len(legacy_cleanup_runs) == 2 and
                 coordinator.lineage.parent_of(
                     legacy_cleanup_child.id) == 'legacy-refresh-old-id',
                 str(legacy_cleanup_runs))

    print('== Phase 5: 批准配置版本后，被隔离动作按批准运行 ==')
    released = coordinator.approve_version(CFG_NEW)
    checks.check('批准后释放全部 3 条隔离记录',
                 len(released) == 3 and all(r.approved for r in released),
                 'released=%s' % len(released))
    drain_queue(huey)
    checks.check('遗留回调在批准后执行',
                 ('stale-outbound', 'stale-parent-result') in events)
    checks.check('错误回调在批准后执行',
                 ('restricted-error-outbound', 'restricted release boom')
                 in events)
    checks.check('外发在批准后执行',
                 ('release-dispatch', 'rel-038') in events)

    print('')
    print('事件序列:')
    for event in events:
        print('  - %r' % (event,))
    print('隔离记录:')
    for entry in coordinator.quarantine.entries():
        print('  - %s @%s [%s] %s' % (
            entry.task_name, entry.point, entry.status, entry.reason))

    failed = checks.summary()
    print('')
    if failed:
        print('SCENARIO FAIL: %d check(s) failed: %s'
              % (len(failed), ', '.join(failed)))
        return 1
    print('SCENARIO PASS: %d checks passed; gate isolation, replay '
          'lineage and public-lane cleanup all verified.'
          % len(checks.checks))
    return 0


if __name__ == '__main__':
    sys.exit(main())

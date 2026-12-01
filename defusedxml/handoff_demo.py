"""Deterministic archive-platform scenario for the handoff layer.

Reproduce the story behind :mod:`defusedxml.handoff`:

1. the DOM entry completes a safe parse and binds source summary, completion
   status and effective policy to a handoff;
2. the event entry re-parses the same source and reuses the one completed
   conclusion through :class:`~defusedxml.handoff.HandoffLedger`;
3. a truncated ("broken stream") sample still exposes its first nodes for
   preview;
4. the formal merge explicitly rejects the preview handoff, while the
   rejection carries the preview result;
5. policy binding keeps different safety policies from sharing a conclusion;
6. the defused security refusals still fire.

Run with::

    python -m defusedxml.handoff_demo
"""

from __future__ import absolute_import, print_function

from .common import DefusedXmlException
from .handoff import (
    HandoffLedger,
    HandoffRejected,
    dom_element_text,
    parse_handoff,
)

COMPLETE_ARCHIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<archive platform="档案平台" batch="20261202">
  <record id="rec-001"><title>第一批卷宗</title><pages>12</pages></record>
  <record id="rec-002"><title>第二批卷宗</title><pages>30</pages></record>
  <record id="rec-003"><title>第三批卷宗</title><pages>7</pages></record>
</archive>
"""

BROKEN_ARCHIVE_XML = """<?xml version="1.0" encoding="utf-8"?>
<archive platform="档案平台" batch="20261202">
  <record id="rec-001"><title>第一批卷宗</title><pages>12</pages></record>
  <record id="rec-002"><title>第二批卷宗</title><pages>30</pages></record>
  <record id="rec-003"><title>第三批卷宗</title><pages>7</pages></record>
  <record id="rec-004"><title>第四批卷宗</title>
"""

FORBIDDEN_ENTITY_XML = (
    '<!DOCTYPE archive [<!ENTITY bomb "' + "x" * 32 + '">]>'
    "<archive><record>&bomb;</record></archive>"
)


def _print_preview_nodes(handoff):
    for node in handoff.preview_elements("record"):
        title_nodes = node.getElementsByTagName("title")
        title = dom_element_text(title_nodes[0]) if title_nodes else ""
        print("    预览节点 {0}: title={1!r}".format(node.getAttribute("id"), title))


def run_demo():
    ledger = HandoffLedger()
    outcome = {}

    print("[1] DOM 入口完成安全解析，交接结果绑定源摘要/状态/策略")
    dom_handoff = parse_handoff(COMPLETE_ARCHIVE_XML, entry="dom")
    ledger.merge(dom_handoff)
    print("    status={0} complete={1}".format(dom_handoff.status.value, dom_handoff.complete))
    print(
        "    source={0} size={1}".format(dom_handoff.source.digest[:16], dom_handoff.source.size)
    )
    print("    policy={0}".format(dom_handoff.policy.fingerprint()))
    outcome["dom_status"] = dom_handoff.status.value

    print("[2] 事件入口复读同一源，复用同一份已完成结论")
    event_handoff = parse_handoff(COMPLETE_ARCHIVE_XML.encode("utf-8"), entry="events")
    reused = ledger.conclusion_for(event_handoff.source, event_handoff.policy)
    reuse_record = ledger.admit(event_handoff)
    print(
        "    event status={0} elements={1}".format(
            event_handoff.status.value, event_handoff.element_count
        )
    )
    print(
        "    复用同一结论对象: {0}; 登记动作: {1}".format(
            reused is dom_handoff, reuse_record.action
        )
    )
    outcome["reused_same_object"] = reused is dom_handoff
    outcome["reuse_action"] = reuse_record.action

    print("[3] 断流小样：前几个节点仍可打开并看见数据（仅预览）")
    preview = parse_handoff(BROKEN_ARCHIVE_XML, entry="dom")
    print("    status={0} error={1}".format(preview.status.value, preview.error))
    _print_preview_nodes(preview)
    outcome["preview_status"] = preview.status.value
    outcome["preview_record_ids"] = [
        node.getAttribute("id") for node in preview.preview_elements("record")
    ]

    print("[4] 正式合并：明确拒收预览交接")
    rejected = None
    try:
        ledger.merge(preview)
    except HandoffRejected as exc:
        rejected = exc
        print("    拒收异常: {0}".format(type(exc).__name__))
        print("    拒收原因: {0}".format(exc.reason))
        print(
            "    异常携带预览结果: {0}; 仍可读节点数: {1}".format(
                exc.handoff is preview,
                len(exc.handoff.preview_elements("record")),
            )
        )
    outcome["merge_rejected"] = isinstance(rejected, HandoffRejected)
    outcome["ledger_size_after_reject"] = len(ledger)

    print("[5] 有效策略绑定：forbid_dtd=True 形成不同策略键，不复用")
    strict = parse_handoff(COMPLETE_ARCHIVE_XML, entry="dom", forbid_dtd=True)
    strict_conclusion = ledger.conclusion_for(strict.source, strict.policy)
    print(
        "    strict policy={0}; 命中既有结论: {1}".format(
            strict.policy.fingerprint(), strict_conclusion is not None
        )
    )
    outcome["strict_policy_isolated"] = strict_conclusion is None

    print("[6] 安全解析边界不变：实体声明仍被明确拒绝")
    security_error = None
    try:
        parse_handoff(FORBIDDEN_ENTITY_XML)
    except DefusedXmlException as exc:
        security_error = type(exc).__name__
        print("    安全拦截: {0}".format(security_error))
    outcome["security_error"] = security_error

    print("完成：预览可读但不入库；完整且策略一致的结论才允许正式合并。")
    return outcome


def main():
    run_demo()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

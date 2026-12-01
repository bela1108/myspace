"""Human-readable (Chinese) audit report rendering."""

from __future__ import annotations

from .canonical import kid_label
from .model import AuditReport, Verdict

VERDICT_LABELS = {
    Verdict.COUNTED.value: "计入本次批准",
    Verdict.CRYPTO_INVALID.value: "密码学验签失败",
    Verdict.CRYPTO_ERROR.value: "COSE 处理错误",
    Verdict.SUPERSEDED_PAYLOAD.value: "签名指向已替换旧载荷",
    Verdict.UNKNOWN_KEY.value: "未知 KID/无公钥",
    Verdict.ROLE_NOT_GRANTED.value: "无此版角色授权",
    Verdict.GRANT_INACTIVE.value: "授权已失效/不覆盖本版",
    Verdict.DUPLICATE_ROLE.value: "重复角色冲突( fail-closed )",
}

ROLE_STATUS_LABELS = {
    "unambiguous": "唯一有效授权",
    "duplicate_conflict": "重复角色冲突",
    "no_active_grant": "无有效授权",
    "inactive_grant": "授权未生效",
    "unknown_identity": "身份未知",
}


def _yes_no(value) -> str:
    if value is True:
        return "是"
    if value is False:
        return "否"
    return "—"


def _short_digest(digest: str | None) -> str:
    if not digest:
        return "—"
    if digest.startswith("sha256:"):
        return "sha256:" + digest[len("sha256:"):][:12] + "…"
    return digest[:24]


def render_markdown(report: AuditReport) -> str:
    lines: list[str] = []
    decision = report.decision
    banner = "✅ 本次批准成立" if decision.approved else "⛔ 本次批准不成立"
    lines.append(f"# COSE 审批包离线责任核验报告")
    lines.append("")
    lines.append(f"**结论：{banner}**")
    lines.append("")
    lines.append(f"- 审批包：`{report.package_id}`")
    lines.append(f"- 当前版本：修订 {report.current_revision}（治理名册 `{report.policy_roster_version}`）")
    lines.append(f"- 当前载荷摘要：`{report.current_payload_digest}`")
    if report.expected_payload_digest is not None:
        lines.append(f"- 期望载荷摘要：`{report.expected_payload_digest}`（一致：{_yes_no(report.payload_digest_matches_expected)}）")
    lines.append(f"- 报告生成时间：{report.generated_at}")
    lines.append(f"- 核验引擎：`{report.engine} {report.engine_version}`（基于 pycose 现有验签之上的离线责任层）")
    integrity = report.ledger_integrity
    chain_text = "完整" if integrity.ok else f"断裂于 seq={integrity.broken_seq}：{integrity.error}"
    lines.append(f"- 历史账哈希链：{chain_text}（事件 {integrity.event_count} 条）")
    lines.append("")

    lines.append("## 1. 本次重发回包：逐条签名核验")
    lines.append("")
    lines.append("| # | 签署方 KID | 主体/团队 | 对当前载荷验签 | 绑定版本 | 角色状态 | 裁决 | 计入本次 |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for finding in report.findings:
        kid = f"`{kid_label(finding.kid_hex)}`"
        identity = finding.principal_id or "—"
        team = finding.team or "—"
        bound = f"rev {finding.bound_revision}" if finding.bound_revision is not None else (
            f"当前 rev {report.current_revision}" if finding.crypto_valid_current else "—")
        role_label = ROLE_STATUS_LABELS.get(finding.role_status, finding.role_status)
        verdict_label = VERDICT_LABELS.get(finding.verdict, finding.verdict)
        lines.append(
            f"| {finding.signer_index if finding.signer_index is not None else '—'} "
            f"| {kid} | {identity}/{team} "
            f"| {_yes_no(finding.crypto_valid_current)} "
            f"| {bound} | {role_label} | {verdict_label} "
            f"| {'**是**' if finding.counts_toward_current else '否'} |"
        )
    lines.append("")
    lines.append("### 签名裁决理由")
    for finding in report.findings:
        lines.append(f"- **{finding.finding_id}** `{finding.signature_ref[:30]}…` "
                     f"KID `{finding.kid_hex or '—'}` → `{finding.verdict}`")
        for reason in finding.reasons:
            lines.append(f"  - {reason}")
        if finding.receipt_ids:
            lines.append(f"  - 关联旧件回单：{', '.join(finding.receipt_ids)}"
                         f"（回单核验：{_yes_no(finding.receipts_valid)}）")
    lines.append("")

    lines.append("## 2. 本版批准角色槽裁决")
    lines.append("")
    lines.append("| 团队 | 角色 | 法定人数 | 名册解析 | 满足 | 计入签名 |")
    lines.append("|---|---|---|---|---|---|")
    for slot in report.slot_decisions:
        counted = ", ".join(slot.counted_finding_ids) or "—"
        lines.append(
            f"| {slot.team} | `{slot.role}` | {slot.quorum} | {slot.resolution} "
            f"| {'✅' if slot.satisfied else '❌'} | {counted} |"
        )
    lines.append("")
    for slot in report.slot_decisions:
        lines.append(f"- **{slot.team}/{slot.role}**：")
        for reason in slot.reasons:
            lines.append(f"  - {reason}")
    lines.append("")

    lines.append("## 3. 旧件回单核验（历史账）")
    lines.append("")
    if not report.receipt_checks:
        lines.append("无回单材料。")
    else:
        lines.append("| 回单 | 版本 | 回单 COSE 验签 | 声明一致 | 账链锚定 | 有效 |")
        lines.append("|---|---|---|---|---|---|")
        for receipt in report.receipt_checks:
            lines.append(
                f"| `{receipt.receipt_id}` | rev {receipt.revision} "
                f"| {_yes_no(receipt.cose_signature_valid)} "
                f"| {_yes_no(receipt.claims_consistent)} "
                f"| {_yes_no(receipt.ledger_linked)} "
                f"| {'✅' if receipt.valid else '❌'} |"
            )
        for receipt in report.receipt_checks:
            if receipt.detail:
                lines.append(f"- `{receipt.receipt_id}`：{receipt.detail}")
    lines.append("")

    lines.append("## 4. 历史版本回放（保留的账）")
    lines.append("")
    for revision in report.history:
        lines.append(f"### {revision.package_id} / 修订 {revision.revision}")
        lines.append(f"- 载荷摘要：`{revision.payload_digest}`")
        lines.append(f"- 归档件：`{revision.artifact}`；账事件 seq={revision.ledger_seq}")
        if revision.receipt_ids:
            lines.append(f"- 回单：{', '.join(revision.receipt_ids)}")
        for signer in revision.signers:
            if "decode_error" in signer:
                lines.append(f"- 解码失败：{signer['decode_error']}")
                continue
            lines.append(
                f"- 签署人 KID `{kid_label(signer.get('kid_hex'))}` "
                f"`{signer['signature_ref'][:28]}…` 归档载荷验签："
                f"**{_yes_no(signer['crypto_valid'])}**"
                + (f"（{signer['crypto_error']}）" if signer.get("crypto_error") else "")
            )
    lines.append("")

    lines.append("## 5. 最终责任结论")
    lines.append("")
    for reason in decision.reasons:
        lines.append(f"- {reason}")
    lines.append("")
    lines.append(f"- 满足角色槽：{decision.satisfied_slots}/{decision.required_slots}")
    lines.append(f"- 本次代表团队：{', '.join(decision.teams_represented) or '无'}")
    lines.append(f"- 计入本次批准的签名：{len(decision.counted_signature_refs)} 个")
    for ref in decision.counted_signature_refs:
        lines.append(f"  - `{ref}`")
    lines.append("")
    lines.append("> 说明：密码学验签通过只证明“签名者持有对应私钥且签名未被篡改”；"
                 "本次批准还要求签名绑定当前修订载荷、签署人具备该版唯一有效的团队角色授权，"
                 "且历史账链完整。技术上可验签的签名（如重复角色密钥）仍可能无法凑齐本次批准。")
    lines.append("")
    return "\n".join(lines)

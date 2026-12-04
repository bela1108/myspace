"""Render the reconciliation report as a Chinese plain-text audit report."""

from __future__ import annotations


def _locator(evidence: dict) -> str:
    return (
        f"pgid={evidence.get('page_pgid')} "
        f"page_off=0x{int(evidence.get('page_offset', 0)):x} "
        f"elem#{evidence.get('element_index')} "
        f"key_off=0x{int(evidence.get('key_offset', 0)):x} "
        f"val_off=0x{int(evidence.get('value_offset', 0)):x}"
    )


def _party_line(party: dict) -> str:
    path = party.get("path_text") or party.get("bucket_path") or "?"
    role = party.get("role", "?")
    pgid = party.get("root_pgid")
    root_off = party.get("root_offset")
    root_desc = f" root_pgid={pgid}@0x{int(root_off or 0):x}" if pgid is not None else ""
    return f"[{role}] {path}{root_desc}"


def _section(title: str) -> list[str]:
    bar = "=" * 72
    return ["", bar, title, bar]


def render_text_report(report: dict) -> str:
    lines: list[str] = []
    lines.append("bbolt 镜像复核报告 (mirror review)")
    lines.append(f"schema={report['schema_version']}  generated_at={report['generated_at']}")

    inputs = report["inputs"]
    for role in ("previous", "current"):
        info = inputs[role]
        meta = info["meta"]
        lines.append(
            f"输入 {role}: {info['path']}  size={info['file_size']}  "
            f"sha256={info['file_sha256'][:16]}...  pages={info['page_count']} "
            f"page_size={meta['page_size']} txid={meta['txid']} root_pgid={meta['root_root_pgid']}"
        )

    summary = report["summary"]
    lines += _section("一、复核结论")
    lines.append(report["verdict"]["headline"])
    lines.append("")
    lines.append(
        f"桶数量: 前份 {summary['previous_named_buckets']} / 重建后 {summary['current_named_buckets']}; "
        f"记录数: {summary['previous_records']} / {summary['current_records']}"
    )
    lines.append(
        f"已确认整桶挪动 {summary['confirmed_bucket_moves']} 组; "
        f"同路径锚点 {summary['confirmed_bucket_unchanged']} 组; "
        f"未决关系 {summary['unresolved_relations']} 条 "
        f"(同名冲突 {summary['unresolved_bucket_name_collisions']}, "
        f"部分镜像 {summary['unresolved_partial_mirrors']}, "
        f"同键异值 {summary['unresolved_record_key_collisions']})"
    )
    lines.append(f"页级偏移回读核验: {'全部通过' if summary['evidence_verification_ok'] else '存在不一致'}")

    lines += _section("二、已确认对应关系 (记录身份完全一致)")
    for rel in report["relations"]:
        if rel["status"] != "confirmed":
            continue
        lines.append(f"")
        lines.append(f"{rel['id']}  {rel['kind']}  依据={rel['match_basis']}")
        lines.append(f"  A {_party_line(rel['previous'])}")
        lines.append(f"  B {_party_line(rel['current'])}")
        lines.append(f"  处置: {rel['disposition']}")
        if "structure" in rel:
            structure = rel["structure"]
            lines.append(
                f"  直接记录一致; 子桶 前={structure['previous_direct_child_buckets']} "
                f"后={structure['current_direct_child_buckets']}"
            )
            if structure.get("explained_by_relations"):
                lines.append(f"  子桶相关对应关系: {', '.join(structure['explained_by_relations'])}")
        for link in rel.get("record_links", []):
            lines.append(f"  - 记录 {link['key']}  identity={link['identity'][:12]}... 一致={link['identity_equal']}")
            lines.append(f"      原证据: {_locator(link['previous']['evidence'])}")
            lines.append(f"      新证据: {_locator(link['current']['evidence'])}")

    lines += _section("三、未决关系 (独立保留, 不做合并)")
    for rel in report["relations"]:
        if rel["status"] != "unresolved":
            continue
        lines.append("")
        lines.append(f"{rel['id']}  {rel['kind']}")
        if "path_text" in rel.get("previous", {}):
            lines.append(f"  A {_party_line(rel['previous'])}")
            lines.append(f"  B {_party_line(rel['current'])}")
            comparison = rel.get("comparison", {})
            if comparison:
                signals = []
                if comparison.get("same_bucket_name"):
                    signals.append("同名")
                if comparison.get("shared_record_count"):
                    signals.append(f"相同记录x{comparison['shared_record_count']}")
                if comparison.get("divergent_key_count"):
                    signals.append(f"同键异值x{comparison['divergent_key_count']}")
                lines.append(f"  信号: {', '.join(signals) or '无'}; 处置: {rel.get('disposition')}")
                for shared in comparison.get("shared_identical_records", []):
                    lines.append(f"  * 完全相同记录 {shared['key']} ({shared['identity'][:12]}...)")
                    lines.append(f"      A {_locator(shared['previous_evidence'])}")
                    lines.append(f"      B {_locator(shared['current_evidence'])}")
                for divergent in comparison.get("same_key_divergent_values", []):
                    lines.append(f"  ! 同键异值 {divergent['key']}")
                    lines.append(f"      A sha256(value)={divergent['previous_value_sha256'][:16]} {_locator(divergent['previous_evidence'])}")
                    lines.append(f"      B sha256(value)={divergent['current_value_sha256'][:16]} {_locator(divergent['current_evidence'])}")
                if comparison.get("previous_only_keys"):
                    lines.append(f"  仅前份有的键: {comparison['previous_only_keys']}")
                if comparison.get("current_only_keys"):
                    lines.append(f"  仅重建后有的键: {comparison['current_only_keys']}")
            if rel.get("related_relation_ids"):
                lines.append(f"  关联关系: {', '.join(rel['related_relation_ids'])}")
        else:
            prev_party = rel["previous"]
            curr_party = rel["current"]
            lines.append(f"  A [{prev_party.get('role')}] {prev_party.get('bucket_path')} key={prev_party.get('key')}")
            lines.append(f"      {_locator(prev_party['evidence'])}")
            lines.append(f"  B [{curr_party.get('role')}] {curr_party.get('bucket_path')} key={curr_party.get('key')}")
            lines.append(f"      {_locator(curr_party['evidence'])}")
            lines.append(f"  处置: {rel.get('disposition')}")
        lines.append(f"  说明: {rel.get('reason', '')}")

    lines += _section("四、同名桶分组 (按名不合并, 按身份对应)")
    for group in report["name_groups"]:
        if group["occurrence_count"] < 2 and not group["exact_identity_edges"]:
            continue
        lines.append(f"")
        lines.append(f"桶名 `{group['name']}`  出现 {group['occurrence_count']} 次, 不同记录指纹 {group['distinct_record_fingerprints']} 个")
        for occurrence in group["occurrences"]:
            lines.append(
                f"  - [{occurrence['role']}] {occurrence['path_text']} "
                f"records={occurrence['record_count']} root_pgid={occurrence['root_pgid']} "
                f"fp={occurrence['fingerprint'][:12]}"
            )
        for edge in group["exact_identity_edges"]:
            lines.append(f"  = 身份对应 {edge['relation_id']}: {edge['previous_path']} == {edge['current_path']}")
        for edge in group["unresolved_edges"]:
            lines.append(f"  ? 未决关联 {edge['relation_id']} ({edge['kind']}): {edge['previous_path']} <-> {edge['current_path']}")

    lines += _section("五、页级证据台账 (pgid -> 文件偏移)")
    for role in ("previous", "current"):
        lines.append(f"")
        lines.append(f"{role}:")
        for page in report["page_ledger"][role]:
            lines.append(
                f"  pgid={page['pgid']:>3} offset=0x{page['offset']:06x} "
                f"id={page['header_id']:>3} flags={page['flags_name']:<9} count={page['count']:<3} overflow={page['overflow']}"
            )

    lines += _section("六、证据追查方法")
    lines.append("- 普通页文件偏移 = pgid * page_size; 叶元素数组紧随 16 字节页头, 每个 leafPageElement 16 字节。")
    lines.append("- 键的文件偏移 = element_offset + element.pos; 值紧随键后, 长度由 vsize 给出。")
    lines.append("- 报告中每条记录/关系都携带上述偏移; 可用 `dd`/十六进制工具或 mirror_review 的证据核验逐条回放。")
    lines.append("- JSON 完整报告含 buckets[].records[].evidence 与 record_identity_index, 可程序化追查。")
    lines.append("")
    return "\n".join(lines)

# 旧公告清洗离线对照

该工具用 Bleach 的 `Cleaner` 重做历史公告清洗，并用
`bleach.html5lib_shim.BleachHTMLSerializer` 对 HTML 片段做确定性解析/序列化，
形成可重复、无网络依赖的离线对照。

## 证据三态

- `recreatable`（可重做清洗）：原文、清洗配置、公布副本齐全，输出完整结论。
- `published_only`（只能重看公布副本）：原文缺失或已收起，只核对仍公开的
  可见文本与旧公告链接，不给完整清洗结论。
- `config_missing`（配置声明缺失）：缺少重建 `Cleaner` 所需配置，不给完整结论。

## 渲染分类

- `render_equivalent`：重清洗结果与原文的实际渲染视图一致；序列化字节差异
  （如属性引号、HTML 注释）不会改变结论。
- `render_changed`：可见文本、功能性属性（如 `href`）或呈现属性（如 `style`）
  的实际渲染结果发生变化。
- `render_unknown`：证据不完整，无法判定。

## 脱敏边界

报告只公开公布副本中仍可见的普通字符与链接。原文中被收起的文本、注释和
属性值不会出现在 JSON/Markdown 报告中；这些证据只以标签名、属性名、计数和
SHA-256 指纹表示。

## 运行

```bash
.venv/bin/python -m announcement_audit.cli \
  --input announcement_audit/data/announcement_records.json \
  --json-output reports/announcement_audit.json \
  --markdown-output reports/announcement_audit.md
```

重复运行会得到字节一致的 JSON 与 Markdown，可直接用 SHA-256 复核。

# 旧公告清洗离线对照报告

## 方法与证据口径

- 清洗器：Bleach 6.4.0 的 `bleach.sanitizer.Cleaner`。
- HTML serializer：`bleach.html5lib_shim.BleachHTMLSerializer`，先解析片段再做确定性序列化。
- 变更按实际渲染结果分类：比较渲染视图（可见文本、呈现属性、链接等功能性属性），不按原始字节差异下结论。
- 可重做清洗：原文、清洗配置、公布副本三者齐全，报告给出完整结论。
- 只能重看公布副本：原文已被收起或删除，仅核对仍公开的可见文本与旧公告链接。
- 配置声明缺失：缺少可重建 Cleaner 的配置，不出具完整结论。
- 从原文被收起的内容不重新公开；仅报告标签名/属性名、计数与 SHA-256 指纹。

## 汇总

- 输入文件：`announcement_audit/data/announcement_records.json`（SHA-256：`bd62df9b413a4cd0b2851d6c7c1282be075b8b7890a5d4feba2311dd7c99a25d`）
- 记录总数：2
- 只能重看公布副本：1 条
- 可重做清洗：1 条
- 实际渲染改变：1 条
- 证据不足，无法判定：1 条

## 逐条对照

### 记录 ann-2024-03-complete

- 证据状态：可重做清洗
- 完整结论：是
- 渲染分类：实际渲染改变
- 旧公告链接：`https://announce.example.com/old/2024-03`
- 公布副本规范化指纹：`8a686708875b3b6be65236a30fe29b64ee9aba7486dd3ca23ab90f7c1d498d59`
- 公布副本渲染视图指纹：`01f99616a39f5b9c161b5ff48ee505eb99cb167a12db83aa02cd2f37c799b3aa`
- 可核对链接：`https://announce.example.com/old/2024-03`
- 仍可见的普通字符：2024 年 3 月维护公告：系统将于周三凌晨升级。

详情见 旧版说明；旧入口。
滚动提示：请提前保存草稿
联系：admin@example.com

- 原文指纹（不公开原文）：`864aba7678d8376bae89f6ffdcd0e0f1c359c2d05b274c2e4cbde39c9b752312`
- 重清洗结果指纹：`d2c3ec7197e860104795740fbbed07aedfadc48beeadbd0572689ab33e6c4eee`
- 重清洗渲染视图指纹：`01f99616a39f5b9c161b5ff48ee505eb99cb167a12db83aa02cd2f37c799b3aa`
- 与公布副本：序列化字节 不同；实际渲染 一致。
- 声明配置：tags=['a', 'abbr', 'acronym', 'b', 'blockquote', 'code', 'em', 'i', 'li', 'ol', 'strong', 'ul']，protocols=['http', 'https', 'mailto']，strip=True，strip_comments=True
- 被移除标签（名称=数量，不含标签内容）：marquee=1, p=2, span=1
- 被移除属性（名称=数量，不含属性值）：data-internal=1, data-trace=1, href=1, style=1
- 被移除 HTML 注释数：1
- 属性移除对渲染的影响：functional_render_change=1, render_neutral=2, visual_render_change=1

### 记录 ann-2024-03-source-collapsed

- 证据状态：只能重看公布副本
- 完整结论：否
- 渲染分类：证据不足，无法判定
- 旧公告链接：`https://announce.example.com/old/2024-03/archive-copy`
- 公布副本规范化指纹：`da1f400419f9753cb3a880d85eea94342346e472d3daae95702a3db45ca0e956`
- 公布副本渲染视图指纹：`01f99616a39f5b9c161b5ff48ee505eb99cb167a12db83aa02cd2f37c799b3aa`
- 可核对链接：`https://announce.example.com/old/2024-03`
- 仍可见的普通字符：2024 年 3 月维护公告：系统将于周三凌晨升级。

详情见 旧版说明；旧入口。
滚动提示：请提前保存草稿
联系：admin@example.com

- 限制：原文不可得；只能复查仍公布的副本，无法重做历史清洗。


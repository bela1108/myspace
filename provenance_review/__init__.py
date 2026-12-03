"""密钥发现来源关系与案件重审工具（provenance review）。

本包在 detect-secrets 的 PotentialSecret 发现对象与 baseline 读写能力之上，
搭配调用方提供的构建清单（build manifest），把一条历史线索、源文件发现与
发布工件发现关联为可人工核实的来源关系。

安全约束：案件记录、报告与日志只保存 detect-secrets 的 hashed_secret
摘要、文件 SHA-256 与路径/行号等元数据，绝不保存密钥明文，也不嵌入工件内容。
"""

__version__ = "1.0.0"

CASE_SCHEMA = "provenance-case/v1"
MANIFEST_SCHEMA = "provenance-build-manifest/v1"
REVIEW_SCHEMA = "provenance-review/v1"

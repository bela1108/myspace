# 离线取证切片查询（forensic_slice）

基于仓库内 pypcapfile 构建的离线取证切片工具。面向“两个隔离实验网段分别
录制、出现相同虚构会话编号与重叠时间”的事故资料，保证切片在文件拼接、
过滤、抽样之后仍能证明每条记录来自哪个采集点、处于什么边界、位于原始
记录的什么位置。所有结论只来自本地离线 pcap 样例与采集说明，不访问网络。

## 需求到实现的对应

- 切片身份三要素：采集点 collection_point、边界 boundary（查询时间窗 +
  候选/结果时间跨度 + 记录序号/偏移范围）、原始记录位置 RecordLocation
  （来源清单 ID、原始文件路径、1-based 记录序号、记录头字节偏移；拼接
  容器另附 physical_source_path / physical_offset / 段坐标与
  canonical_source_id）。身份哈希 slice_id 由这些字段与查询指纹确定性生成。
- 拼接/过滤/抽样不丢来源：记录对象在整条流水线中携带不可变 location 与
  provenance；抽样只设置 selection_rank，绝不把原始记录序号改写为 1..k。
  导出的切片 pcap 逐记录保留原始帧与记录头，sidecar JSON 给出输出序号到
  原始位置的映射。
- 遗漏采集点不推断唯一来源：采集点只来自清单 collection_manifest.json 的
  声明或 CLI/API 显式映射（--map / collection_points）。无可靠归属的记录
  归入 collection_point=null 的独立切片并触发 unattested-source 歧义；
  同一会话号出现在多个采集点时触发 cross-point-session 歧义，结果按点
  拆成多个切片，unique_source_inferred 恒为 false。
- 相同载荷不跨网段合会话：分组键为 (collection_point, session_id)。
  即使两段的 SES-FIC-0001 载荷字节完全相同，也生成不同 slice_id、不同
  来源位置的切片；引擎只在报告中记录 payload 碰撞/歧义，不做跨点合并。
- 镜像副本可明确关联：清单声明 mirror_of/origin_source_id 且离线 SHA-256
  核验（声明哈希=文件哈希，镜像与原件字节一致）后，MirrorAssociation
  verified=true，镜像记录并入同一 capture_group，但保留各自文件位置与
  copy_role=mirror 标记；核验失败则不关联并告警。

## 模块结构

~~~text
forensic_slice/
  model.py        身份/报告数据模型、确定性 JSON 与指纹
  manifest.py     采集清单加载与校验（可靠采集说明）、清单自动发现
  pcap_source.py  pypcapfile 读取、记录偏移计算、朴素拼接分段、
                  Ethernet/IPv4/TCP/UDP 解码、会话号提取
  corpus.py       来源注册、归属解析、分段哈希回配、镜像核验、记录装配
  sampling.py     确定性抽样（all/head/systematic/random/fraction）
  query.py        查询引擎：标注->流扩展->过滤->歧义->点过滤->分组->抽样->身份
  export.py       报告 JSON、切片 pcap + provenance sidecar、合并 pcap
  scenario.py     双网段离线场景确定性生成器
  cli.py          命令行：build-samples/inspect/verify/query/concat
  __main__.py     python -m forensic_slice 入口
tests/            29 个 pytest 不变量/端到端测试
scripts/build_scenario_samples.py  生成样例的薄包装
samples/forensic_scenario/         生成的离线事故样例与演示产物
~~~

## 生成样例

~~~bash
python -m forensic_slice build-samples
# 默认写入 samples/forensic_scenario；也可指定目录：
python -m forensic_slice build-samples --out /path/to/scenario
~~~

样例包含两个隔离网段（CP-ALPHA / CP-BRAVO）、相同虚构会话号
SES-FIC-0001 与重叠时间、跨网段字节相同载荷、CP-ALPHA 的已验证镜像、
一个无采集说明文件、一个 alpha+bravo 朴素拼接文件，以及带 SHA-256 的
collection_manifest.json。详见 samples/forensic_scenario/README.md。

## 命令行用法

~~~bash
# 查看来源、归属与镜像关联
python -m forensic_slice inspect \
  --manifest samples/forensic_scenario/collection_manifest.json

# 校验清单哈希与镜像关系（全部通过退出码 0）
python -m forensic_slice verify \
  --manifest samples/forensic_scenario/collection_manifest.json

# 核心查询：不指定采集点 -> 按点拆分 + 歧义报告，导出切片产物
python -m forensic_slice query \
  --manifest samples/forensic_scenario/collection_manifest.json \
  --session SES-FIC-0001 \
  --out samples/forensic_scenario/query_output

# 只查 CP-ALPHA（镜像记录随同一采集点切片出现），等距抽 3 条
python -m forensic_slice query \
  --manifest samples/forensic_scenario/collection_manifest.json \
  --session SES-FIC-0001 --point CP-ALPHA \
  --sample systematic:3 \
  --out samples/forensic_scenario/alpha_sample

# 时间边界（epoch 秒或 ISO-8601；end 默认半开 [start,end)）
python -m forensic_slice query --manifest <manifest.json> \
  --session SES-FIC-0001 \
  --start 2026-12-05T08:00:00+08:00 --end 2026-12-05T08:00:50+08:00

# 额外 pcap（可为朴素拼接）与显式采集点映射
python -m forensic_slice query \
  --manifest <manifest.json> \
  --pcap /path/to/stitched.pcap \
  --map /path/to/export.pcap=CP-EXT-01 \
  --session SES-FIC-0001

# 合并多个 pcap 并输出输出序号->原始位置的溯源映射
python -m forensic_slice concat a.pcap b.pcap \
  --out merged.pcap --provenance merged_provenance.json

# 有歧义时以退出码 3 结束（便于自动化巡检）
python -m forensic_slice query --manifest <manifest.json> \
  --session SES-FIC-0001 --report report.json --fail-on-ambiguity
~~~

查询结果目录包含 slice_report.json，以及每个切片的
SL-<id>.pcap 与 SL-<id>.provenance.json；后者逐条给出 output_index、
原始 location、provenance、流五元组、会话提取方式与帧/载荷 SHA-256。
不传 --out/--report 时报告 JSON 打印到标准输出。

### 采样规格

- all：全部候选（默认）
- head:N：规范顺序前 N 条
- systematic:N：等距抽取 N 条（确定性）
- random:N[:SEED]：种子随机抽 N 条（默认种子 20261206）
- fraction:F[:SEED]：按比例抽取 ceil(F*N)

采样在每个 (采集点, 会话) 切片内进行，随机模式的种子按切片键派生，
同一规格重复查询得到相同 slice_id 与记录顺序。

## Python API

~~~python
from forensic_slice.manifest import CollectionManifest
from forensic_slice.corpus import build_corpus
from forensic_slice.query import ForensicQueryEngine
from forensic_slice.model import QuerySpec, SampleSpec
from forensic_slice.export import write_query_outputs

manifest = CollectionManifest.load("samples/forensic_scenario/collection_manifest.json")
corpus = build_corpus(manifest=manifest)  # 载入清单全部来源并装配溯源
report = ForensicQueryEngine(corpus).query(
    QuerySpec(session_id="SES-FIC-0001", sample=SampleSpec(mode="systematic", n=5))
)
for slice_item in report.slices:
    print(slice_item.identity.slice_id,
          slice_item.identity.collection_point,
          slice_item.identity.boundary.selected_record_count)
write_query_outputs(report, "out")
~~~

也可以只用离线文件 + 显式映射，不提供清单：

~~~python
corpus = build_corpus(
    paths=["captures/segment_a.pcap", "captures/segment_b.pcap"],
    explicit_mappings={"/abs/path/segment_a.pcap": "CP-ALPHA"},
)
~~~

## 采集清单格式（可靠采集说明）

~~~json
{
  "schema": "forensic-collection-manifest/1",
  "sources": [
    {
      "source_id": "src-alpha-cpa",
      "path": "pcaps/segment_alpha_cpA.pcap",
      "collection_point": "CP-ALPHA",
      "collection_point_label": "网段 A 采集点",
      "capture_id": "CAP-CP-ALPHA-20261205",
      "role": "primary",
      "sha256": "<文件 SHA-256>",
      "custody_note": "采集/保管说明"
    },
    {
      "source_id": "src-mirror-alpha",
      "path": "pcaps/mirror_alpha_copy.pcap",
      "collection_point": "CP-ALPHA",
      "capture_id": "CAP-CP-ALPHA-20261205",
      "role": "mirror",
      "mirror_of": "CAP-CP-ALPHA-20261205",
      "origin_source_id": "src-alpha-cpa",
      "sha256": "<与原件相同>",
      "custody_note": "镜像副本与核验说明"
    }
  ]
}
~~~

path 相对于清单文件所在目录解析；collection_point 为 null 表示该来源
没有可靠采集点归属。镜像关联必须同时满足清单声明可解析、声明哈希与
实际文件一致、镜像与来源文件字节哈希一致。

## 会话号提取

默认按优先级识别：SESSION-ID: / session id= 等键值、SES-xxxx 形态令牌、
中文“会话编号:”。可用 --session-regex 提供带一个捕获组的自定义正则。
标记包所在的双向 TCP/UDP 流（规范化五元组，按端点排序）中的握手与
ACK 包会通过流扩展归入同一会话，session_attribution 标记为
payload-marker 或 flow-expansion。

## 测试与验证

~~~bash
python -m pytest tests -q          # 29 个测试，覆盖全部不变量与 CLI 端到端
python -m pcapfile.test             # 上游 pypcapfile 自测仍通过
~~~

测试使用 tmp_path 即时生成场景，不依赖仓库内二进制样例；其中包括：
偏移/帧字节回读、朴素拼接分段与哈希回配、三点拆分、相同载荷不跨点合并、
显式点查询与镜像核验、篡改镜像关联失败、无清单显式映射、抽样位置保真与
确定性、导出 pcap 与 sidecar 逐帧一致、concat 合并映射等。

## 边界说明

- 工具只解析经典 libpcap（magic 兼容微秒/纳秒、大小端）与 Ethernet/IPv4/
  TCP/UDP；不解析 pcapng，不做重组或解密。
- 采集点归属是证据元数据问题：工具不会根据载荷内容、文件名或时间重叠
  猜测来源；元数据缺失时显式保留歧义。
- 所有输出均来自离线样例；代码中没有任何网络调用。

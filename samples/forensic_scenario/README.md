# 离线取证场景：双隔离网段的虚构会话

本目录由 forensic_slice.scenario.build_scenario 确定性生成，全部流量为
标准库构造的合成 Ethernet/IPv4/TCP 帧，仅用于离线验证取证切片规则。
解析统一使用仓库内的 pypcapfile（pcapfile.savefile.load_savefile）。

## 目录内容

~~~text
collection_manifest.json                         可靠采集说明（采集点/角色/SHA-256/保管说明）
pcaps/segment_alpha_cpA.pcap                     网段 A 录制，采集点 CP-ALPHA（12 条记录）
pcaps/segment_bravo_cpB.pcap                     网段 B 录制，采集点 CP-BRAVO（10 条记录）
pcaps/mirror_alpha_copy.pcap                      CP-ALPHA 原始录制的逐字节镜像（12 条，SHA 与原件相同）
pcaps/segment_unattested.pcap                    无可靠采集说明的导出文件（5 条，collection_point 为空）
stitched/alpha_bravo_naive_concat.pcap           alpha+bravo 整文件二进制相接（含两个 pcap 全局头，22 条）
query_output/                                    一次 SES-FIC-0001 查询的报告与切片产物
~~~

## 场景中的关键陷阱

- 两个隔离网段都出现虚构会话号 SES-FIC-0001，时间窗口重叠
  （锚点 2026-12-05T00:00:00Z，即北京时间 08:00；alpha 数据在 +11s，
  bravo 数据在 +101s，unattested 在 +501s）。
- alpha 与 bravo 的 SES-FIC-0001 各有一个载荷字节完全相同的数据帧
  （标记 PAYLOAD-BLOB: DUP-BLOB-7F3A9C21），但 MAC/IP/端口/序列号不同。
  相同载荷不构成跨网段会话；会话键是（采集点, 会话号）。
- mirror_alpha_copy.pcap 是带可靠采集说明的镜像：清单声明
  mirror_of=CAP-CP-ALPHA-20261205、origin_source_id=src-alpha-cpa，
  且文件 SHA-256 与 alpha 原件一致，因此可明确关联到 CP-ALPHA。
- segment_unattested.pcap 同样携带 SES-FIC-0001，但清单中
  collection_point 为 null；工具不得从载荷或文件名推断来源。
- stitched/...concat.pcap 是朴素拼接：分段器识别两个 pcap 全局头，
  两段 SHA-256 分别与 alpha/bravo 原件一致，从而把拼接文件中的每条
  记录回溯到原始采集文件的记录序号与字节偏移。

## 重新生成

~~~bash
python -m forensic_slice build-samples --out samples/forensic_scenario
python scripts/build_scenario_samples.py samples/forensic_scenario
~~~

## 快速验证

~~~bash
python -m pytest tests -q
python -m forensic_slice verify --manifest samples/forensic_scenario/collection_manifest.json
python -m forensic_slice query \
  --manifest samples/forensic_scenario/collection_manifest.json \
  --session SES-FIC-0001 \
  --out samples/forensic_scenario/query_output
~~~

不带 --point 查询 SES-FIC-0001 时，报告包含三个互相独立的切片：
CP-ALPHA（15 条候选，含 alpha 原件、已验证镜像、拼接回配段各一份）、
CP-BRAVO（10 条，含原件与拼接回配段）、未归属（5 条）；同时给出
cross-point-session 与 unattested-source 两类歧义，
unique_source_inferred=false；镜像关联 verified=true。

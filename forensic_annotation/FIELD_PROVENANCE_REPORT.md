# pcap 字段溯源标注备忘录：pypcapfile 解析与表格出档之间

- 任务背景：采样同事交来经批准过滤的 pcap 片段；小片段中可见部分协议字段，但随档表格里“补写的显示列”未说明出处。
- 标注位置：pypcapfile 完成字节解析之后、表格出档之前，新增一层“来源标注”，对每个字段/显示列判定为三类之一：**物理读到**、**解释规则派生**、**资料缺失**。
- 工作区：ds20261205-myspace-py140-059（pypcapfile 0.12.1 快照，上游提交 0aeb29ed29cb4dd7318ab2f1bfdd98c5b8236a6f）。
- 生成时间：2026-12-06（Asia/Shanghai）；全部数值由 forensic_annotation/provenance.py 从样本字节重新解出，并与 pypcapfile 对象逐字段交叉核验。

## 一、结论速览（采信裁定）

1. 证据集合共 3 个文件、30 个帧记录（pcap 内 28 帧 + 2 个裸片段），标注台账 1765 条字段记录：物理读到 894 条、解释规则派生 838 条、资料缺失 33 条。
2. 对完整帧，标注器的 733 项字段比对与 pypcapfile 解析结果全部一致（mismatch=0）；pypcapfile 对 20 字节短帧的 TCP 解码如预期抛出 struct.error，该缺口由本标注层显式登记为“资料缺失”。
3. samples/ip.pkt 是恰好 20 字节的短帧：IPv4 固定头完整、校验和 0xc5bc 核验通过，网络层字段可用于**归档核对**；其 IP 声明总长度 64 字节，实读仅 20 字节，TCP 头 0 字节可得。
4. 该短帧表格行中任何 TCP 端口、序号、标志等传输层结果都没有本帧字节来源；凡被“补写”进表格的传输层结果，一律按未溯源回填处理，**不得作为身份采信依据**，也不得用完整参照帧 samples/full_frame_ip_tcp.pkt 的五元组跨帧回填。
5. 正式证词只采用“同一记录内来源充分的字段组合”；点分地址、MAC 串、标志命名、协议/端口名、校验和结论、HTTP 头、五元组等派生列可作参考与呈现，不能脱离直读字节单独定案。

## 二、证据集合与保管链

| 编号 | 文件（工作区相对路径） | 字节 | SHA-256（前 16 位） | 形态与角色 |
| --- | --- | --- | --- | --- |
| E1 | pcapfile/test/test_data/http_conversation.pcap | 4492 | ec2d10b9def4de36 | 经典 libpcap（小端 magic a1b2c3d4，版本 2.4，snaplen=262144，LINKTYPE_ETHERNET=1）；28 条记录，caplen 全部等于 origlen；完整 HTTP 会话，作为“经批准过滤的 pcap”主证据 |
| E2 | samples/ip.pkt | 20 | f27b7e42eea8c43d | 裸 IPv4 数据报短片段：只有完整 IPv4 固定头；与 pcapfile/test/test_data/ip.pkt 字节完全相同 |
| E3 | samples/full_frame_ip_tcp.pkt | 74 | 84a0338f450bb1eb | 完整 Ethernet+IPv4+TCP(SYN-ACK) 参照帧；与 pcapfile/test/test_data/full_frame_ip_tcp.pkt 字节完全相同 |

时间范围（E1，UTC）：2016-09-02T17:29:21.968466Z 至 2016-09-02T17:29:22.158670Z，与响应头 Date: Fri, 02 Sep 2016 17:29:21 GMT 吻合。

说明：工作区内不存在同事另交的 CSV/表格文件，因此“被补写的显示列”以本流水线自己的出档表为审计对象，并在第六节给出对任意外部补写列的通用审计规则。所有结论均可由第三节命令复现。

## 三、标注位置、方法与复现

数据流（标注层位于解析与出档之间）：

    pcap/裸片段字节
      -> pypcapfile：savefile.load_savefile（记录头/原始字节）与 Ethernet/IP/TCP 结构解析（参考解析）
      -> forensic_annotation/provenance.py：严格边界检查的逐层遍历 + 三分类台账 + 与 pypcapfile 交叉核验
      -> forensic_annotation/out/frame_table.csv（60 列 x 30 行表格出档）
      -> forensic_annotation/out/field_provenance.csv（1765 条字段级溯源台账）
      -> forensic_annotation/out/column_provenance.csv（60 个显示列的分类与规则字典）
      -> forensic_annotation/out/provenance_summary.json（计数、截断发现、核验与裁定）

三类字段的判定规则（对每个字段依次询问）：

1. **物理读到（physical_read）**：字段所需字节在捕获缓冲内真实存在，且仅按协议固定线格式解包（含 pcap 记录头四元组、MAC 字节、IP/TCP/UDP 头标量、标志位原比特）。对应 pypcapfile 的 struct 解包点，如 pcapfile/savefile.py:221（记录头小于 IIII）、pcapfile/protocols/linklayer/ethernet.py:20（!6s6sH）、pcapfile/protocols/network/ip.py:35（!BBHHHBBHII）、pcapfile/protocols/transport/tcp.py:31（!HHIIBBHHH）、pcapfile/protocols/transport/udp.py:27（!HHHH）。
2. **解释规则派生（rule_derived）**：值不是线路上的独立字段，而是对直读值施加具名确定性规则得到：端序解包后的格式化（u32 转点分，见 pcapfile/protocols/network/ip.py:83 的 parse_ipv4；MAC 冒号串）、位域命名（IP 标志 ip.py:44-45、TCP 标志掩码 tcp.py:39-44）、单位换算（IHL*4 得头长 ip.py:57；数据偏移高 nibble*4 得 TCP 头长 tcp.py:37）、长度算术与截断判定、RFC1071 校验和重算、协议号/端口查表（ip.py:106、ethernet.py:68）、时间戳换算、HTTP 文本解析、跨字段五元组组合。
3. **资料缺失（missing）**：字段所需字节超出实读范围（短帧截断、最小头不足）或该容器根本不提供（裸 .pkt 没有 pcap 记录头）。此时表格单元必须留空；若表格出现数值且无其他可追溯来源，即“补写列”，按未溯源回填处理。

关键库行为证据：pypcapfile 的 TCP 构造器直接对 packet[:20] 做 struct.unpack，短缓冲会抛 struct.error: unpack requires a buffer of 20 bytes，且 savefile._read_a_packet（pcapfile/savefile.py:230-235）没有捕获该异常——一个含短帧的 pcap 以 layers>0 加载会使整份捕获解析中断。本标注层改为逐字段边界检查，缺失即登记而非失败；同时仍调用 pypcapfile 对完整层做交叉核验。

复现命令（在工作区根目录）：

    .venv/bin/python forensic_annotation/run_annotation.py
    PYTHONPATH=. .venv/bin/python -m unittest forensic_annotation.test_provenance -v
    .venv/bin/python -m pcapfile.test

本次结果：标注工具 9 个测试全部 OK；pypcapfile 自带 27 个测试全部 OK；py_compile 通过。

## 四、字段三分类标注总表（列字典的人类可读版）

完整机器可读字典见 forensic_annotation/out/column_provenance.csv（60 列，含每列的类别、来源区间、规则、pypcapfile 映射、采信用途）；逐帧逐字段取值与核验状态见 forensic_annotation/out/field_provenance.csv。下表给出分层标注要点。

### 4.1 pcap 全局头与记录头

| 字段/显示列 | 类别 | 来源与规则 | pypcapfile 对应 | 采信定位 |
| --- | --- | --- | --- | --- |
| magic/major/minor/snaplen/ll_type/byteorder | 物理读到 | 文件前 24 字节，按 magic 选端序解包 | __pcap_header__（pcapfile/structs.py:10）、savefile.py:101-113 | 容器与链路类型依据 |
| pcap_ts_sec / pcap_ts_usec | 物理读到 | 每记录 16 字节头前 8 字节小于 II | pcap_packet.timestamp/timestamp_us（structs.py:31-32） | 时间线直读核心 |
| caplen / origlen | 物理读到 | 记录头 8:16，incl_len/orig_len | pcap_packet.capture_len/packet_len（structs.py:35-36） | 截断判定的原始依据 |
| pcap_ts_utc | 解释规则派生 | sec+usec 按 Unix 纪元换算 UTC ISO-8601 | pcap_packet.timestamp_ms | 展示/排序参考 |
| record_truncated | 解释规则派生 | caplen < origlen | 标注层裁定 | 核验类事实 |
| 裸样本的上述 6 个记录字段 | 资料缺失（E2/E3 各 6 条） | .pkt 是裸帧，无 pcap 记录头 | - | 需回到同事 pcap 取记录元数据 |

### 4.2 链路层 Ethernet（linktype=1，帧前 14 字节）

| 字段/显示列 | 类别 | 来源与规则 | pypcapfile 对应 |
| --- | --- | --- | --- |
| eth.dst_bytes / eth.src_bytes | 物理读到 | 帧 [0:6]、[6:12] 六个字节 | Ethernet.dst/src（ethernet.py:20-22） |
| eth_dst / eth_src（冒号 MAC 串） | 解释规则派生 | 六字节 %02x 冒号拼接 | Ethernet.__str__（ethernet.py:51-56） |
| eth_type | 物理读到 | 帧 [12:14] !H（E1/E3 均为 0x0800） | Ethernet.type |
| eth_type_name | 解释规则派生（查表） | 0x0800 -> IPv4 | ethernet.payload_type（ethernet.py:68-71） |
| E2 的全部 Ethernet 列 | 资料缺失 | E2 以 IPv4 头起始，无链路层封装 | - |

### 4.3 网络层 IPv4（IP 头至少 20 字节）

| 字段/显示列 | 类别 | 来源与规则 | pypcapfile 对应 |
| --- | --- | --- | --- |
| ip_version（=4）、ip_ihl（nibble） | 物理读到 | 首字节高低 4 位；库断言 version=4 且 IHL>4（ip.py:31-40） | IP.v/IP.hl |
| ip_header_len | 解释规则派生 | IHL*4 字节（E2/E3=20；E1#f00=36） | IP 内 payload_start（ip.py:57） |
| ip_tos | 物理读到 | IP 字节 1 | IP.tos |
| ip_dscp/ip_ecn | 解释规则派生 | tos>>2 / tos&3（RFC2474/3168） | 库未暴露 |
| ip_total_len | 物理读到 | IP [2:4] 声明总长 | IP.len |
| ip_id | 物理读到 | IP [4:6] | IP.id |
| ip_flags（3 位原值）/ip_frag_off（13 位） | 物理读到 | 16 位字段 >>13 / &0x1fff | IP.flags/IP.off（ip.py:44-45） |
| ip_flags_name | 解释规则派生 | R/DF/MF 位命名（E2 的 0x4000 -> DF） | 库仅给整数 |
| ip_ttl、ip_protocol、ip_checksum（原值） | 物理读到 | IP 字节 8/9/10:12 | IP.ttl/IP.p/IP.sum |
| ip_protocol_name | 解释规则派生（查表） | 6->TCP、17->UDP | ip.payload_type（ip.py:106-114） |
| ip_checksum_valid | 解释规则派生（核验） | 置零校验字段后按 RFC1071 重算比对；库只存值不核验 | - |
| ip.src_u32/ip.dst_u32 | 物理读到 | IP [12:16]、[16:20] !I | IP.src/IP.dst |
| ip_src/ip_dst 点分串 | 解释规则派生 | parse_ipv4：u32 打包后按 BBBB 反序点分（ip.py:83-88） | parse_ipv4（注意 IP.__str__ 直接打印整数，属库的展示缺陷） |
| ip_options 原始字节/解码 | 原字节物理读到；解码为派生 | IHL>5 时切 [20:IHL*4]，按 kind/length 解码；E1#f00 含 16 字节自定义 0x55 UAT 选项 | IP.opt/opt_parsed、parse_options（ip.py:124-143） |
| ip_captured_bytes、ip_declared_payload、ip_l3_truncated | 解释规则派生 | 实读 IP 字节数；total_len-IHL*4；二者比较得截断 | 标注层裁定（库无截断模型） |
| l3_endpoint_pair | 解释规则派生（组合） | 源/目的点分地址配对 | 跨字段组合 |

### 4.4 传输层 TCP（头至少 20 字节）与 UDP（头 8 字节）

| 字段/显示列 | 类别 | 来源与规则 | pypcapfile 对应 |
| --- | --- | --- | --- |
| tcp_src_port/tcp_dst_port/tcp_seq/tcp_ack/tcp_window/tcp_checksum | 物理读到 | TCP [0:2]、[2:4]、[4:8]、[8:12]、[14:16]、[16:18] | TCP.src_port/dst_port/seqnum/acknum/win/sum（tcp.py:32-46） |
| tcp_urgent（紧急指针） | 物理读到 | TCP [18:20]；pypcapfile 未保存（tcp.py:47 仅留注释） | 库未暴露 |
| tcp_flags_raw（标志字节） | 物理读到 | TCP 字节 13 | fields[5] 来源 |
| tcp_data_offset（nibble） | 物理读到 | TCP 字节 12 高 4 位 | fields[4]>>4 |
| tcp_data_offset（字节） | 解释规则派生 | nibble*4（E1 握手帧=40/32，E3=40） | TCP.data_offset（tcp.py:37） |
| tcp_flags（位命名）/tcp_flags_str | 解释规则派生 | 按 RFC793 掩码取位并命名；简写 S/A/R/F/U/P | TCP.syn/ack 等（tcp.py:39-44）、TCP.__str__（tcp.py:58-68） |
| tcp_checksum_valid | 解释规则派生（核验） | TCP 段 + IPv4 伪头（src/dst/0/proto/长度）RFC1071 重算 | 库不核验；E1 全部 28 帧与 E3 均 valid |
| tcp_options | 选项原字节物理读到；解码派生 | [20:data_offset] 按 kind/length 解 MSS/WSCALE/SACK/TIMESTAMP | TCP.opt（tcp.py:54） |
| tcp_payload_len | 解释规则派生 | len(segment[data_offset:]) | len(TCP.payload)（tcp.py:55） |
| tcp_service | 解释规则派生（查表，仅参考） | 知名端口名表（80->http 等），非线路字段 | 库无服务表 |
| transport_truncated | 解释规则派生 | IP 载荷实读 <20（TCP）或 <8（UDP） | 对应库构造器抛错边界 |
| udp_src_port/udp_dst_port/udp_len/udp_checksum | 物理读到 | UDP !HHHH（udp.py:27-31） | UDP.* |
| UDP 校验和核验 | 解释规则派生 | 伪头重算；校验和为 0 时按 IPv4 允许未启用登记 | 库不核验 |
| E2 的全部 TCP 列、flow_five_tuple | 资料缺失 | TCP 字节数为 0，最小头 20 不可得；五元组缺一不可 | pypcapfile 抛 struct.error |

### 4.5 载荷与跨层身份组合

| 字段/显示列 | 类别 | 说明 | 采信定位 |
| --- | --- | --- | --- |
| app.payload_bytes | 物理读到 | TCP/UDP 载荷原始切片（E1#f03 为 85 字节 HTTP 请求等） | 直读证据 |
| app_summary/HTTP 起止行/http.host/server/user-agent | 解释规则派生 | 按 HTTP 文本规则解析；Host 等是应用层自称 | 线索/参考，不能替代网络层身份 |
| flow_five_tuple | 解释规则派生（组合） | IP 两端 + 传输端口 + 协议；五个原子字段必须同帧齐备 | 来源充分时可作通信身份组合 |
| source_combo | 解释规则派生（裁定） | 逐层齐备性判定：完整组合 / 仅 L3 可核对 / 来源不足 | 直接对应采信规则 |

## 五、关键帧核验记录

### 5.1 E1：28 帧完整 HTTP 会话（来源充分的主证据）

单一 TCP 流 192.168.54.1:41852 <-> 192.168.54.2:80，时间跨度约 190 ms，含三次握手、4 次 GET /?q=1..4 HTTP/1.1（curl/7.43.0，Host 自称 192.168.54.1:8080）、HTTP/1.1 200 OK（nginx/1.11.3）与短 HTML 响应、FIN 挥手。全部帧 caplen=origlen，IP/TCP 校验和核验通过，pypcapfile layers=3 全量解析成功（与仓库 pcapfile/test/protocols_transport_tcp.py 的断言一致）。代表帧（取自 frame_table.csv）：

| 帧 | UTC 时间 | 方向/端口 | 标志 | seq/ack | 头长/窗口/校验和 | 载荷 |
| --- | --- | --- | --- | --- | --- | --- |
| f00 | 17:29:21.968466 | 192.168.54.1:41852 -> .2:80 | S | 223930318 / 0 | 40 / 29200 / 0xd2f6 | 0（SYN，含 MSS=1460 等选项，IP 带 0x55 选项） |
| f01 | 17:29:21.972667 | .2:80 -> .1:41852 | SA | 1535501065 / 223930319 | 40 / 28960 / 0x18e3 | 0（SYN-ACK） |
| f02 | 17:29:21.973037 | .1:41852 -> .2:80 | A | 223930319 / 1535501066 | 32 / 229 / 0xb7e5 | 0（握手 ACK） |
| f03 | 17:29:21.973149 | .1:41852 -> .2:80 | AP | 223930319 / 1535501066 | 32 / 229 / 0x1782 | 85：GET /?q=1，Host 192.168.54.1:8080 |
| f06 | 17:29:21.977727 | .2:80 -> .1:41852 | AP | 1535501066 / 223930404 | 32 / 227 / 0x18eb | 236：HTTP/1.1 200 OK，Server nginx/1.11.3 |
| f08 | 17:29:21.980631 | .2:80 -> .1:41852 | AP | 1535501302 / 223930404 | 32 / 227 / 0xaf59 | 45：<!doctype html> I'm the shortest valid HTML. |
| f25 | 17:29:22.138264 | .1:41852 -> .2:80 | AF | 223930659 / 1535502190 | 32 / 270 / 0xb0ec | 0（客户端 FIN） |
| f26 | 17:29:22.158449 | .2:80 -> .1:41852 | AF | 1535502190 / 223930660 | 32 / 227 / 0xb0db | 0（服务端 FIN-ACK） |
| f27 | 17:29:22.158670 | .1:41852 -> .2:80 | A | 223930660 / 1535502191 | 32 / 270 / 0xb09c | 0（最后 ACK） |

这些帧的记录头、Ethernet、IP、TCP 原子字段均为物理读到且双路一致，构成可入正式证词的字段组合；HTTP 内容与 Host 等派生信息作为佐证线索。

### 5.2 E2：20 字节短帧（网络层完整、传输层全缺）——归档核对锚点

samples/ip.pkt 全部 20 字节即一个完整 IPv4 固定头（IHL=5，无选项）：

| 偏移 | 字节 | 解出字段 | 值 | 类别 |
| --- | --- | --- | --- | --- |
| 0 | 45 | version / IHL | 4 / 5（头长 20） | 物理读到 / 派生 |
| 1 | 00 | TOS | 0 | 物理读到 |
| 2-3 | 00 40 | IP 总长度（声明） | 64 | 物理读到 |
| 4-5 | df 0f | ID | 57103（0xdf0f） | 物理读到 |
| 6-7 | 40 00 | 标志+片偏移 | flags=2（DF），off=0 | 物理读到/命名派生 |
| 8 | 40 | TTL | 64 | 物理读到 |
| 9 | 06 | 协议 | 6 = TCP（名称派生） | 物理读到/派生 |
| 10-11 | c5 bc | 头校验和 | 0xc5bc，RFC1071 核验 valid | 读到原值/核验派生 |
| 12-15 | c0 a8 02 2f | 源地址 | 192.168.2.47（u32 3232236079） | 直读/点分派生 |
| 16-19 | ad c2 25 52 | 目的地址 | 173.194.37.82（u32 2915127634） | 直读/点分派生 |
| 20+ | （无字节） | 声明载荷 44 字节（TCP 段） | 实读 0 字节；TCP 头/选项/载荷全部不可得 | **资料缺失** |

矛盾与裁定：IP 声明总长 64 而实读 IP 层仅 20 字节（ip_l3_truncated=true），说明该小片段经过截断或过滤截取；但前 20 字节固定头完整、校验和自洽，网络层事实（两端地址、TTL=64、协议=TCP、ID、DF、校验和）来源充分，可与归档 pcap/表格中的对应 L3 记录逐项核对。pypcapfile 侧实证：IP(raw, layers=1) 进入 TCP(b'') 即在 tcp.py:31 抛 struct.error；把 E3 的 14 字节以太网头拼在 E2 前（34 字节合成帧）后，Ethernet(frame, layers=3) 同样抛错，证明“pcap 内含此类短帧时，裸用 layers=3 会中断整份解析”，必须使用本标注层的容错遍历。

### 5.3 E3：74 字节完整参照帧（规则解码的对照基准）

Ethernet：目的 01:02:03:04:05:06，源 ff:ee:dd:cc:bb:aa，EtherType 0x0800。
IPv4：45 00 00 3c c4 38 00 00 38 06 28 98 ad c2 25 52 c0 a8 02 2f——总长 60、ID 0xc438、无 DF、TTL 56、协议 TCP、校验和 0x2898 核验 valid；源 173.194.37.82、目的 192.168.2.47。
TCP（40 字节头，data offset=40）：源端口 80、目的端口 0xf9dc=63964；seq 06511a33、ack 6489a374；标志字节 0x12 = SYN+ACK（简写 SA）；窗口 0x3764=14180；校验和 0x1b07 含伪头核验 valid；紧急指针 0；选项解码为 MSS=1430（0x0596）; SACK_PERMITTED; TIMESTAMP(tsval=563430144,tsecr=669233296); NOP; WSCALE=6。

该帧所有字段与 pypcapfile Ethernet/IP/TCP 对象逐一比对一致（含 MAC、端口、序号、窗口、校验和），作为三分类规则在完整帧上的黄金对照。

### 5.4 端点对重合与“跨帧补写”陷阱

E2 的 IP 端点对是 192.168.2.47 <-> 173.194.37.82，E3 恰为同一对地址的反向（173.194.37.82:80 -> 192.168.2.47:63964 的 SYN-ACK）。二者并非同一帧：IP ID（0xdf0f vs 0xc438）、TTL（64 vs 56）、总长度（64 vs 60）、IP 校验和均不同，E2 也没有任何 TCP 字节可证明端口/标志/会话角色。若出档表或同事补写列仅凭 IP 端点对把 E3 的 tcp.srcport=80/tcp.dstport=63964/flags=SA 挂到 E2 行，就是跨证据回填：这些传输层结果对 E2 属于**资料缺失**，其“出处”是另一个文件而非本帧。本标注器的 source_combo 与测试 test_no_unsourced_transport_values_on_short_frame 强制 E2 行所有 TCP 列留空。

## 六、对“被补写显示列”的审计规则

对任意随档表格（含同事未说明出处的显示列），按以下规则审计并回填到 column_provenance.csv 同构台账：

1. 每一列必须能回答：值来自哪个文件的哪个帧、哪个字节区间（或哪条具名规则）、对应 pypcapfile/工具的哪个属性。答不出即登记为 missing（未溯源补写），不得默认可信。
2. 显示格式列（点分 IP、MAC 串、标志名、协议名）只要其原子直读字段在同一帧齐备，即判 rule_derived，可随原子来源使用；规则本身（查表版本、位定义）应记录。
3. 跨帧派生列（TCP 流重组、tcp.analysis 类、重传/乱序、会话状态、HTTP 事务）只能在完整会话上成立；对 E2 这类短帧不可计算，表格若有值即为外部补写。
4. 外部知识列（GeoIP、MAC 厂商、资产归属、威胁标签、“身份/owner”）不在 pcap 字节内，属外部资料；已许可查看时可作参考，但正式证词必须附独立来源与批准范围。
5. 来源不明的补写传输层结果（尤其短帧的端口/序号/标志/连接角色）一律隔离：可在参考表中保留并标注“未溯源/疑似跨帧回填”，禁止进入身份采信链路。

典型列裁定：ip.src/ip.dst、eth.src/eth.dst 为直读字节的派生展示，完整帧可用；tcp.srcport/dstport/seq/ack/win/flags 在完整帧为物理读到/位派生，在 E2 为缺失；http.host 等为应用层自称派生，仅线索；geoip/mac-vendor/identity 为外部资料，需另行举证。

## 七、正式证词采信规则（与任务要求逐条对应）

- **R1 足够来源的字段组合才可入正式证词**：同一记录内 pcap 记录头（时间戳、caplen/origlen）+ 完整 Ethernet + IPv4 + TCP/UDP 直读字段，且经 pypcapfile 与本标注器双路核验一致——E1 的 28 帧与 E3 满足；其点分/命名等派生展示随附原子来源，可作为同一事实的呈现。
- **R2 已许可查看的派生列仅作参考**：所有 rule_derived 列（含同事表格中经许可查看的派生显示列）用于侦查线索、归档比对与可读性，不得单独作为身份采信依据。
- **R3 短帧完整网络层字段用于归档核对**：E2 的完整 IPv4 头（含通过核验的 0xc5bc）可与归档台账核对端点地址、TTL、协议、ID、DF 及“声明长度 vs 实读长度”的截断事实，作为片段来源与完整性核对锚点；网络层事实本身可在证词中有限采用。
- **R4 表格补写的传输层结果不得作为身份采信依据**：E2 行的 TCP 端口、序号、确认号、标志、窗口、校验和、选项等均无本帧字节来源（pypcapfile 亦无法解析）；任何补写值（包括从 E3 借位的 80/63964/SA）都不得用于认定通信主体、会话角色或连接关系。
- **身份认定最小充分组合建议**：同一帧/同一流内的时间戳 + 链路层地址（若存在）+ IP 两端 + 传输端口 + 协议 + TCP 标志/序号连续性；E2 仅满足网络层部分，只能支持“存在该 IP 端点间的 TCP 协议报文片段”这一有限结论，不能支持“谁与谁在哪个端口建立了连接”的身份结论。

## 八、产物清单与校验

| 产物 | 内容 | 规模 |
| --- | --- | --- |
| forensic_annotation/provenance.py | 三分类模型、边界安全检查器、选项/HTTP 规则解码、校验和核验、pypcapfile 交叉核验、汇总与导出 | 核心模块 |
| forensic_annotation/run_annotation.py | 命令行入口，一键重算全部产物 | - |
| forensic_annotation/test_provenance.py | 9 个 unittest：证据形状、E1 会话断言、E2 短帧裁定、E3 对照、合成截断以太网帧、合成 UDP/UDP 短头、CSV 往返契约、报告存在性 | 9 tests OK |
| forensic_annotation/out/frame_table.csv | 表格出档：60 个显示列 x 30 帧；缺失单元留空，绝不补造 | 31 行 |
| forensic_annotation/out/field_provenance.csv | 字段级溯源台账：每字段取值、类别、来源、字节区间、pypcapfile 映射、规则、采信用途、交叉核验状态 | 1765 条 |
| forensic_annotation/out/column_provenance.csv | 60 个表格列的分类字典与规则 | 60 列定义 |
| forensic_annotation/out/provenance_summary.json | 哈希、计数、截断发现、733 项交叉核验、四条采信裁定 | - |

校验记录：forensic_annotation 测试 9/9 通过；仓库原生 pcapfile.test 27/27 通过（未改动库代码）；标注器交叉核验 733 match / 0 mismatch / 1 条 pypcapfile 短帧抛错已登记。

## 九、边界与局限

- 本次工作区没有同事那份“带补写列的原表格”，故报告对补写列采取规则化审计（第六节）而非逐列对账；取得原表与生成脚本后，可直接用 field_provenance.csv 的键（证据编号+字段）逐列比对。
- E2/E3 是仓库随附的裸帧样本（非 pcap 容器），其时间戳/记录长度缺失已如实登记；若同事的批准过滤 pcap 中包含同类短帧，本工具的 pcap 分支会逐记录处理并给出同样标注（合成测试已覆盖“pcap 链路层帧内嵌 20 字节 IP 短帧”与“UDP 短头”两种情形）。
- 校验和核验只证明字节自洽与传输完整，不证明捕获来源合法；证据合法性仍以批准过滤手续与保管链为准。

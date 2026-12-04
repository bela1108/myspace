# 双出处受控对照演示

两份演示 pcap 表示同一次本地演练的两个独立录制点，链路头不同：

| 文件 | 录制点 | 链路类型 | pypcapfile 协议层能力 |
| --- | --- | --- | --- |
| `captures/physical_eth.pcap` | 物理接口 | `LINKTYPE_ETHERNET` (1) | 原生支持，可解到 IPv4/TCP |
| `captures/virtual_ap_sll.pcap` | 虚拟接入点 | `LINKTYPE_LINUX_SLL` (113) | `linklayer.clookup(113)` 为 `None`，原生只能停在记录层/链路头 |

## 入口与出处

- `demo/make_demo_pcaps.py`：只使用标准库构造三对帧和两份 pcap。
- `demo/correlate.py`：用 `savefile.load_savefile(..., layers=0)` 读取记录层，再按链路类型选择协议层视图；每条观测都保留独立 `Provenance`。
- `demo/run_demo.py`：打印三对帧的双出处、可见字段、确认强度和不能合案的具体依据。
- `demo/test_correlate.py`：锁定判定结果，防止后续把名称、顺序或时间戳当成证据。

## 确认强度

1. **强确认（`upper_layer_match`）**：两份出处都能读到同一组网络/传输层字段（IP、IP ID、协议、TCP 端口/序号/ACK/标志）。
2. **弱确认（`link_layer_only_match`）**：双方只有链路头字段可见且一致，例如源 MAC/SLL 地址与协议号；虚拟接入点记录被截断，无法确认上层。
3. **不能确认（`unconfirmed`）**：可见协议字段冲突，或不存在共同可见字段；记录保留为两个独立出处，禁止合案。

## 三对演示帧

| 对 | 物理接口（Ethernet） | 虚拟接入点（SLL） | 判定 |
| --- | --- | --- | --- |
| 0 | 完整 IPv4/TCP SYN | SLL 链路头完整，但链路载荷只有 3 字节，不足 20 字节 IPv4 头 | 弱确认：仅链路层地址和 `0x0800` 一致 |
| 1 | 完整 IPv4/TCP ACK | 完整 SLL + IPv4/TCP，受控交给 pypcapfile 的 IP/TCP 构造器 | 强确认：上层字段逐项一致 |
| 2 | Ethernet `0x0800` + IPv4/TCP | SLL 协议号 `0x0003`，载荷不是 IPv4 | 不能确认：链路协议号冲突；时间相近也不合案 |

SLL 的上层解析在代码里显式标记为 `controlled SLL payload handoff to pypcapfile IP/TCP`，不会伪装成 pypcapfile 对 SLL 的原生支持。

## 运行

```bash
python3 demo/make_demo_pcaps.py
python3 -m demo.run_demo
python3 -m unittest demo.test_correlate -v
```

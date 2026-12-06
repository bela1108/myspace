# CNAME 链区域归属离线核验

业务想把某个客户名开放给外部查询时，审核需要确认该名字的 CNAME 链
最终落在客户获准控制的区域内。本示例用 dnspython 的离线 zone 对象
（dns.zone）与消息对象（dns.message）完成这项核验，不依赖网络查询。

## 文件

- ../cname_audit.py — 核验器与 CLI（ZoneView / ZoneSet / ChainAuditor）
- example.com.zone — 业务方父区域，含各待审链头与交接记录
- customer.example.com.zone — 客户获准的子区域（已交割）

## 运行

在仓库根目录执行（需让解释器找到仓库内的 dns 包）：

    PYTHONPATH=. python examples/cname_audit.py
    PYTHONPATH=. python examples/cname_audit.py --self-check
    PYTHONPATH=. python examples/cname_audit.py --name www.example.com. --show-messages

--self-check 会对全部演示场景断言预期结论，失败时退出码为 1。

## 演示场景

- www.example.com -> app.customer.example.com（A/AAAA）：合法内归属链，
  落点在实际可达的获准区域，唯一可发布。
- promo.example.com -> pending.customer -> finish.ops.example.net：
  末跳区域尚未交割（未加载、未授权），拒绝。
- mirror.example.com -> status.example.com：落点回本业务区，
  不在客户获准范围，拒绝。
- loop-a <-> loop-b：链中循环，拒绝。
- conflict.example.com：CNAME 与 TXT 同名共存（由脚本注入，dnspython
  的加载器与节点 API 本身会拒绝此类数据），拒绝。
- legacy.example.com -> retired.customer：阶段性切换期间目标已删除，
  旧记录悬空，拒绝。
- status.example.com、docs.customer.example.com：不含 CNAME 的独立
  公开记录，不涉及跨区信任，继续公开。

## 核验要点

- 父子区域交接：父区中非顶点的 NS 记录视为 zone cut，其下名字不由父区
  权威；子区域未提供时记为不完整边界并在报告中列清。
- 实际可达：只有链完整且终点名字真实持有终结记录（A/AAAA 等）时才可
  发布，落点区域以实际提供答案的区域为准。
- 循环与悬空：visited 集合检测循环；目标名在所属区域中不存在视为
  切换期旧记录悬空。
- 每次核验合成一条 dns.message 响应（answer 为链路与终结记录，
  authority 为相关 SOA），可用 --show-messages 查看。

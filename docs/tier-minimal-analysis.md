# CVSS 分档变更的最小补评组合

本文用仓库当前的 `cvss` 3.6 实现实际求分（不手算替代库结果），演示如何只补评
“能解释处置变化”的指标。样例故意构造成：任意一个单项变化都不足以翻档，只有
特定两项指标联合才能从 Medium 进入 High。

## 1. 输入与分档口径

| 评审 | 向量 | base | temporal | environmental | 处置档位 |
|---|---|---:|---:|---:|---|
| 评审 1（基线 A） | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | 5.3 | 5.3 | Medium |
| 评审 2（目标 B） | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N/CR:H/MI:L` | 7.2 | 7.2 | 7.9 | High |

分档采用 CVSS 3.1 的 environmental score，因为样例的争议指标横跨 base 与
environmental 两组；这正是“只补评”时需要显式声明混合口径的地方。若改用 base
score，答案会不同（见第 3 节），所以会议记录必须写明采用的 score channel。

两位评审显式不同的指标只有 `S`、`I`、`CR`、`MI`：

- 基线：`S:U`、`I:N`，未定义 `CR`、`MI`；
- 目标：`S:C`、`I:L`、`CR:H`、`MI:L`。

## 2. 显式约束与最小组合

搜索约束如下，均可在工具参数中显式指定：

- 只允许补评两位评审有分歧的指标：`S,I,CR,MI`；其余指标固定为 A 的值。
- 允许混合 `base` 与 `environmental` 两组指标，但不跨 CVSS 版本、不混用不同
  score channel。
- 每个被补评的指标只能取 B 的声明值，不引入第三套取值；未选的争议指标保持 A。
- “最小”按集合包含关系判定；先按基数从小到大搜索，已找到的组合的超集不再计入。

复现命令：

```bash
.venv/bin/python util/tier_minimal.py \
  --allow S,I,CR,MI --groups base,environmental
```

实际结果（environmental 口径）：

| 组合 | 补评后的 environmental | 档位 | 补评后的向量 |
|---|---:|---|---|
| `S,I` | 7.2 | High | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N` |
| `S,MI` | 7.2 | High | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N/MI:L` |
| `I,CR` | 7.0 | High | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N/CR:H` |
| `CR,MI` | 7.0 | High | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N/CR:H/MI:L` |

四个组合都是二指标、都在包含意义下最小，且都保持 `Medium -> High` 的处置变化：

- 精确同分等价：`{S,I}` 与 `{S,MI}` 都是 7.2；`{I,CR}` 与 `{CR,MI}` 都是 7.0。
- 同档等价：四者都属于 High，可以按证据强度选择，而不是把四个都补一遍。
- 若制度额外要求“必须跨 base/environmental 两组”，则保留 `{S,MI}` 与 `{I,CR}`；
  纯 base 的 `{S,I}` 和纯 environmental 的 `{CR,MI}` 不再符合该更强约束。

## 3. 单项不足、两项联合翻档

四个单项补评的实际分数：

| 单项 | environmental | 档位 | 距 High（> 6.9） |
|---|---:|---|---:|
| `S` | 5.8 | Medium | 差 1.1 |
| `I` | 6.5 | Medium | 差 0.4 |
| `CR` | 6.1 | Medium | 差 0.8 |
| `MI` | 6.5 | Medium | 差 0.4 |

没有任何单项达到 7.0。两项联合后的原始分量如下（`mISC` 为修改后影响子分，
`mESC` 为修改后可利用性子分；`S:C` 时还要乘 1.08）：

| 组合 | modified scope | mISC | mESC | 未取整值 | 取整后 |
|---|---|---:|---:|---:|---:|
| A（空集） | U | 1.4124 | 3.8870 | 5.2994 | 5.3 |
| `S` | C | 1.4363 | 3.8870 | 5.7492 | 5.8 |
| `I` | U | 2.5141 | 3.8870 | 6.4011 | 6.5 |
| `CR` | U | 2.1186 | 3.8870 | 6.0056 | 6.1 |
| `MI` | U | 2.5141 | 3.8870 | 6.4011 | 6.5 |
| `S,I` | C | 2.7267 | 3.8870 | 7.1429 | 7.2 |
| `S,MI` | C | 2.7267 | 3.8870 | 7.1429 | 7.2 |
| `I,CR` | U | 3.0649 | 3.8870 | 6.9520 | 7.0 |
| `CR,MI` | U | 3.0649 | 3.8870 | 6.9520 | 7.0 |
| `I,MI` | U | 2.5141 | 3.8870 | 6.4011 | 6.5 |

关键点：`I,CR` 与 `CR,MI` 的未取整值是 6.9520，刚超过 6.9 的 High 门槛，
经 `round_up` 后显示 7.0；而所有单项最高只有 6.5。因此“单项看起来都不够、
两项联合才翻档”在这里是可复现的，不是叙述上的凑数。

如果改用 base score，目标 B 的 base 是 7.2（High），最小组合只有 `{S,I}`；
`CR` 和 `MI` 对 base score 没有贡献。这个对照说明：不先固定 score channel，
“最小组合”本身就没有唯一答案。

## 4. 为什么这些指标不能独立调整

1. **`S` 不是独立的 +0.5。** 按现有实现，`MS` 未定义时跟随 `S`；同时 `PR` 的
   权重随 scope 改变（`S:U` 时 `PR:L = 0.62`，`S:C` 时 `PR:L = 0.68`），
   `S:C` 还切换到另一条 ISC 公式并乘 1.08。见 `cvss/cvss3.py:175`、
   `cvss/cvss3.py:208`、`cvss/cvss3.py:240`。所以调整 `S` 会同时改变其他指标
   的边际作用，不能把单项 5.8 当成固定增量。（本例 `PR:N`，权重恰好仍为
   0.85；若评审在 `PR:L` 上有分歧，scope 变化会直接改写 PR 的分值。）

2. **`MI` 会覆盖 `I`，两者不能相加。** environmental 计算用 `MC/MI/MA` 替换
   `C/I/A`；`MI` 未定义时才回落到 `I`。样例中 `I,MI` 仍是 6.5，和只改 `MI`
   完全一样；朴素相加会误以为 5.3 + 1.2 + 1.2 = 7.7。见 `cvss/cvss3.py:293`
   与 `cvss/cvss3.py:322`。

3. **`CR/IR/AR` 是乘性需求系数，不是加点。** 它们乘在对应的 modified impact
   分量上；只有 `C:L` 时单独把 `CR` 提到 `H` 只能到 6.1。`CR` 的贡献取决于
   `C/MC` 的水平，不能脱离被乘数独立评估。

4. **CIA 三项通过乘积耦合。** `ISC = 1 - (1-C)(1-I)(1-A)`，新增 `I:L` 的边际
   贡献取决于已有 `C`、`A`；scope changed 时还有 `(ISC-0.02)^15` 的非线性项。
   因此 `S+I` 的实际增量是 +1.9，而单项增量之和只有 +1.7（synergy）；`I+CR`
   的实际增量是 +1.7，而单项增量之和是 +2.0（sub-additive）。

5. **向上取整制造平台，档位只看取整后的分。** `round_up` 采用
   `ROUND_CEILING`（`cvss/cvss3.py:36`），High 要求取整后大于 6.9，即未取整
   值必须大于 6.9。`I,CR` 的 6.9520 只比门槛高 0.0520，但足以翻档；反过来，
   两个单项的 6.5 无论怎么解释都仍在 Medium。用四舍五入后的单项分数做加法会
   得到错误结论。

6. **temporal 指标在取整后相乘。** `E/RL/RC` 作用于已经取整的 base 或
   environmental 分，是乘性缩放；同一个 `E` 变化在不同基线上的绝对分差不同，
   也不与 base 指标可交换。样例未使用 temporal 指标，但这是同一类独立性问题。

7. **base 与 environmental 是两条求分路径。** environmental 用 modified
   impact/exploitability 重新计算，不是 base 分加环境修正。所以 `CR/MI` 在
   base 口径下增量为 0，在 environmental 口径下却能参与翻档；两个口径的结果
   不能混着做“最小组合”。

## 5. 处置建议

- 若分档会接受 base 证据，补评 `{S,I}` 即可解释 `Medium -> High`，且这是
  base 口径下唯一的最小组合。
- 若只接受 environmental 证据，优先选 `{I,CR}` 或 `{S,MI}` 这类跨组组合；
  它们分别落在 7.0 和 7.2，均保持 High。
- 不要同时把 `I` 和 `MI` 当作两项独立贡献；在 environmental 口径下 `MI` 会
  屏蔽 `I`，两者联合仍为 6.5。
- 其余争议指标（例如本样例中未进入所选最小组合的项）只作为档内分数细化，
  不应写成“导致处置变化”的理由。
- 会议记录中固定写出 CVSS 版本、库版本、score channel 和允许的指标组；否则
  “等价组合”会随口径变化而不等价。

## 6. CVSS 4.0 对照

同一流程也可直接跑 CVSS 4.0。下面这个对照样例只改 `VC`、`VI`、`MVI` 三项，
其中 `VC/VI` 属于 base，`MVI` 属于 environmental（存在环境指标时，库输出的
macrovector 分即 CVSS-BTE）：

| 评审 | 向量 | 分数 | 档位 |
|---|---|---:|---|
| 基线 A | `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N` | 4.8 | Medium |
| 目标 B | `CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N/MVI:H` | 8.4 | High |

单项 `VC:H` = 6.8、`VI:H` = 6.9、`MVI:H` = 6.9，仍全部是 Medium；最小组合为
`{VC,VI}` 和 `{VC,MVI}`，两者都得到 8.4 High。`{VI,MVI}` 仍是 6.9 Medium，
原因是 `MVI` 覆盖 `VI`，再次说明 base 与 modified 指标不能当成两个独立加项。

## 7. 复现

```bash
# 默认样例，environmental 口径
.venv/bin/python util/tier_minimal.py

# 显式限定只补评四个争议指标，并允许 base + environmental 混合
.venv/bin/python util/tier_minimal.py \
  --allow S,I,CR,MI --groups base,environmental

# 对照：base 口径下最小组合只剩 S,I
.venv/bin/python util/tier_minimal.py --channel base

# 单元测试
.venv/bin/python tests/test_tier_minimal.py -v
```

工具对 CVSS 4.0 也使用同一流程；CVSS 4.0 只有一条 macrovector 分数，存在
threat/environmental 指标时该分数已经包含它们（CVSS-BTE），不会再拆成独立的
base/temporal/environmental 三个值。

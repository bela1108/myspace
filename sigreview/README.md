# sigreview — 归档签名的历史复评入口

场景：签名材料已入档，密钥团队之后才发布一则**追溯生效**的撤销通知。
本工具对同一份归档签名给出两个各自自洽的视角：

- **historical view（当时依据）**：只采纳在 `--as-of` 截止时点之前已发布的
  公开撤销记录，还原当时评估所依据的数据。
- **current view（现时已知）**：采纳截至 `--now` 的全部公开记录，包括迟到
  且追溯生效的撤销公告。

评估完全由参数决定（归档签名、密钥集、撤销记录集、两个截止时点），不读取
系统时钟；相同参数必产生字节级一致的报告，`report_digest` 可用于校验可重现性。

## 数据

`sigreview/fixtures.py` 提供确定性的合成数据：

- 合成公钥 `key-2025-a`（签名密钥）与 `key-2023-legacy`（已轮换旧密钥），
  指纹由固定种子派生。
- 公开撤销记录两个快照：
  - `baseline`：迟到公告加入前的记录集（仅旧密钥的例行轮换撤销）。
  - `full`：加入迟到公告后的记录集（`rev-2026-0042`，2026-03-01 发布，
    追溯生效至 2026-01-01，早于 2026-01-10 的签名时间）。
- 归档签名 `archive-2026-0110-001`，2026-01-10 签署并入档。

## 用法

```sh
# 一次产出迟到公告加入前后的两份自洽结论
python3 -m sigreview scenario

# 按参数复评单个快照
python3 -m sigreview evaluate \
    --as-of 2026-02-01T00:00:00Z \
    --now 2026-03-15T00:00:00Z \
    --snapshot full
```

## 结论

- `baseline` 快照：historical 与 current 均为 `VALID`（公告尚不存在，
  两个视角自洽）。
- `full` 快照：historical 仍为 `VALID`（当时公告未发布），current 变为
  `REVOKED`（迟到公告追溯生效至签名时间之前），各自自洽且分歧原因在
  报告中可追溯（`decisive_records` 标明决定性记录）。

## 测试

```sh
python3 -m unittest sigreview.tests.test_evaluator -v
```

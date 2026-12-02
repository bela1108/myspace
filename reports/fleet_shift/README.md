# 车载离线策划交班报告

本目录由 `python -m fleet_offline` 生成，演示车载设备按**型号 + 管理批次**
接收更新时，运营仅基于**临时缓存中已验签的 TUF 元数据**完成离线策划，
以及次日现场工作员确认前的**再确认**。

## 复现

```bash
.venv/bin/python -m fleet_offline
```

可选参数：

- `--output-dir DIR`：报告输出目录（默认 `reports/fleet_shift`）。
- `--skip-updater-queries`：跳过真实 `ngclient.Updater.get_targetinfo`
  交叉查询（仅用于快速调试）。

每次运行都会在 `$TMPDIR` 下创建新的临时场景目录与 TUF 元数据缓存
（`fleet-offline-shift-*`），报告中的缓存路径与 keyid 随运行变化；
逻辑时间线固定如下（Asia/Shanghai）：

| 事件 | 逻辑时间 |
| --- | --- |
| 交班前离线策划 `PLAN_AT` | `2026-12-03 18:00` |
| 交班 `HANDOVER_AT` | `2026-12-03 18:30` |
| 次日现场再确认 `CONFIRM_AT` | `2026-12-04 08:20` |
| 计划固定截止 `PLAN_VALID_UNTIL` | `2026-12-04 09:00`（创建后 15 小时） |
| 超时重放探针 `LATE_REPLAY_AT` | `2026-12-04 09:40` |

## 产物

- `before_handover_plan.md` / `.json`：交班前策划报告（含可批准清单、
  缺角色影响设备、缓存与委派信息、updater 查询记录）。
- `after_shift_reconfirmation.md` / `.json`：次日再确认报告（同一计划在
  新逻辑时刻重新核对三闸门，并包含按时与超时两次重放）。
- `run_manifest.json`：本次运行的路径、计划条目、汇总计数与超时重放结果。

## 场景结论（固定数据）

- 13 台设备中 8 台通过三闸门，进入计划：
  `VX100-B09-01/02`、`VX100-B10-01/02`、`VX200-B09-01`、
  `VX200-B10-01`、`VX200-B11-01/02`。
- 必要委派角色 `vx300-release` 的元数据故意不在临时缓存中，受影响设备为
  `VX300-B11-01`、`VX300-B11-02`；它们被明确列出且不进入批准清单，
  其余 8 台设备仍继续出计划。
- 其余阻塞：`VX100-B11-01`（批次超出目标适用范围）、
  `VX200-B12-01`（唯一匹配目标 `3.1.3-rc` 批准状态为 `pending`）、
  `VX400-B12-01`（无适用目标）。
- `2026-12-04 09:40` 的重放判定计划过期，但 `valid_until` 始终保持
  `2026-12-04T09:00:00+08:00`，重放不延长期限。

## 代码与测试

- 场景与临时缓存构造：`fleet_offline/scenario.py`
- 离线校验、updater 查询与三闸门决策：`fleet_offline/planner.py`
- 报告渲染：`fleet_offline/reporting.py`
- 命令行入口：`fleet_offline/cli.py`（`python -m fleet_offline`）
- 回归测试：`tests/test_fleet_offline_planner.py`

```bash
.venv/bin/python -m pytest tests/test_fleet_offline_planner.py -v \
  --confcutdir=tests
```

`--confcutdir=tests` 仅用于当前沙箱：沙箱禁止 `stat` 工作区父目录
`workspaces/`，而 pytest 的 conftest 祖先探测会触及该路径；在普通环境中
可直接运行 `pytest tests/test_fleet_offline_planner.py`。

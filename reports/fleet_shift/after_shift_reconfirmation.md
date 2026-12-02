# 车载更新再确认报告（交班前后：次日现场确认）

本报告由离线策划程序基于**临时缓存中已验签的 TUF 元数据**与**逻辑时钟**生成，策划与再确认均不访问网络或远程仓库。

**报告元信息**

- 报告阶段：`after_reconfirmation`
- 逻辑当前时间：`2026-12-04T08:20:00+08:00`
- 报告生成（逻辑记录）：`2026-12-04T08:20:00+08:00`
- 临时 TUF 缓存目录：`/Users/bill/.local/share/domain-feedback/codex/workers/W27/tmp/fleet-offline-shift-n9uv5q1h/metadata-cache`
- 临时工作目录：`/Users/bill/.local/share/domain-feedback/codex/workers/W27/tmp/fleet-offline-shift-n9uv5q1h`
- TUF 实现：`python-tuf` 7.0.1（`TrustedMetadataSet` + `ngclient.Updater`）

## 1. 逻辑时间线（交班前后）

| 事件 | 逻辑时间（Asia/Shanghai） |
| --- | --- |
| 运营离线策划时刻（交班前） | `2026-12-03T18:00:00+08:00` |
| 交班时刻 | `2026-12-03T18:30:00+08:00` |
| 次日现场工作员确认时刻 | `2026-12-04T08:20:00+08:00` |
| 计划有效期限截止（创建后固定） | `2026-12-04T09:00:00+08:00` |
| 超过计划期限的重放探针 | `2026-12-04T09:40:00+08:00` |
| TUF 缓存元数据有效期截止 | `2026-12-17T23:59:00+08:00` |
| TUF 元数据逻辑过期探针（测试） | `2026-12-18T09:00:00+08:00` |

## 2. 两阶段共同核对的三项闸门

1. **设备适用范围**：目标 `custom.fleet_scope.models/batches` 必须同时匹配设备型号与管理批次。
2. **目标批准属性**：目标 `custom.approval.status` 必须为 `approved`、带批准单号，且 `required_role` 与实际签名该目标的 TUF 委派角色一致。
3. **计划有效期限**：策划时刻与次日再确认时刻都必须落在计划固定的`created_at .. valid_until` 窗口内；重放只读取原截止时间，不延长。

此外，TUF 元数据本身的签名、快照哈希/版本与过期时间由`TrustedMetadataSet` 在同一逻辑时钟下校验；必要委派角色缺失时对应目标不可查询、不可批准。

## 3. 已验缓存与委派信息

| 委派角色 | 缓存文件 | 状态 | 版本 | 阈值 | keyid | 委派路径 |
| --- | --- | --- | --- | --- | --- | --- |
| vx100-release | vx100-release.json | 已验签缓存 | 1 | 1 | 8824daf800dc | firmware/vx100/b2026-09/fw-2.4.1.bin |
| vx200-release | vx200-release.json | 已验签缓存 | 1 | 1 | c31802dfea6c | firmware/vx200/b2026-09/fw-3.1.2.bin<br>firmware/vx200/b2026-12/fw-3.1.3-rc.bin |
| vx300-release | — | 缓存缺失（必要角色） | — | 1 | 77cc17f3d297 | firmware/vx300/b2026-11/fw-1.0.5.bin |

缓存内元数据文件（sha256 见 JSON 报告）：root.json, timestamp.json, snapshot.json, targets.json, vx100-release.json, vx200-release.json。

## 4. 逐设备三闸核对结果

共核对 **13** 台设备；可批准 **8** 台；阻断/影响 **5** 台。

| 设备ID | 型号 | 管理批次 | 适用范围 | 目标批准属性 | TUF 角色 | 结论 | 计划有效期 | 核对依据 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| VX100-B09-01 | VX-100 | MB-2026-09 | 命中 | approved（APV-2026-118） | vx100-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-118）；批准属性绑定的 TUF 角色 vx100-release 已验签缓存 |
| VX100-B09-02 | VX-100 | MB-2026-09 | 命中 | approved（APV-2026-118） | vx100-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-118）；批准属性绑定的 TUF 角色 vx100-release 已验签缓存 |
| VX100-B10-01 | VX-100 | MB-2026-10 | 命中 | approved（APV-2026-118） | vx100-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-118）；批准属性绑定的 TUF 角色 vx100-release 已验签缓存 |
| VX100-B10-02 | VX-100 | MB-2026-10 | 命中 | approved（APV-2026-118） | vx100-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-118）；批准属性绑定的 TUF 角色 vx100-release 已验签缓存 |
| VX100-B11-01 | VX-100 | MB-2026-11 | 未命中 | — | — | 超出设备适用范围 | 不进入计划 | 型号 VX-100 存在已验目标，但批次 MB-2026-11 不在任何目标适用范围内 |
| VX200-B09-01 | VX-200 | MB-2026-09 | 命中 | approved（APV-2026-119） | vx200-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-119）；批准属性绑定的 TUF 角色 vx200-release 已验签缓存 |
| VX200-B10-01 | VX-200 | MB-2026-10 | 命中 | approved（APV-2026-119） | vx200-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-119）；批准属性绑定的 TUF 角色 vx200-release 已验签缓存 |
| VX200-B11-01 | VX-200 | MB-2026-11 | 命中 | approved（APV-2026-119） | vx200-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-119）；批准属性绑定的 TUF 角色 vx200-release 已验签缓存 |
| VX200-B11-02 | VX-200 | MB-2026-11 | 命中 | approved（APV-2026-119） | vx200-release | 可批准 | 在有效期内（截止 12-04 09:00） | 设备型号与管理批次均命中目标 custom.fleet_scope；目标批准属性 approved（单号 APV-2026-119）；批准属性绑定的 TUF 角色 vx200-release 已验签缓存 |
| VX200-B12-01 | VX-200 | MB-2026-12 | 命中 | 未批准（pending/rejected） | — | 批准属性未通过 | 不进入计划 | firmware/vx200/b2026-12/fw-3.1.3-rc.bin: 批准状态=pending，批准角色=vx200-release，签名角色=vx200-release，角色绑定=一致 |
| VX300-B11-01 | VX-300 | MB-2026-11 | 未命中 | 无法核验（角色缺失） | vx300-release | 缺少必要角色 | 不进入计划 | 必要角色 vx300-release 的元数据不在已验缓存中；该角色委派路径 firmware/vx300/b2026-11/fw-1.0.5.bin 覆盖此设备段；无法通过 updater 目标查询验证目标批准属性，因此该设备不进入可批准清单 |
| VX300-B11-02 | VX-300 | MB-2026-11 | 未命中 | 无法核验（角色缺失） | vx300-release | 缺少必要角色 | 不进入计划 | 必要角色 vx300-release 的元数据不在已验缓存中；该角色委派路径 firmware/vx300/b2026-11/fw-1.0.5.bin 覆盖此设备段；无法通过 updater 目标查询验证目标批准属性，因此该设备不进入可批准清单 |
| VX400-B12-01 | VX-400 | MB-2026-12 | 未命中 | — | — | 无适用目标 | 不进入计划 | 已验缓存的委派图中没有适用于 VX-400/MB-2026-12 的目标或缺失角色路径 |

## 5. 次日再确认通过的可批准设备清单

以下设备三项闸门全部通过，计划仅包含这些设备；缺少角色影响的设备不在本清单内。

| # | 设备ID | 型号/批次 | 批准目标路径 | 签名角色 | 批准单号 | 目标 sha256 |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | VX100-B09-01 | VX-100/MB-2026-09 | `firmware/vx100/b2026-09/fw-2.4.1.bin` | vx100-release | APV-2026-118 | 8caee5c0efb3dfb517b1 |
| 2 | VX100-B09-02 | VX-100/MB-2026-09 | `firmware/vx100/b2026-09/fw-2.4.1.bin` | vx100-release | APV-2026-118 | 8caee5c0efb3dfb517b1 |
| 3 | VX100-B10-01 | VX-100/MB-2026-10 | `firmware/vx100/b2026-09/fw-2.4.1.bin` | vx100-release | APV-2026-118 | 8caee5c0efb3dfb517b1 |
| 4 | VX100-B10-02 | VX-100/MB-2026-10 | `firmware/vx100/b2026-09/fw-2.4.1.bin` | vx100-release | APV-2026-118 | 8caee5c0efb3dfb517b1 |
| 5 | VX200-B09-01 | VX-200/MB-2026-09 | `firmware/vx200/b2026-09/fw-3.1.2.bin` | vx200-release | APV-2026-119 | b171cca5d3f171b16c83 |
| 6 | VX200-B10-01 | VX-200/MB-2026-10 | `firmware/vx200/b2026-09/fw-3.1.2.bin` | vx200-release | APV-2026-119 | b171cca5d3f171b16c83 |
| 7 | VX200-B11-01 | VX-200/MB-2026-11 | `firmware/vx200/b2026-09/fw-3.1.2.bin` | vx200-release | APV-2026-119 | b171cca5d3f171b16c83 |
| 8 | VX200-B11-02 | VX-200/MB-2026-11 | `firmware/vx200/b2026-09/fw-3.1.2.bin` | vx200-release | APV-2026-119 | b171cca5d3f171b16c83 |

## 6. 缺少必要角色时的受影响设备

### 角色 `vx300-release`

- 委派方：`targets`；阈值：1；keyid：`77cc17f3d297c35a30a03d602d97f9eb217e089eaa919c733ac7d08e774c4a51`
- 委派路径：`firmware/vx300/b2026-11/fw-1.0.5.bin`
- 缓存状态：`必要委派角色元数据缺失：临时缓存中没有该角色文件`
- 明确受影响设备（**2** 台）：`VX300-B11-01`、`VX300-B11-02`
- 处理：这些设备的目标无法经 updater 目标查询验证，不得批准；其余已验角色覆盖的设备仍在第 5 节清单中继续出计划。

## 7. 其余阻塞设备

| 设备ID | 型号/批次 | 结论 | 原因 |
| --- | --- | --- | --- |
| VX100-B11-01 | VX-100/MB-2026-11 | 超出设备适用范围 | 型号 VX-100 存在已验目标，但批次 MB-2026-11 不在任何目标适用范围内 |
| VX200-B12-01 | VX-200/MB-2026-12 | 批准属性未通过 | firmware/vx200/b2026-12/fw-3.1.3-rc.bin: 批准状态=pending，批准角色=vx200-release，签名角色=vx200-release，角色绑定=一致 |
| VX400-B12-01 | VX-400/MB-2026-12 | 无适用目标 | 已验缓存的委派图中没有适用于 VX-400/MB-2026-12 的目标或缺失角色路径 |

## 8. 计划有效期与重放（期限不延长）

- 计划编号：`FLEET-PLAN-20261203-EVENING`
- 创建时刻：`2026-12-03T18:00:00+08:00`
- 固定截止时刻：`2026-12-04T09:00:00+08:00`（有效期 15:00:00）
- 计划条目数：8（仅可批准设备）
- 重放规则：任何重放都使用上述固定截止时刻重新判断，不会把 `valid_until` 向后刷新。

**次日再确认结果**

- 再确认时刻：`2026-12-04T08:20:00+08:00`；计划窗口：通过
- 重新核对后确认设备（8 台）：`VX100-B09-01`、`VX100-B09-02`、`VX100-B10-01`、`VX100-B10-02`、`VX200-B09-01`、`VX200-B10-01`、`VX200-B11-01`、`VX200-B11-02`
- 计划条目与再确认的目标/角色完全一致，无漂移。

| 重放时刻 | 判定 | 条目数 | 原截止时刻 | 说明 |
| --- | --- | --- | --- | --- |
| 2026-12-04T08:20:00+08:00 | 接受 | 8 | 截止仍为 `2026-12-04T09:00:00+08:00` | 重放时刻 2026-12-04T08:20:00+08:00 仍在固定有效期内（截止 2026-12-04T09:00:00+08:00） |
| 2026-12-04T09:40:00+08:00 | 拒绝（过期） | 8 | 截止仍为 `2026-12-04T09:00:00+08:00` | 计划已于 2026-12-04T09:00:00+08:00 到期；重放只读取原有效期，不延长截止时间 |

## 9. updater 目标查询记录（离线）

| 目标路径 | 查询 | 委派角色 | 结果 |
| --- | --- | --- | --- |
| `firmware/vx100/b2026-09/fw-2.4.1.bin` | 已执行 | vx100-release | 命中 TargetFile（approval=approved） |
| `firmware/vx200/b2026-09/fw-3.1.2.bin` | 已执行 | vx200-release | 命中 TargetFile（approval=approved） |
| `firmware/vx200/b2026-12/fw-3.1.3-rc.bin` | 已执行 | vx200-release | 命中 TargetFile（approval=pending） |
| `firmware/vx300/b2026-11/fw-1.0.5.bin` | 已执行 | vx300-release | DownloadHTTPError: offline cache miss for metadata 'vx300-release.json' |

---

生成方式：`python -m fleet_offline`；场景元数据由`fleet_offline.scenario` 用 `tuf.api.metadata` 签名生成并写入临时缓存，策划逻辑见 `fleet_offline.planner`。


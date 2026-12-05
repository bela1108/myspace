# 封存审批 · 两阶段 Bottle 应用

本项目在 Bottle 框架基线之上实现任务描述的“封存审批”流程：第一张表单只登记材料编号，
第二张表单才引用临时附件；服务端在业务表单之上维持 **接收者、名义所有者、附件阶段**
三方绑定，并保证并发接手、正常续交、撤回都有确定终态，临时附件过期/同名替换不会跨材料混档。

## 需求与实现对照

| 任务条款 | 实现位置 | 验收测试 |
| --- | --- | --- |
| 第一张 Bottle 表单只登记材料编号 | `sealflow/web.py` 的 `POST /api/materials` 与 `POST /ui/register`；`SealFlowService.register_material` | `test_first_form_registers_material_number_only`、`test_http_health_and_chinese_forms` |
| 第二张表单只引用临时附件编号 | `POST /api/materials/<no>/confirm` 只收 `temp_id`；附件先经 `POST /api/temp-attachments` 暂存 | `test_http_two_phase_happy_path_and_rejected_clerk_no_leak` |
| 接收者 / 名义所有者 / 附件阶段绑定 | `CaseRecord` 字段 `receiver / nominal_owner / attachment_stage`，仅由服务端状态迁移写入，表单多余字段被忽略 | `test_three_way_binding_is_server_side_and_complete`、HTTP 用例中的伪造字段断言 |
| 一次并发接手确定结束（唯一赢家） | 全局 `RLock` 内原子 claim；先到者置 `claimed`，异经办人再请求得 409 `already_claimed` | 12 轮线程竞速 `test_concurrent_claim_has_exactly_one_winner`、WSGI 线程竞速、真实服务器用例 |
| 正常续交确定结束 | 登记接收者确认有效临时附件后状态迁移到终态 `sealed`，正式附件元数据落绑定 | `test_two_clerks_...`、happy path |
| 撤回确定结束 | `withdraw` 迁移到终态 `withdrawn`，之后 claim/confirm/upload/withdraw 全部确定性 409 | `test_withdraw_is_deterministic_terminal`、UI 撤回用例 |
| 过期替换不使同名附件混到别的材料 | 临时附件 TTL + 注入时钟；存储/索引只用不透明 `TMP-<rand>`；文件名仅展示；confirm 校验 `temp.material_no == case.material_no` | `test_expired_temp_cannot_confirm_or_read`、`test_expired_replacement_and_same_name_cross_material_isolation`、`test_http_expiry_replacement_isolated_over_wsgi` |
| 两个虚构经办人续交同一临时编号，只有登记接手者可确认 | confirm 先做授权：`operator == case.receiver`，否则 403 `not_registered_receiver` 且不写任何状态 | `test_two_clerks_same_temp_only_registered_receiver_confirms`、12 轮并发 confirm 竞速、HTTP/webtest/真实服务器用例 |
| 拒绝的请求不暴露临时内容、不改归属 | 错误响应只含错误码/消息；下载接口做绑定鉴权；拒绝路径无任何聚合写入 | 上述用例断言响应体与下载字节不含密文、状态与 `attachment` 不变、赢家随后仍可确认 |

## 运行

无需第三方依赖（仅使用标准库与仓库内的 `bottle.py`）：

```
python app.py                 # 默认监听 127.0.0.1:8000
SEALFLOW_PORT=9000 python app.py
SEALFLOW_TEMP_TTL=10 python app.py   # 临时附件 10 秒过期，便于手工验证过期替换
```

浏览器打开 `http://127.0.0.1:8000/` 可看到两张中文表单与全部操作入口；
`GET /api` 返回接口自描述索引，`GET /health` 为健康检查。

WSGI 集成：`from app import app, application`（`app` 即 Bottle WSGI 应用，
可直接给 `webtest.TestApp` 使用）；也可用 `from sealflow import create_app, SealFlowService`。

## 业务状态机

材料单 `CaseRecord.status`：

- `registered`：第一张表单已登记材料编号（可选名义所有者），尚无接收者与附件。
- `claimed`：并发接手竞速后，唯一登记接收者写入 `receiver`。
- `sealed`（终态）：登记接收者在临时附件有效期内用第二张表单引用 `temp_id`，
  附件阶段 `temporary -> confirmed`，正式附件绑定到材料单。
- `withdrawn`（终态）：名义所有者 / 登记接收者 / 登记经办人撤回。

附件阶段 `attachment_stage`：`none` -> `temporary`（临时附件已暂存）
-> `confirmed`（第二张表单确认并正式绑定）。

临时附件 `TempAttachment` 生命周期独立：创建时绑定唯一 `material_no`，
带 `expires_at`；过期后 confirm 返回 410 `attachment_expired`、
内容下载同样拒绝。过期后重新上传同名文件会得到全新 `temp_id`，旧记录保留但不可用。

## HTTP 契约

所有写接口同时接受 JSON、`application/x-www-form-urlencoded` 与 multipart 表单；
经办人身份可用字段 `operator`（别名 `operator_id / clerk / handler`）
或请求头 `X-Operator-Id` 提供。成功响应直接返回领域对象（扁平字段），
错误响应为 `{"ok": false, "error": <code>, "message": ...}` 并带对应 HTTP 状态码。

- `POST /api/materials`（别名 `/api/cases`）：第一张表单。
  字段 `material_no` 必填；`nominal_owner`（别名 owner/owner_name）可选；
  `operator` 为登记经办人。成功 201 返回材料单。重复编号 409 `material_exists`。
- `GET /api/materials/{<material_no>}`：查询三方绑定、状态、阶段、事件。
- `POST /api/materials/<no>/claim`：并发接手，字段 `operator`。
  首个经办人 200；异经办人重复接手 409 `already_claimed`（details 含 winner）；
  同一接收者重试幂等返回。
- `POST /api/temp-attachments`：multipart 上传，文件字段名 `file`
  （也接受 attachment/upload），表单字段 `material_no` 必填、`operator` 可选。
  返回 201 临时元数据（`temp_id, filename, size, sha256, expires_at, expired, download_url`），
  响应绝不含文件字节。也支持嵌套路径 `POST /api/materials/<no>/temp-attachments`。
- `POST /api/materials/<no>/confirm`：第二张表单。字段 `temp_id`
  （别名 temp_no/temp_number/temporary_id/temp/attachment_ref）+ `operator`。
  非登记接收者 -> 403 `not_registered_receiver`；未接手 -> 409 `not_claimed`；
  临时编号属于别的材料 -> 409 `temp_material_mismatch`；过期 -> 410；
  材料已撤回 -> 409 `case_withdrawn`；成功 -> 200 且状态 `sealed`。
- `POST /api/materials/<no>/withdraw`：字段 `operator`、可选 `reason`。
  非绑定方 403 `not_allowed_to_withdraw`；终态再撤回 409。
- `GET /api/temp-attachments/<temp_id>/content`：临时内容下载。
  仅上传者、该材料的登记接收者、名义所有者或登记经办人可取；越权 403，过期 410。
- `GET /api/materials/<no>/attachment`：正式附件下载，授权同上（绑定方）。
- HTML 表单：`GET /` 登记台；`GET /cases?material_no=...` 与 `GET /cases/<no>`
  状态页；表单提交到 `/ui/register|claim|upload|confirm|withdraw`，成功 303 跳转状态页，
  失败渲染中文错误页（保留 HTTP 状态码）。

## 隔离与安全要点

- 存储键与索引只使用密码学随机的 `TMP-<24 位 hex>`；原始文件名经 `safe_filename`
  去除路径分隔符、控制字符与危险字符后仅作展示/下载名，同名文件在任何情况下都不会共用记录或磁盘键。
- 每次 confirm 都校验临时附件与材料单的归属一致；路径参数材料号与临时编号绑定关系双重核对。
- 授权判断先于过期/状态判断：被拒绝的经办人稳定收到 403，且拒绝路径不追加/修改任何聚合状态，
  因此附件归属、接收者、阶段均不变，登记接收者事后仍可完成确认。
- 下载响应设置 `Cache-Control: no-store`，中文文件名按 RFC 5987 `filename*` 编码。
- 服务层用单把可重入锁串行化所有状态迁移；并发测试用 Barrier + 多线程反复验证唯一赢家。
- 默认内存存储（测试可注入假时钟与短 TTL）；设置 `SEALFLOW_STORAGE_DIR` 时
  临时字节额外以 `<temp_id>.bin` 落盘，文件名仍不参与路径。

## 测试

```
# 任一具备 pytest 的 Python 3.9+ 环境均可（测试仅依赖标准库 + 仓库 bottle）
python -m pytest test/test_sealflow.py -q
```

套件共 39 个用例（含 24 个参数化并发轮次），覆盖服务层状态机/竞速/过期/隔离、
进程内 WSGI 全 HTTP 流程、中文 multipart 文件名、UI 表单 303/错误页，
以及基于 wsgiref 线程服务器的真实 HTTP 双经办人竞速（沙箱禁止绑定端口时自动 skip）。
在受限沙箱内若 pytest 因父目录 `Operation not permitted` 无法收集，
可把测试复制到可写临时目录并以 `PYTHONPATH` 指向本仓库运行；评测环境不受此限制。

## 文件

- `app.py`：Bottle 应用入口，导出 `app / application` 与 `main()`。
- `sealflow/domain.py`：框架无关的领域模型、异常、线程安全服务与状态机。
- `sealflow/web.py`：Bottle 路由、JSON API、HTML 表单与状态页。
- `test/test_sealflow.py`：需求验收测试。

## 许可

按仓库 AGENTS.md 要求，本任务新增的代码与文档贡献均显式奉献为公有领域（CC0 1.0）；
新增源文件头部带有 `SPDX-License-Identifier: CC0-1.0` 声明。Bottle 框架本身仍适用其 MIT 许可。


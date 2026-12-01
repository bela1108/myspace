# 本地责任映射锁定清单样例

这组夹具模拟两个团队各自维护不同锁定文件的场景，供
pip_audit._responsibility / python -m pip_audit.responsibility 使用。
所有输入都是本地确定性文件，不需要网络或漏洞服务。

## 责任域

- 顶层清单团队（manifest-team，role=top_manifest）
  - 维护 top-manifest/pyproject.toml：项目顶层清单，声明直接依赖区间/钉版。
- 打包目标团队（packaging-team，role=target_lock）
  - 维护 target-locks/pylock.app.toml（目标 app-runtime）
  - 维护 target-locks/pylock.worker.toml（目标 worker-runtime）
  - 两个文件代表同一团队负责的一类打包目标（PEP 751 风格 pylock）。

本地责任映射在 responsibility.toml 中声明团队、文件归属，以及每个打包目标的
构建登记 registration 列表；advisories.json 是离线公告目录；
legacy-pip-audit.json 是旧版 pip-audit -f json 输出样例，用于证明旧格式可继续作为证据输入。

## 场景与预期结论

| 包 | 出现的责任域 | 公告 | 分类 | 每个域的可行动结论 |
| --- | --- | --- | --- | --- |
| shared-runtime | 顶层清单 + app 打包锁 | GHSA-SHARED-RUNTIME-085 / CVE-2026-15085，1.4.0 受影响，1.4.2 修复 | 需要联动 coordinated | 清单团队：把约束由 shared-runtime>=1.0,<2.0 收紧为 shared-runtime>=1.4.2,<2.0；打包团队：用打包工具把 pylock.app.toml 钉版从 1.4.0 重新解析到 1.4.2。两个动作共享同一 coordination_id，互相链接。 |
| manifest-direct | 仅顶层清单 | GHSA-MANIFEST-DIRECT-085，==2.0.0 受影响，2.1.0 修复 | 可直接修正 direct_fix | 清单团队把 pyproject.toml 中的 manifest-direct==2.0.0 改为 ==2.1.0，无需打包团队介入。 |
| lock-transitive | 仅 app 打包锁（shared-runtime 的传递依赖，已登记） | GHSA-LOCK-TRANSITIVE-085，0.9.0 受影响，0.9.1 修复 | 可直接修正 direct_fix | 打包团队用打包工具刷新 pylock.app.toml 中 lock-transitive 到 0.9.1。 |
| worker-job | 仅 worker 打包锁（已登记） | GHSA-WORKER-JOB-085，1.2.0 受影响，1.2.1 修复 | 可直接修正 direct_fix | 打包团队刷新 pylock.worker.toml 中 worker-job 到 1.2.1。 |
| ghost-build-pkg | 仅 app 打包锁，且不在 app-runtime 的 registration 中 | GHSA-GHOST-BUILD-085 | 缺失构建登记 missing_build_registration | 打包团队在责任映射 registration / 顶层清单中补登记，或从锁中移除并重新解析；公告证据附加在同一条结论上。 |
| shared-util | 顶层清单 + app 打包锁 | 无 | 跨域对照（无发现） | 清单约束 >=3.0,<4.0 覆盖钉版 3.2.1，跨域对照表标记 aligned，无需动作。 |
| worker-transitive | 仅 worker 打包锁 | 无 | 无发现 | 已登记且无公告。 |

预期汇总（基于 advisories.json）：5 条发现
（coordinated=1、direct_fix=3、missing_build_registration=1），6 个团队动作
（清单团队 2 个、打包团队 4 个），1 组联动，2 个跨责任域包。

## 运行方式

在仓库根目录执行（使用仓库虚拟环境）：

~~~
.venv/bin/python -m pip_audit.responsibility \
  --map test/assets/responsibility/responsibility.toml \
  --format markdown
~~~

输出机器可读 JSON：

~~~
.venv/bin/python -m pip_audit.responsibility \
  --map test/assets/responsibility/responsibility.toml \
  --format json --fail-on none
~~~

只使用旧版 pip-audit JSON 报告作为证据（不读本地公告目录）：

~~~
.venv/bin/python -m pip_audit.responsibility \
  --map test/assets/responsibility/responsibility.toml \
  --advisories none \
  --audit-report test/assets/responsibility/legacy-pip-audit.json \
  --format json --fail-on none
~~~

该模式下预期 2 条发现：ghost-build-pkg 的缺失构建登记，以及 shared-runtime 的
跨域联动（证据 ID 为 PYSEC-2026-0850）。

## 映射文件格式

- teams：数组，每项含 id、name、role（top_manifest 或 target_lock）、可选 contact。
- sources：数组，每项含 path（相对映射文件）、team（团队 id）、kind
  （pyproject_manifest / requirements / pylock）、可选 target、label，
  以及 pylock 源可选的 registration（规范包名列表，即该打包目标的构建登记）。
- advisory_catalog：映射文件同级的本地公告目录 JSON 路径。

未提供 registration 时，工具会把顶层清单直接依赖作为根，沿 pylock 包内
dependencies 边计算登记闭包。


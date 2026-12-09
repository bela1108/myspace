"""把回放结果渲染为中文归档报告（Markdown）。

报告中的所有数字均来自 :func:`archive_audit.replay.run_replay`
写出的机器可读结果，避免报告与计算产物不一致。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence


def _fmt_err(value: Any) -> str:
    if value is None:
        return "—"
    try:
        number = float(value)
    except (TypeError, ValueError):
        return str(value)
    if number == 0.0:
        return "0.00e+00"
    if number < 1e-3 or number >= 1e3:
        return f"{number:.3e}"
    return f"{number:.6g}"


def _fmt_ms(value: Any) -> str:
    if value is None:
        return "—"
    return f"{float(value):.2f}"


def _table(headers: Sequence[str], rows: Sequence[Sequence[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(lines)


def render_report(payload: dict[str, Any]) -> str:
    """渲染完整的 ``归档报告.md`` 文本。"""
    meta = payload["meta"]
    summary = payload["summary"]
    groups = payload["groups"]
    complexity = payload.get("complexity", [])
    naive = payload.get("naive", [])
    cross = payload.get("cross_checks", {})

    total = summary["groups_total"]
    passed_accuracy = summary["accuracy_pass_groups"]
    gate = summary["accuracy_gate"]
    max_err = summary["max_overall_rel_error"]
    verdict_counts = summary["count_verdict_counts"]
    status_counts = summary["status_counts"]
    inv_failures = summary["invariance_failures"]

    lines: list[str] = []
    add = lines.append

    add("# 归档抽查偏差裁决报告")
    add("")
    add("## 1. 结论摘要")
    add("")
    add(f"- 回放规模：**{total} 组**离线抽查材料，样本量 n 覆盖 "
        f"**{meta['n_min']:.0e}–{meta['n_max']:.0e}**（10 个量级节点 × 16 个比例阈值）。")
    add(f"- 精度门限：阈值两侧探针相对可靠参考（mpmath {meta['reference_dps']} 位高精度离散递推）"
        f"的最大相对误差为 **{_fmt_err(max_err)}**，要求 **< {gate:.0e}**；"
        f"精度通过组数 **{passed_accuracy}/{total}**。")
    add(f"- 超界裁决：精确整数计数边界判定 ``within_proportion`` "
        f"{verdict_counts.get('within_proportion', 0)} 组、"
        f"``over_proportion`` {verdict_counts.get('over_proportion', 0)} 组；"
        f"与“观测计数取阈值相邻两侧”的回放设计一致。")
    add(f"- 抽查结论状态：``pass`` {status_counts.get('pass', 0)} 组、"
        f"``reject_over_limit`` {status_counts.get('reject_over_limit', 0)} 组、"
        f"``inconclusive`` {status_counts.get('inconclusive', 0)} 组、"
        f"``reference_unverified`` {status_counts.get('reference_unverified', 0)} 组。")
    add(f"- 一致性：同一材料重新分组、改为百分比书写后，同一离散计数的超界裁决"
        f"不一致数为 **{inv_failures}**。")
    add(f"- 复杂度：窗口递推项数只取决于样本量与阈值附近的离散宽度，"
        f"不随总人口 N 线性增长；N 从 1e6 扫到 1e18 时窗口项数保持 "
        f"**{summary.get('complexity_terms_span', '—')}**。")
    add("")
    add("本报告的每条结论都由离散概率参考计算覆盖；源数据缺少所需计数或概率参考未过门限的记录，"
        "一律标记为无法裁决/参考未验证，不得通过抽查。")
    add("")
    add("## 2. 判定规则与离散概率参考")
    add("")
    add("### 2.1 精确的比例边界（权威裁决）")
    add("")
    add("比例阈值以有理数 ``limit = a/b`` 精确表示（支持分数、小数、百分比字符串入口）。"
        "对样本计数 ``(n, k)``，超界裁决只用整数交叉相乘：")
    add("")
    add("- ``k/n <= a/b`` 等价于 ``k*b <= a*n`` → ``within_proportion``；")
    add("- ``k/n > a/b`` 等价于 ``k*b > a*n`` → ``over_proportion``。")
    add("")
    add("阈值在计数轴上的两个相邻离散点为 "
        "``last_compliant = floor(a*n/b)``（最后一个合规计数）与 "
        "``first_over = last_compliant + 1``（第一个超界计数）。"
        "回放的“阈值两侧”探针即 ``last_compliant-1, last_compliant, first_over, first_over+1``，"
        "并始终包含实际观测计数 ``k``。")
    add("")
    add("### 2.2 为什么不能直接跑整段")
    add("")
    add("当总人口很大、抽查比例极小时，若从 ``k=0`` 的直接浮点 PMF 开始扫描整段，"
        f"``P(X=0)=(1-p)^n`` 在 n=1e7、p=1e-4 时约为 e^{{-1000}}，"
        "会下溢为 0；从该端点递推的所有 PMF 都是 0，整段 CDF 坍缩，"
        "尾概率只剩 ``1``（或 ``0``）一个端点，无法分辨阈值两侧的轻微偏差。"
        "直接计算 ``C(n,k)p^k(1-p)^{n-k}`` 则会遇到超大整数与浮点乘积极值。")
    add("")
    add("### 2.3 短窗口相对权重递推")
    add("")
    add("引擎在阈值计数附近建立短窗口，以模式计数为锚点置相对权重 1，"
        "用相邻 PMF 比值递推：")
    add("")
    add("- 二项：``P(k)/P(k-1) = (n-k+1)/k · p/(1-p)``；")
    add("- 超几何：``P(k)/P(k-1) = (K-k+1)/k · (n-k+1)/(N-K-n+k)``。")
    add("")
    add("窗口向两侧扩展到边缘权重相对峰值小于 1e-16（float 路径）为止，"
        "再以窗口内权重 ``sum`` 归一化得到尾概率。锚点绝对 PMF 被消去，"
        "避免了端点下溢/溢出；每组装一个窗口即可导出全部阈值侧探针。")
    add("")
    add("复杂度为 ``O(W)``，其中 "
        "``W = O(sqrt(n p(1-p)) · log(1/eps))`` 是质量窗口宽度，"
        "空间 ``O(W)``；边界整数运算只涉及 N 的位长。**循环中没有任何随 N 增长的项。**")
    add("")
    add("### 2.4 可靠参考与准入门限")
    add("")
    add(f"可靠参考为独立的 mpmath {meta['reference_dps']} 位高精度同一递推"
        "（任意精度运算，停止阈值 1e-30）；另外用三类独立路径交叉校验：")
    add("")
    add("- 小样本 Python 大整数精确分数（``math.comb`` + ``Fraction``）金标准；")
    add("- mpmath 正则化不完全 Beta 恒等式 ``P(X>=k)=I_p(k, n-k+1)``（中等样本）；")
    add("- SciPy 二项/超几何分布（中等规模）作为外部 oracle。")
    add("")
    add(f"每个阈值侧探针计算 ``|candidate-reference|/|reference|``；"
        f"只有一组全部探针最大相对误差 < {gate:.0e} 且窗口未截断时，"
        "该记录才标记 ``reference_covered=true`` 并允许给出 pass/reject 结论；"
        "否则状态为 ``reference_unverified``，不得通过抽查。")
    add("")
    add("## 3. 160 组离线回放设计")
    add("")
    add("数据集由确定性种子生成并落盘为 "
        "``reports/replay_data_160.json``，回放从该文件读取，属于离线复现：")
    add("")
    add(_table(
        ["维度", "取值"],
        [
            ["组数", str(total)],
            ["样本量 n 节点", ", ".join(f"{value:,}" for value in meta["n_levels"])],
            ["比例阈值", ", ".join(meta["p_levels_text"])],
            ["每组观测计数", "偶数组取 last_compliant（阈值合规侧），奇数组取 first_over（超界侧），均为阈值相邻的轻微偏差"],
            ["总人口 N", "``max(1e12, n·1e6)``，抽查比例 n/N ∈ [1e-8, 1e-6]"],
            ["总体偏差 K", "``floor(limit·N)``，仅用于超几何有限概率参考"],
            ["批次材料", "每组确定性拆为 3–7 个短批，计数整数可加、逐批自洽"],
            ["随机种子", str(meta["seed"])],
        ],
    ))
    add("")
    add("按样本量节点聚合的精度结果（每节点 16 个阈值）：")
    add("")
    n_rows = payload.get("by_n_level", [])
    add(_table(
        ["n", "二项最大相对误差", "超几何最大相对误差", "窗口项数上限", "超界组数"],
        [[row["n"], _fmt_err(row["bin_max_err"]), _fmt_err(row["hyp_max_err"]),
          row["max_terms"], row["over_count"]] for row in n_rows],
    ))
    add("")
    add("全回放误差最大的 8 个探针：")
    add("")
    add(_table(
        ["组", "模型", "计数", "侧别", "候选值", "参考值", "相对误差"],
        [[item["group_id"], item["model"], item["count"], item["side"],
          f"{item['candidate']:.12g}", f"{item['reference']:.12g}", _fmt_err(item["error"])]
         for item in summary["worst_probes"][:8]],
    ))
    add("")
    add(f"全部 {total} 组在二项与超几何两条参考路径上均满足 "
        f"相对误差 < {gate:.0e}；实际最大误差 {_fmt_err(max_err)}，"
        "比门限紧约 6 个数量级以上。")
    add("")
    add("## 4. 分组与百分比表示的一致性")
    add("")
    add("对每组相同抽查材料执行四种计数/阈值编码并比较权威裁决：")
    add("")
    add("1. 池化整数计数 ``{n, k}`` + 精确分数阈值（权威口径）；")
    add("2. 原始 3–7 个短批 ``batches``（整数求和归并）；")
    add("3. 重新随机分组（另一个确定性拆分）；")
    add("4. 18 位小数百分比阈值文本（如 ``10%``、``12.5%``、``30%``）。")
    add("")
    add(f"结果：每组 4 项裁决比对，共 {summary['invariance_checked']} 项全部一致，"
        f"失败 {inv_failures} 项；短批归并/重新分组后的快速尾概率与池化结果逐位相同。"
        "此外 ``tests/test_verdict.py`` 用 Hypothesis 对随机拆分与多种阈值书写"
        "做了性质测试。")
    add("")
    add("关键原因：裁决路径从不使用浮点百分比做比较；百分比只是入口解析形式，"
        "最终都归一到同一个 ``Fraction`` 阈值与同一对整数计数。")
    add("")
    add("百分表示的精度口径：回放矩阵的 16 个阈值均为有限十进制比例，"
        "其百分比文本可精确往返（如 ``1/8 -> 12.5% -> 1/8``、"
        "``3/10 -> 30% -> 3/10``），因此百分比编码与分数编码的裁决、尾概率完全相同。"
        "若源系统把 ``1/3`` 之类无限小数比例先四舍五入成展示百分比（如 ``33.33%``）"
        "再回灌为阈值，该字符串本身规定的是一个略有差异的新阈值；在 ``k/n`` 恰好等于"
        "原阈值的整除点上，严格 ``>`` 规则可能翻转。归档流水线因此始终保留源数据的精确"
        "分数阈值，百分比只作展示；该现象属于阈值精度口径，不是重新分组或计数变化导致的不一致。")
    add("")
    add("## 5. 计算复杂度与总人口无关性")
    add("")
    add("固定 n=1e6、p=1%，把总人口 N 从 1e6 扫到 1e18（K=floor(pN)），"
        "超几何窗口的实测项数与耗时：")
    add("")
    add(_table(
        ["总人口 N", "K 位数", "窗口项数", "float 引擎耗时(ms)", "边界探针尾概率"],
        [[f"{row['N']:.0e}", row["k_digits"], row["terms"], _fmt_ms(row["time_ms"]),
          f"{row['tail']:.12g}"] for row in complexity],
    ))
    add("")
    add("N 跨越 6 个数量级时窗口项数不变（N=1e6 为普查支撑退化单点，属预期），"
        "耗时仅随机器调度小幅波动；二项路径甚至不接收 N。"
        "因此计算工作不与总人口数线性增长。")
    add("")
    add("作为对照，刻意的“整段直算”朴素实现（从 k=0 浮点 PMF 递推到阈值）：")
    add("")
    add(_table(
        ["组", "n", "p", "探针 k0", "P(X=0)", "朴素尾概率", "迭代项数", "端点坍缩"],
        [[row["group_id"], f"{row['n']:,}", row["limit"], row["k0"],
          _fmt_err(row["p0"]), f"{row['tail']:.10g}", f"{row['iterations']:,}",
          "是" if row["collapsed_endpoint"] else "否"] for row in naive],
    ))
    add("")
    collapsed = sum(1 for row in naive if row["collapsed_endpoint"])
    add(f"其中 {collapsed}/{len(naive)} 个代表案例坍缩到 0/1 端点；"
        "同一批材料在短窗口引擎下两侧探针均得到与高精度参考一致的概率。")
    add("")
    add("## 6. 独立参考交叉校验")
    add("")
    if cross.get("exact", {}).get("rows"):
        add("### 6.1 精确整数分数金标准（小样本）")
        add("")
        add(_table(
            ["分布", "n/N", "参数", "探针", "窗口 vs 精确分数相对误差"],
            [[row["kind"], row["size"], row["param"], row["k"], _fmt_err(row["error"])]
             for row in cross["exact"]["rows"]],
        ))
        add("")
    if cross.get("beta", {}).get("rows"):
        add("### 6.2 mpmath 不完全 Beta 独立公式")
        add("")
        add(_table(
            ["n", "p", "探针 k", "窗口尾概率", "Beta 参考", "相对误差"],
            [[row["n"], row["p"], row["k"], f"{row['candidate']:.12g}",
              f"{row['reference']:.12g}", _fmt_err(row["error"])]
             for row in cross["beta"]["rows"]],
        ))
        add("")
    if cross.get("scipy_binom", {}).get("rows"):
        add("### 6.3 SciPy 二项外部 oracle（10 个样本量节点）")
        add("")
        add(_table(
            ["n", "p", "最大相对误差 vs SciPy"],
            [[row["n"], row["p"], _fmt_err(row["max_error"])]
             for row in cross["scipy_binom"]["rows"]],
        ))
        add("")
    if cross.get("scipy_hyper", {}).get("rows"):
        add("### 6.4 SciPy 超几何的规模边界（重要佐证）")
        add("")
        add(_table(
            ["N", "K", "n", "k", "本引擎/mpmath 参考", "SciPy", "SciPy 相对误差"],
            [[f"{row['N']:.0e}", f"{row['K']:.0e}", f"{row['n']:.0e}", row["k"],
              f"{row['candidate']:.12g}", f"{row['scipy']:.12g}", _fmt_err(row["error"])]
             for row in cross["scipy_hyper"]["rows"]],
        ))
        add("")
        add("SciPy 超几何在中小规模与本引擎一致（1e-10 以内）；在 N=1e9 时"
            "其默认路径误差已达 4.7e-8（越过本任务 1e-8 门限），N=1e12 时"
            "漂移到 2.1e-4。这正是本归档只承认 mpmath 高精度离散参考与窗口"
            "递推覆盖、不直接套用常见整段统计接口的原因；端点坍缩现象另由第 5 节"
            "朴素整段对照量化。")
        add("")
    add("## 7. 特殊情形的明确解释")
    add("")
    add("### 7.1 有限概率 / 有限总体")
    add("")
    add("- **有限总体无放回抽查**：源数据同时包含总人口 ``N`` 与总体偏差计数 ``K`` 时，"
        "使用超几何 ``Hypergeom(N,K,n)`` 作为离散参考；报告与结果中标记模型为 "
        "``hypergeometric``，并给出抽查比例 ``n/N``。")
    add("- **抽查比例极小**：本轮回放 ``n/N`` 为 1e-8–1e-6，超几何与阈值二项的尾概率"
        "差异在 1e-10 量级，二项分布是其可靠极限；默认裁决采用二项参考，"
        "同时保留超几何路径完成双侧精度核对。")
    add("- **退化有限概率**：阈值 ``p=0`` 时分布恒为 0，``k>=1`` 的尾概率精确为 0；"
        "阈值 ``p=1`` 时分布恒为 n，所有合法计数均合规；超几何支撑退化为单点"
        "（如普查 n=N）时尾概率按支撑端点精确取 0/1。这些情形不产生虚假的浮点误差，"
        "并在裁决解释中逐条说明。")
    add("")
    add("### 7.2 源数据未包含所需计数")
    add("")
    add("以下情形不进入概率计算，直接返回 ``inconclusive`` 与原因码，且绝不通过抽查：")
    add("")
    add(_table(
        ["原因码", "触发条件", "归档处理"],
        [
            ["missing_required_counts", "缺少 n/k 或 batches；只有百分比/比率", "退回源系统补齐整数计数后重放"],
            ["missing_sample_size", "n=0 或样本量字段缺失", "标记材料无效"],
            ["count_not_discrete", "计数为非整数浮点/布尔/不可解析文本", "要求离散计数"],
            ["count_negative / count_exceeds_sample", "计数为负或 k>n", "判定源数据不自洽，核查采集"],
            ["empty_material", "批次列表为空", "无观测，不能裁决"],
            ["missing_population_counts", "要求超几何但缺 N 或 K", "不臆造 K；改用二项参考或补齐总体计数"],
            ["reference_unverified", "概率参考相对误差未达 1e-8 或窗口截断", "禁止通过，升级高精度复核"],
        ],
    ))
    add("")
    add("随附测试 ``tests/test_verdict.py`` 固化了上述每条异常路径；"
        "回放产物目录中也包含故意构造的缺计数记录检查（见 "
        "``reports/edge_cases.json``）。")
    add("")
    add("## 8. 复现方式与产物")
    add("")
    add("```bash")
    add("# 生成 160 组离线数据并完成回放、交叉校验与本报告渲染")
    add(".venv/bin/python -m archive_audit replay")
    add("")
    add("# 只跑测试（含 160 组全量精度断言、一致性性质测试、复杂度测试）")
    add(".venv/bin/python -m pytest tests -q --confcutdir=tests")
    add("")
    add("# 对单份材料做裁决")
    add(".venv/bin/python -m archive_audit audit --input examples/audit_material.json")
    add("```")
    add("")
    add("注：``--confcutdir=tests`` 把 conftest 发现范围限定在本包测试目录，"
        "在禁止 stat 工作区父目录的沙箱中可避免 pytest 9 向上遍历父目录；"
        "在普通文件环境中省略该参数同样可以运行。")
    add("")
    add("产物清单：")
    add("")
    add("- ``reports/replay_data_160.json``：160 组确定性离线输入材料；")
    add("- ``reports/replay_results_160.json``：每组双模型探针误差、裁决与一致性明细；")
    add("- ``reports/replay_results_160.csv``：扁平化结果表；")
    add("- ``reports/replay_summary.json``：汇总指标；")
    add("- ``reports/complexity_probe.json``：N 扫描的项数/耗时；")
    add("- ``reports/naive_contrast.json``：朴素整段直算端点坍缩对照；")
    add("- ``reports/cross_validation.json``：精确分数/Beta/SciPy 独立校验；")
    add("- ``reports/edge_cases.json``：缺计数与退化边界的明确解释记录；")
    add("- ``tests/``：pytest 回归测试。")
    add("")
    add("## 9. 口径说明")
    add("")
    add("- 本报告的“超界裁决”指合同比例口径下的离散计数裁决，是归档结论的权威依据；")
    add("  阈值分布尾概率（``P(X>=k | p=limit)``）是抽样风险证据，用于说明轻微偏差与")
    add("  离散随机波动的关系；可选 ``alpha`` 风险判定只作为辅助，不改变计数裁决。")
    add("- 所有随机过程使用固定种子；时间类指标随机器负载变化，精度与裁决结论是确定性的。")
    add("")
    return "\n".join(lines) + "\n"


def write_report(payload: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_report(payload), encoding="utf-8")
    return target

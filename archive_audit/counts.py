"""离散计数与比例阈值的精确模型。

归档抽查的裁决只允许基于整数计数：比例阈值以 :class:`fractions.Fraction`
精确表示，越界裁决用整数交叉相乘完成。百分比、小数、``1/100`` 等写法
只在入口处归一化为同一个有理数，绝不参与浮点比较。
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any, Iterable, Mapping, Sequence

#: 源数据中样本量字段的可接受别名。
N_KEYS = ("n", "sample_size", "sample_n", "inspected", "total", "total_count")
#: 源数据中偏差/不合格计数的可接受别名。
K_KEYS = ("k", "defects", "defect_count", "bad", "bad_count",
          "deviations", "deviation_count", "failures", "nonconforming")
#: 批次列表字段的可接受别名。
BATCH_KEYS = ("batches", "groups", "lots", "segments", "batch_materials")


class AuditDataError(ValueError):
    """源数据缺少裁决所需的离散计数或计数不合法。

    ``code`` 是机器可读的原因码，``message`` 是写入归档报告的明确解释。
    这类记录必须返回 ``inconclusive``，不得静默猜测或通过抽查。
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def as_count(value: Any, field: str = "count") -> int:
    """把源数据值归一化为非负整数离散计数。

    接受 ``int`` 与整数值浮点（例如 JSON 中的 ``3.0``）；布尔值、
    非整数浮点、字符串数字以外的类型一律拒绝。
    """
    if isinstance(value, bool):
        raise AuditDataError(
            "count_not_discrete",
            f"字段 {field}={value!r} 是布尔值，不是离散计数；抽查裁决需要整数计数。",
        )
    if isinstance(value, int):
        result = value
    elif isinstance(value, float):
        if not value.is_integer():
            raise AuditDataError(
                "count_not_discrete",
                f"字段 {field}={value!r} 不是整数；同一离散计数不能按连续值裁决。",
            )
        result = int(value)
    elif isinstance(value, str):
        text = value.strip()
        try:
            result = int(text)
        except ValueError:
            try:
                decimal_value = Decimal(text)
            except InvalidOperation:
                raise AuditDataError(
                    "count_not_discrete",
                    f"字段 {field}={value!r} 无法解析为整数计数。",
                ) from None
            if decimal_value != decimal_value.to_integral_value():
                raise AuditDataError(
                    "count_not_discrete",
                    f"字段 {field}={value!r} 不是整数计数。",
                )
            result = int(decimal_value)
    else:
        raise AuditDataError(
            "count_not_discrete",+            f"字段 {field}={value!r}（类型 {type(value).__name__}）不是离散整数计数。",
        )
    if result < 0:
        raise AuditDataError(
            "count_negative",
            f"字段 {field}={result} 为负数；计数不能为负。",
        )
    return result


def parse_limit(value: Any) -> Fraction:
    """把比例阈值解析为精确 :class:`Fraction`。

    支持：

    - ``Fraction`` / 整数（``1`` 表示 100%）；
    - 浮点按其最短十进制表示解析（``0.01`` -> ``1/100``）；
    - 字符串 ``"0.01"``、``"1/100"``、``"1%"``、``"0.01%"``；
    - :class:`Decimal`。

    阈值必须落在 ``[0, 1]``；``0`` 与 ``1`` 是允许的退化有限概率边界。
    """
    if isinstance(value, Fraction):
        limit = value
    elif isinstance(value, bool):
        raise AuditDataError("invalid_limit", f"阈值 {value!r} 不是合法比例。")
    elif isinstance(value, int):
        limit = Fraction(value, 1)
    elif isinstance(value, float):
        limit = Fraction(Decimal(str(value)))
    elif isinstance(value, Decimal):
        limit = Fraction(value)
    elif isinstance(value, str):
        text = value.strip().replace("，", ",").replace(",", "")
        if not text:
            raise AuditDataError("missing_limit", "比例阈值为空；无法确定超界标准。")
        is_percent = text.endswith("%")
        if is_percent:
            text = text[:-1].strip()
        if "/" in text:
            numerator_text, denominator_text = text.split("/", 1)
            try:
                limit = Fraction(int(numerator_text.strip()), int(denominator_text.strip()))
            except (ValueError, ZeroDivisionError):
                raise AuditDataError(
                    "invalid_limit", f"阈值 {value!r} 不是合法的分数 a/b。"
                ) from None
        else:
            try:
                limit = Fraction(Decimal(text))
            except InvalidOperation:
                raise AuditDataError(
                    "invalid_limit", f"阈值 {value!r} 无法解析为比例。"
                ) from None
        if is_percent:
            limit /= 100
    else:
        raise AuditDataError(
            "invalid_limit", f"阈值 {value!r}（类型 {type(value).__name__}）不受支持。"
        )
    if limit < 0 or limit > 1:
        raise AuditDataError(
            "limit_out_of_range",
            f"比例阈值 {limit} 落在 [0,1] 之外；不合格比例阈值必须是 0 到 1 之间的比例。",
        )
    return limit


def percent_text(limit: Fraction, digits: int = 12) -> str:
    """把精确比例格式化为百分比文本（仅用于报告展示，不参与裁决）。"""
    percent = Decimal(limit.numerator * 100) / Decimal(limit.denominator)
    quantized = percent.quantize(Decimal(1).scaleb(-digits))
    text = format(quantized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return f"{text}%"


@dataclass(frozen=True)
class Batch:
    """一个短批的离散抽查材料：``n`` 件样本中 ``k`` 件偏差。"""

    n: int
    k: int

    def __post_init__(self) -> None:
        validate_counts(self.n, self.k)


def validate_counts(n: Any, k: Any) -> tuple[int, int]:
    """校验样本量与偏差计数，返回规范化后的整数对。"""
    sample_size = as_count(n, "n")
    defects = as_count(k, "k")
    if sample_size == 0:
        raise AuditDataError(
            "missing_sample_size",
            "抽查样本量 n=0：没有任何离散观测，不能计算比例或概率参考。",
        )
    if defects > sample_size:
        raise AuditDataError(
            "count_exceeds_sample",
            f"偏差计数 k={defects} 大于样本量 n={sample_size}；源数据计数不自洽。",
        )
    return sample_size, defects


def _pick_key(mapping: Mapping[str, Any], keys: Sequence[str], what: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    raise AuditDataError(
        "missing_required_counts",
        f"源数据未包含所需计数：找不到 {what} 字段（接受的字段名：{', '.join(keys)}）。"
        "归档裁决必须有整数样本量 n 与偏差计数 k；缺少计数时只能标记为无法裁决。",
    )


def coerce_batch(value: Any) -> Batch:
    """把 ``(n, k)`` 元组、``Batch`` 或字典归一化为 :class:`Batch`。"""
    if isinstance(value, Batch):
        return value
    if isinstance(value, Mapping):
        n_value = _pick_key(value, N_KEYS, "样本量 n")
        k_value = _pick_key(value, K_KEYS, "偏差计数 k")
        n_int, k_int = validate_counts(n_value, k_value)
        return Batch(n_int, k_int)
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        if len(value) != 2:
            raise AuditDataError(
                "malformed_batch",
                f"批次 {value!r} 必须是 (n, k) 二元组。",
            )
        n_int, k_int = validate_counts(value[0], value[1])
        return Batch(n_int, k_int)
    raise AuditDataError(
        "malformed_material",
        f"抽查材料 {value!r} 无法识别；需要 {{'n':..., 'k':...}} 或批次列表。",
    )


def pool_batches(batches: Iterable[Any]) -> tuple[int, int]:
    """把相同抽查材料的多个短批按离散计数精确归并为 ``(sum n, sum k)``。

    归并只做整数加法，因此重新分组不会改变同一离散计数下的裁决。
    """
    total_n = 0
    total_k = 0
    count = 0
    for raw_batch in batches:
        batch = coerce_batch(raw_batch)
        total_n += batch.n
        total_k += batch.k
        count += 1
    if count == 0:
        raise AuditDataError(
            "empty_material",
            "抽查材料为空：没有任何批次或计数，无法进行离散概率参考覆盖。",
        )
    validate_counts(total_n, total_k)
    return total_n, total_k


def normalize_material(material: Any) -> tuple[int, int]:
    """把单组材料或批次集合归一化为池化整数计数 ``(n, k)``。"""
    if isinstance(material, Batch):
        return material.n, material.k
    if isinstance(material, Mapping):
        for batch_key in BATCH_KEYS:
            if batch_key in material and material[batch_key] is not None:
                return pool_batches(material[batch_key])
        if any(key in material for key in N_KEYS) and any(key in material for key in K_KEYS):
            return pool_batches([material])
        raise AuditDataError(
            "missing_required_counts",
            "源数据未包含所需计数：材料中既没有 n/k 计数字段，也没有 batches 批次列表；"
            "仅有百分比或比率不能替代离散计数（同一百分比可对应不同 n,k）。",
        )
    if isinstance(material, Sequence) and not isinstance(material, (str, bytes)):
        return pool_batches(material)
    raise AuditDataError(
        "malformed_material",
        f"抽查材料 {material!r} 无法识别；支持单组 {{'n','k'}} 或批次列表。",
    )


@dataclass(frozen=True)
class Boundary:
    """比例阈值在样本离散计数轴上的整数边界。

    - ``last_compliant``：满足 ``k/n <= limit`` 的最大整数计数；
    - ``first_over``：第一个满足 ``k/n > limit`` 的整数计数
      （阈值恰为整数比时为 ``last_compliant + 1``）。
    """

    n: int
    limit: Fraction
    last_compliant: int
    first_over: int

    @property
    def limit_canonical(self) -> str:
        return f"{self.limit.numerator}/{self.limit.denominator}"

    @property
    def limit_percent(self) -> str:
        return percent_text(self.limit)

    def side_probes(self, extra: int = 1) -> list[int]:
        """返回阈值两侧用于概率参考核对的合法探针计数（去重、有序）。"""
        candidates = [self.last_compliant, self.first_over]
        for delta in range(1, extra + 1):
            candidates.append(self.last_compliant - delta)
            candidates.append(self.first_over + delta)
        probes = {count for count in candidates if 0 <= count <= self.n}
        return sorted(probes)


def boundary_counts(n: int, limit: Fraction) -> Boundary:
    """用整数交叉相乘求阈值对应的离散分界计数，不经过浮点。"""
    n_int = as_count(n, "n")
    if n_int == 0:
        raise AuditDataError("missing_sample_size", "样本量 n=0，无法确定阈值计数边界。")
    if not isinstance(limit, Fraction):
        limit = parse_limit(limit)
    product = limit.numerator * n_int
    last_compliant = product // limit.denominator
    first_over = last_compliant + 1
    return Boundary(n=n_int, limit=limit, last_compliant=last_compliant,
                    first_over=first_over)


def count_verdict(n: int, k: int, limit: Fraction) -> str:
    """返回同一离散计数下恒定的超界裁决。

    返回 ``"within_proportion"``（``k/n <= limit``）或
    ``"over_proportion"``（``k/n > limit``）。判定全部使用整数运算，
    与材料如何分组、阈值用分数还是百分比书写无关。
    """
    n_int, k_int = validate_counts(n, k)
    if not isinstance(limit, Fraction):
        limit = parse_limit(limit)
    if k_int * limit.denominator > limit.numerator * n_int:
        return "over_proportion"
    return "within_proportion"


def exact_rate_percent(n: int, k: int) -> str:
    """把离散计数渲染为精确百分比文本（展示用）。"""
    n_int, k_int = validate_counts(n, k)
    return percent_text(Fraction(k_int, n_int))

"""Domain catalog for the payment-order constraint graph.

Encodes the business scenario: a payment order carries ordinary contact
fields (nested contact) and a reviewer-only internal remark
(internal_note, 仅审签岗).  Selecting the offline-cash category
(offline_cash) activates one relationship set on the contact group and a
different set on the restricted remark group; offline-check has its own
contact-side rule.  Every rule names the single field that owns the error.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from .graph import (
    Access,
    ConstraintGraph,
    ConstraintRule,
    FieldGroup,
    FieldNode,
    GraphEdge,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

ONLINE_BANK = "online_bank"
OFFLINE_CASH = "offline_cash"
OFFLINE_CHECK = "offline_check"

PAYMENT_METHOD_VALUES: tuple[str, ...] = (ONLINE_BANK, OFFLINE_CASH, OFFLINE_CHECK)

#: Mainland mobile number used by the offline-cash contact relationship.
MOBILE_PHONE_RE = re.compile(r"^1[3-9]\d{9}$")

#: Internal cash remark shape: 现金交收-<voucher code 6+>-<phone tail 4>.
INTERNAL_CASH_NOTE_RE = re.compile(r"^现金交收-([A-Z0-9]{6,})-(\d{4})$")

CASH_NOTE_EXAMPLE = "现金交收-CASH8F3K2Q-8000"


def _contact(data: Mapping[str, Any]) -> dict[str, Any]:
    contact = data.get("contact")
    return contact if isinstance(contact, dict) else {}


def _is_cash(data: Mapping[str, Any]) -> bool:
    return data.get("payment_method") == OFFLINE_CASH


def _is_check(data: Mapping[str, Any]) -> bool:
    return data.get("payment_method") == OFFLINE_CHECK


# -- public / contact-group rules (executed on every path) -----------------


def _check_cash_contact_name(data: Mapping[str, Any]) -> str | None:
    name = _contact(data).get("name")
    if not isinstance(name, str) or len(name.strip()) < 2:
        return "线下现金付款须登记普通联系人姓名（不少于 2 个字符）"
    return None


def _check_cash_contact_phone(data: Mapping[str, Any]) -> str | None:
    phone = _contact(data).get("phone")
    if not isinstance(phone, str) or MOBILE_PHONE_RE.fullmatch(phone.strip()) is None:
        return "线下现金付款须提供有效的 11 位手机号（1[3-9] 开头）作为交收联系电话"
    return None


def _check_check_contact_company(data: Mapping[str, Any]) -> str | None:
    company = _contact(data).get("company")
    if not isinstance(company, str) or not company.strip():
        return "线下支票付款须填写联系人单位（支票抬头）"
    return None


# -- restricted / internal-remark rules (reviewer path only) ---------------


def _check_cash_note_required(data: Mapping[str, Any]) -> str | None:
    note = data.get("internal_note")
    if not isinstance(note, str) or not note.strip():
        return (
            "线下现金付款的内部备注为审签必填项，须记录现金交收安排（凭证码与手机尾号）"
        )
    return None


def _check_cash_note_format(data: Mapping[str, Any]) -> str | None:
    note = data.get("internal_note")
    if not isinstance(note, str) or not note.strip():
        # The required rule owns empty/missing notes.
        return None
    if INTERNAL_CASH_NOTE_RE.fullmatch(note.strip()) is None:
        return (
            "内部备注须符合格式「现金交收-凭证码-手机尾号4位」，"
            f"例如：{CASH_NOTE_EXAMPLE}"
        )
    return None


def _check_cash_note_phone_tail(data: Mapping[str, Any]) -> str | None:
    """Cross-group relation: the note tail must match the contact phone."""
    note = data.get("internal_note")
    phone = _contact(data).get("phone")
    if not isinstance(note, str) or not note.strip():
        return None
    match = INTERNAL_CASH_NOTE_RE.fullmatch(note.strip())
    if match is None:
        # The format rule owns malformed notes.
        return None
    if not isinstance(phone, str) or MOBILE_PHONE_RE.fullmatch(phone.strip()) is None:
        # The public phone rule owns invalid contact numbers.
        return None
    note_tail = match.group(2)
    phone_tail = phone.strip()[-4:]
    if note_tail != phone_tail:
        return (
            f"内部备注登记的手机尾号 {note_tail} 与普通联系人手机号尾号 "
            f"{phone_tail} 不一致，须由审签岗核对后更正"
        )
    return None


def build_payment_graph() -> ConstraintGraph:
    """Construct the canonical payment-order cross-field constraint graph."""
    graph = ConstraintGraph(name="payment-order-cross-field-constraints")

    graph.add_node(
        FieldNode(
            path="order_id",
            label="付款单号",
            group=FieldGroup.ORDER,
            access=Access.PUBLIC,
            description="付款单业务编号，部分更新时作为定位键。",
        )
    )
    graph.add_node(
        FieldNode(
            path="payment_method",
            label="付款方式 / 线下付款类别",
            group=FieldGroup.DISCRIMINATOR,
            access=Access.PUBLIC,
            description="online_bank 线上转账；offline_cash 线下现金（触发专项关系）；offline_check 线下支票。",
        )
    )
    graph.add_node(
        FieldNode(
            path="contact",
            label="普通联系人（嵌套对象）",
            group=FieldGroup.CONTACT,
            access=Access.PUBLIC,
            description="Marshmallow Nested(ContactSchema)，含 name / phone / company。",
        )
    )
    graph.add_node(
        FieldNode(
            path="contact.name",
            label="联系人姓名",
            group=FieldGroup.CONTACT,
            access=Access.PUBLIC,
            description="线下现金交收联系人的真实姓名。",
        )
    )
    graph.add_node(
        FieldNode(
            path="contact.phone",
            label="联系电话",
            group=FieldGroup.CONTACT,
            access=Access.PUBLIC,
            description="线下现金交收联系手机号；与内部备注尾号交叉核对。",
        )
    )
    graph.add_node(
        FieldNode(
            path="contact.company",
            label="联系单位",
            group=FieldGroup.CONTACT,
            access=Access.PUBLIC,
            description="线下支票付款的抬头单位。",
        )
    )
    graph.add_node(
        FieldNode(
            path="internal_note",
            label="内部备注（仅审签岗）",
            group=FieldGroup.INTERNAL,
            access=Access.RESTRICTED,
            description="审签岗专属字段；低权限路径不声明、不加载、不校验、不回显，"
            "其变化不会在公共外部结果中产生可观察分支。",
        )
    )

    graph.add_rule(
        ConstraintRule(
            rule_id="PUB-CASH-CONTACT-NAME",
            label="线下现金要求联系人姓名",
            description="选择 offline_cash 后，普通联系人姓名必填且至少 2 个字符。",
            trigger='payment_method == "offline_cash"',
            when=_is_cash,
            validate=_check_cash_contact_name,
            responsible_field="contact.name",
            access=Access.PUBLIC,
            trigger_fields=("payment_method",),
            source_fields=("payment_method", "contact", "contact.name"),
            edges=(
                GraphEdge(
                    source="payment_method",
                    target="contact.name",
                    relation="线下现金触发：姓名必填且不少于2字",
                    rule_id="PUB-CASH-CONTACT-NAME",
                ),
            ),
        )
    )
    graph.add_rule(
        ConstraintRule(
            rule_id="PUB-CASH-CONTACT-PHONE",
            label="线下现金要求有效手机号",
            description="选择 offline_cash 后，contact.phone 必须是有效的 11 位大陆手机号。",
            trigger='payment_method == "offline_cash"',
            when=_is_cash,
            validate=_check_cash_contact_phone,
            responsible_field="contact.phone",
            access=Access.PUBLIC,
            trigger_fields=("payment_method",),
            source_fields=("payment_method", "contact", "contact.phone"),
            edges=(
                GraphEdge(
                    source="payment_method",
                    target="contact.phone",
                    relation="线下现金触发：有效手机号",
                    rule_id="PUB-CASH-CONTACT-PHONE",
                ),
            ),
        )
    )
    graph.add_rule(
        ConstraintRule(
            rule_id="PUB-CHECK-CONTACT-COMPANY",
            label="线下支票要求联系单位",
            description="选择 offline_check 后，contact.company 必填（支票抬头）。",
            trigger='payment_method == "offline_check"',
            when=_is_check,
            validate=_check_check_contact_company,
            responsible_field="contact.company",
            access=Access.PUBLIC,
            trigger_fields=("payment_method",),
            source_fields=("payment_method", "contact", "contact.company"),
            edges=(
                GraphEdge(
                    source="payment_method",
                    target="contact.company",
                    relation="线下支票触发：抬头单位必填",
                    rule_id="PUB-CHECK-CONTACT-COMPANY",
                ),
            ),
        )
    )
    graph.add_rule(
        ConstraintRule(
            rule_id="INT-CASH-NOTE-REQUIRED",
            label="线下现金内部备注必填",
            description="仅审签岗路径：offline_cash 单据必须填写内部备注。",
            trigger='payment_method == "offline_cash"',
            when=_is_cash,
            validate=_check_cash_note_required,
            responsible_field="internal_note",
            access=Access.RESTRICTED,
            trigger_fields=("payment_method",),
            source_fields=("payment_method", "internal_note"),
            edges=(
                GraphEdge(
                    source="payment_method",
                    target="internal_note",
                    relation="线下现金触发：内部备注必填（审签）",
                    rule_id="INT-CASH-NOTE-REQUIRED",
                ),
            ),
        )
    )
    graph.add_rule(
        ConstraintRule(
            rule_id="INT-CASH-NOTE-FORMAT",
            label="内部备注格式约束",
            description="仅审签岗路径：内部备注须匹配 现金交收-凭证码-手机尾号4位。",
            trigger='payment_method == "offline_cash" and internal_note present',
            when=_is_cash,
            validate=_check_cash_note_format,
            responsible_field="internal_note",
            access=Access.RESTRICTED,
            trigger_fields=("payment_method", "internal_note"),
            source_fields=("payment_method", "internal_note"),
            edges=(
                GraphEdge(
                    source="payment_method",
                    target="internal_note",
                    relation="线下现金触发：备注格式",
                    rule_id="INT-CASH-NOTE-FORMAT",
                ),
            ),
        )
    )
    graph.add_rule(
        ConstraintRule(
            rule_id="INT-CASH-NOTE-PHONE-TAIL",
            label="内部备注与联系人手机尾号交叉核对",
            description=(
                "仅审签岗路径的跨字段关系：备注中的 4 位尾号必须等于 contact.phone 尾号；"
                "错误归属于审签岗负责维护的 internal_note。"
            ),
            trigger='payment_method == "offline_cash" and note/phone present',
            when=_is_cash,
            validate=_check_cash_note_phone_tail,
            responsible_field="internal_note",
            access=Access.RESTRICTED,
            trigger_fields=("payment_method", "internal_note", "contact.phone"),
            source_fields=(
                "payment_method",
                "contact",
                "contact.phone",
                "internal_note",
            ),
            edges=(
                GraphEdge(
                    source="contact.phone",
                    target="internal_note",
                    relation="备注尾号须与联系人手机号尾号一致",
                    rule_id="INT-CASH-NOTE-PHONE-TAIL",
                ),
            ),
        )
    )

    return graph

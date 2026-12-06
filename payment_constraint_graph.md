# payment-order-cross-field-constraints

付款单跨字段约束图。蓝色节点为普通联系人/单据字段（低权限路径可见），橙色节点为仅审签岗可用的内部备注。

## 约束图

```mermaid
graph LR
    n_order_id["order_id<br/>付款单号"]:::public
    n_payment_method["payment_method<br/>付款方式 / 线下付款类别"]:::public
    n_contact["contact<br/>普通联系人（嵌套对象）"]:::public
    n_contact_name["contact.name<br/>联系人姓名"]:::public
    n_contact_phone["contact.phone<br/>联系电话"]:::public
    n_contact_company["contact.company<br/>联系单位"]:::public
    n_internal_note["internal_note<br/>内部备注（仅审签岗）"]:::restricted
    n_payment_method -->|线下现金触发：姓名必填且不少于2字| n_contact_name
    n_payment_method -->|线下现金触发：有效手机号| n_contact_phone
    n_payment_method -->|线下支票触发：抬头单位必填| n_contact_company
    n_payment_method -->|线下现金触发：内部备注必填（审签）| n_internal_note
    n_payment_method -->|线下现金触发：备注格式| n_internal_note
    n_contact_phone -->|备注尾号须与联系人手机号尾号一致| n_internal_note
    classDef public fill:#e8f1ff,stroke:#3563c9,color:#10243f;
    classDef restricted fill:#fff1e0,stroke:#c96a1f,color:#3f2410;
```

## 字段节点

| 字段路径 | 中文名 | 分组 | 访问级别 | 说明 |
| --- | --- | --- | --- | --- |
| `order_id` | 付款单号 | order | public | 付款单业务编号，部分更新时作为定位键。 |
| `payment_method` | 付款方式 / 线下付款类别 | discriminator | public | online_bank 线上转账；offline_cash 线下现金（触发专项关系）；offline_check 线下支票。 |
| `contact` | 普通联系人（嵌套对象） | contact | public | Marshmallow Nested(ContactSchema)，含 name / phone / company。 |
| `contact.name` | 联系人姓名 | contact | public | 线下现金交收联系人的真实姓名。 |
| `contact.phone` | 联系电话 | contact | public | 线下现金交收联系手机号；与内部备注尾号交叉核对。 |
| `contact.company` | 联系单位 | contact | public | 线下支票付款的抬头单位。 |
| `internal_note` | 内部备注（仅审签岗） | internal | restricted | 审签岗专属字段；低权限路径不声明、不加载、不校验、不回显，其变化不会在公共外部结果中产生可观察分支。 |

## 约束规则（可按规则 ID 查负责字段）

| 规则 ID | 关系 | 触发条件 | 涉及字段 | 负责字段 | 执行路径 |
| --- | --- | --- | --- | --- | --- |
| `PUB-CASH-CONTACT-NAME` | 线下现金要求联系人姓名 | `payment_method == "offline_cash"` | `payment_method`, `contact`, `contact.name` | `contact.name` | 公共修订路径（两条路径均执行） |
| `PUB-CASH-CONTACT-PHONE` | 线下现金要求有效手机号 | `payment_method == "offline_cash"` | `payment_method`, `contact`, `contact.phone` | `contact.phone` | 公共修订路径（两条路径均执行） |
| `PUB-CHECK-CONTACT-COMPANY` | 线下支票要求联系单位 | `payment_method == "offline_check"` | `payment_method`, `contact`, `contact.company` | `contact.company` | 公共修订路径（两条路径均执行） |
| `INT-CASH-NOTE-REQUIRED` | 线下现金内部备注必填 | `payment_method == "offline_cash"` | `payment_method`, `internal_note` | `internal_note` | 审签岗授权路径 |
| `INT-CASH-NOTE-FORMAT` | 内部备注格式约束 | `payment_method == "offline_cash" and internal_note present` | `payment_method`, `internal_note` | `internal_note` | 审签岗授权路径 |
| `INT-CASH-NOTE-PHONE-TAIL` | 内部备注与联系人手机尾号交叉核对 | `payment_method == "offline_cash" and note/phone present` | `payment_method`, `contact`, `contact.phone`, `internal_note` | `internal_note` | 审签岗授权路径 |

## 边（字段间关系）

| 规则 | 从 | 到 | 关系 |
| --- | --- | --- | --- |
| `PUB-CASH-CONTACT-NAME` | `payment_method` | `contact.name` | 线下现金触发：姓名必填且不少于2字 |
| `PUB-CASH-CONTACT-PHONE` | `payment_method` | `contact.phone` | 线下现金触发：有效手机号 |
| `PUB-CHECK-CONTACT-COMPANY` | `payment_method` | `contact.company` | 线下支票触发：抬头单位必填 |
| `INT-CASH-NOTE-REQUIRED` | `payment_method` | `internal_note` | 线下现金触发：内部备注必填（审签） |
| `INT-CASH-NOTE-FORMAT` | `payment_method` | `internal_note` | 线下现金触发：备注格式 |
| `INT-CASH-NOTE-PHONE-TAIL` | `contact.phone` | `internal_note` | 备注尾号须与联系人手机号尾号一致 |

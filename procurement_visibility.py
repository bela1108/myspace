"""Procurement review visibility domain built on Peewee.

业务场景
--------

采购复核员（:class:`Reviewer`）可以查询本部门共同参与的公开项目，
但联系人明细只允许访问自己部门的联系人。数据库里用两张部门取值区分
两个部门，并用三张临时表承载全部数据：

* ``tmp_project``            公开项目主表（允许的主表条目来源）
* ``tmp_contact``             联系人表（同时包含本部门可见与其他部门隐藏联系人）
* ``tmp_project_contact``     项目-联系人连接表（刻意保留重复连接行，且无唯一约束）

核心约束
--------

1. 可见域只有一份定义：连接表 -> 联系人表，按
   ``contact.department_code == reviewer.department_code`` 过滤并去重。
   :class:`VisibilityScope` 的项目域、连接对域、聚合计数都由这同一条
   规则派生；分页列表、对外总数、排序聚合、报告关联信息和批量导出全部复用它。
2. 对外分页 ``total`` 是“可见主表项目的去重数量”（
   ``COUNT(DISTINCT project.id)``），不是连接行数也不是联系人数。
   因此新增或改动隐藏部门联系人、重复连接都不会改变总数、页内条目或排序，
   不会通过分页总数泄露隐藏部门的联系数量。
3. 报告只携带允许的主表条目和最小关联信息（联系人 id/姓名/部门/角色），
   不输出电话、邮箱等明细字段；完整联系人明细只能通过
   :func:`get_contact_detail` 在部门校验通过后读取。
4. :class:`QueryPlan` 暴露每条查询构造的 SQL 与参数，供批量导出前检查；
   :meth:`ProjectReportService.iter_export` 沿同一查询构造分批导出。
5. :func:`legacy_project_page` 保留旧查询接口的签名与字典返回结构，
   内部改走同一可见域，旧调用方无需修改即可继续使用。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterator, Sequence

from peewee import (
    CharField,
    ForeignKeyField,
    IntegerField,
    Model,
    SqliteDatabase,
    fn,
)

DEPARTMENT_REVIEW = "review"
"""采购复核部：采购复核员所属部门，其联系人对复核员可见。"""

DEPARTMENT_OTHER = "supplier_liaison"
"""供应商联络部：其他部门，其联系人明细对采购复核员隐藏。"""

TABLE_PROJECT = "tmp_project"
TABLE_CONTACT = "tmp_contact"
TABLE_PROJECT_CONTACT = "tmp_project_contact"

ORDER_SORT = "sort"
"""按主表排序键 ``sort_no, id`` 稳定排序。"""

ORDER_VISIBLE_CONTACTS = "visible_contacts"
"""按同一可见域内的去重联系人数降序，再按主表排序键排序。"""

VALID_ORDERS = (ORDER_SORT, ORDER_VISIBLE_CONTACTS)


class ContactAccessError(PermissionError):
    """请求了不属于复核员所在部门的联系人明细。"""


@dataclass(frozen=True)
class Reviewer:
    """当前操作的采购复核员及其所属部门。"""

    department_code: str
    reviewer_id: str = ""
    display_name: str = ""


@dataclass(frozen=True)
class ContactInfo:
    """报告中允许出现的最小联系人关联信息（不含电话/邮箱）。"""

    contact_id: int
    name: str
    department_code: str
    role: str | None = None


@dataclass(frozen=True)
class ProjectReportEntry:
    """报告中的一条允许的主表项目及其最小可见关联信息。"""

    project_id: int
    code: str
    name: str
    sort_no: int
    visible_contact_count: int
    contacts: tuple[ContactInfo, ...] = ()


@dataclass(frozen=True)
class PageResult:
    """一页报告结果；``total`` 始终是可见主表条目数。"""

    page: int
    page_size: int
    total: int
    items: tuple[ProjectReportEntry, ...]

    @property
    def total_pages(self) -> int:
        if self.page_size <= 0:
            return 0
        return (self.total + self.page_size - 1) // self.page_size

    @property
    def has_next(self) -> bool:
        return self.page < self.total_pages

    def to_report_dict(self, reviewer: Reviewer, ordering: str) -> dict[str, Any]:
        return {
            "reviewer_department": reviewer.department_code,
            "reviewer_id": reviewer.reviewer_id,
            "ordering": ordering,
            "page": self.page,
            "page_size": self.page_size,
            "total_projects": self.total,
            "total_pages": self.total_pages,
            "has_next": self.has_next,
            "projects": [
                {
                    "project_id": entry.project_id,
                    "code": entry.code,
                    "name": entry.name,
                    "sort_no": entry.sort_no,
                    "visible_contact_count": entry.visible_contact_count,
                    "contacts": [
                        {
                            "contact_id": contact.contact_id,
                            "name": contact.name,
                            "department_code": contact.department_code,
                            "role": contact.role,
                        }
                        for contact in entry.contacts
                    ],
                }
                for entry in self.items
            ],
        }


@dataclass(frozen=True)
class Statement:
    """一条可检查的查询构造：名称、Peewee 编译出的 SQL 与参数。"""

    name: str
    sql: str
    params: tuple[Any, ...]

    def rendered_sql(self) -> str:
        """把 ``?`` 占位符替换为字面量，仅用于人工检查，不用于执行。"""
        return render_sql(self.sql, self.params)


@dataclass(frozen=True)
class QueryPlan:
    """批量导出/分页前可检查的查询计划。"""

    reviewer_department: str
    ordering: str
    statements: tuple[Statement, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "reviewer_department": self.reviewer_department,
            "ordering": self.ordering,
            "statements": [
                {"name": item.name, "sql": item.sql, "params": list(item.params)}
                for item in self.statements
            ],
        }

    def rendered(self) -> str:
        blocks = []
        for statement in self.statements:
            blocks.append(f"-- {statement.name}\n{statement.rendered_sql()}")
        return "\n\n".join(blocks)


@dataclass(frozen=True)
class Schema:
    """三张临时表对应的 Peewee 模型集合与所属数据库。"""

    db: SqliteDatabase
    Project: type[Model]
    Contact: type[Model]
    ProjectContact: type[Model]


def render_sql(sql: str, params: Sequence[Any] | None = None) -> str:
    """以 SQLite 字面量风格渲染带 ``?`` 占位符的 SQL，供检查与日志使用。"""
    values = list(params or ())
    rendered: list[str] = []
    index = 0
    for char in sql:
        if char == "?" and index < len(values):
            rendered.append(_literal(value=values[index]))
            index += 1
        else:
            rendered.append(char)
    return "".join(rendered)


def _literal(value: Any) -> str:
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def install_temp_schema(
    db: SqliteDatabase | None = None, *, create: bool = True
) -> Schema:
    """在给定 Peewee 数据库上定义并（可选）创建三张临时表。

    模型使用 ``Meta.temporary = True``，Peewee 会生成
    ``CREATE TEMP TABLE``，连接关闭后表自动消失，适合离线复核与测试。
    """

    bound_db = db or SqliteDatabase(":memory:")

    class Project(Model):
        code = CharField(max_length=32, unique=True)
        name = CharField(max_length=128)
        sort_no = IntegerField(default=0)

        class Meta:
            database = bound_db
            table_name = TABLE_PROJECT
            temporary = True

    class Contact(Model):
        name = CharField(max_length=64)
        department_code = CharField(max_length=32, index=True)
        role = CharField(max_length=64, null=True)
        phone = CharField(max_length=32, null=True)
        email = CharField(max_length=128, null=True)

        class Meta:
            database = bound_db
            table_name = TABLE_CONTACT
            temporary = True

    class ProjectContact(Model):
        project = ForeignKeyField(
            Project, column_name="project_id", backref="connections"
        )
        contact = ForeignKeyField(
            Contact, column_name="contact_id", backref="connections"
        )
        note = CharField(max_length=128, null=True)

        class Meta:
            database = bound_db
            table_name = TABLE_PROJECT_CONTACT
            temporary = True

    schema = Schema(
        db=bound_db,
        Project=Project,
        Contact=Contact,
        ProjectContact=ProjectContact,
    )
    if create:
        bound_db.create_tables([Project, Contact, ProjectContact], safe=True)
    return schema


class VisibilityScope:
    """同一可见域的唯一查询构造来源。

    所有方法都返回全新的 Peewee 查询节点，但共享同一条部门可见规则与
    同一组表关联，确保关联、聚合、分页看到的是同一个域。
    """

    def __init__(self, schema: Schema, reviewer: Reviewer):
        self.schema = schema
        self.reviewer = reviewer

    @property
    def department_code(self) -> str:
        return self.reviewer.department_code

    def visibility_condition(self, contact_model: type[Model]):
        """可见域的核心谓词：联系人必须属于复核员所在部门。"""
        return contact_model.department_code == self.department_code

    def visible_projects(self):
        """允许的主表项目域：至少存在一条本部门可见连接的去重项目 id。

        返回 ``SELECT DISTINCT project_id ...``，每个项目恰好一行，
        重复连接与同一项目的多个联系人都不会造成扇出。
        """
        project = self.schema.Project
        contact = self.schema.Contact
        link = self.schema.ProjectContact
        return (
            project.select(project.id.alias("project_id"))
            .join(link, on=(link.project_id == project.id))
            .join(contact, on=(contact.id == link.contact_id))
            .where(self.visibility_condition(contact))
            .distinct()
        )

    def visible_projects_alias(self, alias: str = "visible_projects"):
        return self.visible_projects().alias(alias)

    def visible_pairs(self):
        """可见的去重“项目-联系人”连接对，携带最小联系人字段。"""
        contact = self.schema.Contact
        link = self.schema.ProjectContact
        return (
            link.select(
                link.project_id.alias("project_id"),
                contact.id.alias("contact_id"),
                contact.name.alias("contact_name"),
                contact.department_code.alias("department_code"),
                contact.role.alias("role"),
            )
            .join(contact, on=(contact.id == link.contact_id))
            .where(self.visibility_condition(contact))
            .distinct()
        )

    def visible_counts(self):
        """每个可见项目在同一可见域内的去重联系人数聚合。

        ``COUNT(DISTINCT contact.id)`` 同时消除重复连接行和多连接膨胀，
        隐藏部门联系人被部门谓词排除，不能影响该聚合与排序。
        """
        project = self.schema.Project
        contact = self.schema.Contact
        link = self.schema.ProjectContact
        return (
            project.select(
                link.project_id.alias("project_id"),
                fn.COUNT(fn.DISTINCT(contact.id)).alias("visible_contact_count"),
            )
            .join(link, on=(link.project_id == project.id))
            .join(contact, on=(contact.id == link.contact_id))
            .where(self.visibility_condition(contact))
            .group_by(link.project_id)
        )

    def visible_counts_alias(self, alias: str = "visible_counts"):
        return self.visible_counts().alias(alias)


class ProjectReportService:
    """基于 :class:`VisibilityScope` 构造分页报告、导出与检查计划。"""

    def __init__(
        self,
        schema: Schema,
        reviewer: Reviewer,
        ordering: str = ORDER_SORT,
    ):
        if ordering not in VALID_ORDERS:
            raise ValueError(f"unsupported ordering: {ordering!r}")
        self.schema = schema
        self.reviewer = reviewer
        self.ordering = ordering
        self.scope = VisibilityScope(schema, reviewer)

    def _order_by(self, counts_alias) -> tuple[Any, ...]:
        project = self.schema.Project
        if self.ordering == ORDER_VISIBLE_CONTACTS:
            return (
                counts_alias.c.visible_contact_count.desc(),
                project.sort_no.asc(),
                project.id.asc(),
            )
        return (project.sort_no.asc(), project.id.asc())

    def build_page_query(self, page: int = 1, page_size: int = 20):
        """同一可见域上的主表分页查询：关联去重项目域与可见计数聚合。"""
        page = max(1, int(page))
        page_size = max(1, int(page_size))
        project = self.schema.Project
        visible_projects = self.scope.visible_projects_alias()
        visible_counts = self.scope.visible_counts_alias()
        query = (
            project.select(
                project.id,
                project.code,
                project.name,
                project.sort_no,
                visible_counts.c.visible_contact_count,
            )
            .join(visible_projects, on=(project.id == visible_projects.c.project_id))
            .join(visible_counts, on=(project.id == visible_counts.c.project_id))
        )
        query = query.order_by(*self._order_by(visible_counts))
        return query.paginate(page, page_size)

    def build_count_query(self):
        """对外分页总数：可见主表项目的去重计数，与连接/联系人数量无关。"""
        project = self.schema.Project
        visible_projects = self.scope.visible_projects_alias()
        return (
            project.select(
                fn.COUNT(fn.DISTINCT(project.id)).alias("project_total")
            )
            .join(visible_projects, on=(project.id == visible_projects.c.project_id))
        )

    def build_related_query(self, project_ids: Sequence[int]):
        """分页项目的最小关联信息查询，复用同一部门可见谓词。"""
        ids = tuple(int(project_id) for project_id in project_ids)
        if not ids:
            raise ValueError("build_related_query requires at least one project id")
        contact = self.schema.Contact
        link = self.schema.ProjectContact
        return (
            contact.select(
                link.project_id.alias("project_id"),
                contact.id.alias("contact_id"),
                contact.name.alias("contact_name"),
                contact.department_code.alias("department_code"),
                contact.role.alias("role"),
            )
            .join(link, on=(link.contact_id == contact.id))
            .where(self.scope.visibility_condition(contact))
            .where(link.project_id.in_(ids))
            .distinct()
            .order_by(link.project_id.asc(), contact.id.asc())
        )

    def build_plan(self, page: int = 1, page_size: int = 20) -> QueryPlan:
        """编译并返回分页/总数/可见连接域三条语句的可检查计划。"""
        page_query = self.build_page_query(page, page_size)
        count_query = self.build_count_query()
        pairs_query = self.scope.visible_pairs()
        page_sql, page_params = page_query.sql()
        count_sql, count_params = count_query.sql()
        pairs_sql, pairs_params = pairs_query.sql()
        return QueryPlan(
            reviewer_department=self.reviewer.department_code,
            ordering=self.ordering,
            statements=(
                Statement("page", page_sql, tuple(page_params)),
                Statement("count", count_sql, tuple(count_params)),
                Statement("visible_pairs", pairs_sql, tuple(pairs_params)),
            ),
        )

    def count_projects(self) -> int:
        value = self.build_count_query().scalar()
        return int(value or 0)

    def _contacts_by_project(
        self, project_ids: Sequence[int]
    ) -> dict[int, list[ContactInfo]]:
        rows = list(self.build_related_query(project_ids).dicts())
        grouped: dict[int, list[ContactInfo]] = {}
        for row in rows:
            info = ContactInfo(
                contact_id=int(row["contact_id"]),
                name=str(row["contact_name"]),
                department_code=str(row["department_code"]),
                role=row.get("role"),
            )
            grouped.setdefault(int(row["project_id"]), []).append(info)
        return grouped

    def fetch_page(self, page: int = 1, page_size: int = 20) -> PageResult:
        """执行同一可见域上的总数查询、分页查询与最小关联查询并组装报告页。"""
        page = max(1, int(page))
        page_size = max(1, int(page_size))
        total = self.count_projects()
        rows = list(self.build_page_query(page, page_size).dicts())
        entries: list[ProjectReportEntry] = []
        if rows:
            project_ids = [int(row["id"]) for row in rows]
            contacts_by_project = self._contacts_by_project(project_ids)
            for row in rows:
                project_id = int(row["id"])
                contacts = tuple(contacts_by_project.get(project_id, ()))
                entries.append(
                    ProjectReportEntry(
                        project_id=project_id,
                        code=str(row["code"]),
                        name=str(row["name"]),
                        sort_no=int(row["sort_no"]),
                        visible_contact_count=int(row["visible_contact_count"]),
                        contacts=contacts,
                    )
                )
        return PageResult(
            page=page,
            page_size=page_size,
            total=total,
            items=tuple(entries),
        )

    def iter_export(self, batch_size: int = 200) -> Iterator[ProjectReportEntry]:
        """沿同一分页构造分批遍历全部允许的主表条目（批量导出）。"""
        batch_size = max(1, int(batch_size))
        page = 1
        emitted = 0
        while True:
            result = self.fetch_page(page, batch_size)
            for entry in result.items:
                yield entry
                emitted += 1
            if not result.items or emitted >= result.total:
                return
            page += 1

    def export_reports(self, batch_size: int = 200) -> list[ProjectReportEntry]:
        return list(self.iter_export(batch_size=batch_size))

    def export_rows(self, batch_size: int = 200) -> list[dict[str, Any]]:
        """导出为扁平字典：主表条目 + 最小关联信息的分号拼接字段。"""
        return [export_row(entry) for entry in self.iter_export(batch_size=batch_size)]


def export_row(entry: ProjectReportEntry) -> dict[str, Any]:
    """把报告条目压成一行可导出的最小结构，刻意不含电话/邮箱等明细字段。"""
    return {
        "project_id": entry.project_id,
        "project_code": entry.code,
        "project_name": entry.name,
        "sort_no": entry.sort_no,
        "visible_contact_count": entry.visible_contact_count,
        "contact_ids": ";".join(str(item.contact_id) for item in entry.contacts),
        "contact_names": ";".join(item.name for item in entry.contacts),
        "contact_departments": ";".join(
            item.department_code for item in entry.contacts
        ),
        "contact_roles": ";".join(item.role or "" for item in entry.contacts),
    }


def get_contact_detail(
    schema: Schema, reviewer: Reviewer, contact_id: int
) -> Model:
    """读取联系人完整明细；跨部门访问直接拒绝。"""
    contact = schema.Contact.get_or_none(schema.Contact.id == contact_id)
    if contact is None:
        raise schema.Contact.DoesNotExist(
            f"contact {contact_id} does not exist"
        )
    if contact.department_code != reviewer.department_code:
        raise ContactAccessError(
            f"reviewer department {reviewer.department_code!r} may not read "
            f"contact {contact_id} of department {contact.department_code!r}"
        )
    return contact


def internal_department_audit(schema: Schema) -> list[dict[str, Any]]:
    """内部审计口径：不做部门过滤，按部门独立核对真实联系人数与连接行数。

    仅用于内部独立核对，绝不进入对外报告或分页总数；
    测试用它证明隐藏数据确实存在且在外部口径中不可见。
    """
    contact = schema.Contact
    link = schema.ProjectContact
    rows = (
        contact.select(
            contact.department_code.alias("department_code"),
            fn.COUNT(fn.DISTINCT(contact.id)).alias("contact_count"),
            fn.COUNT(fn.DISTINCT(link.project_id)).alias("linked_project_count"),
            fn.COUNT(link.id).alias("raw_link_rows"),
        )
        .join(link, on=(link.contact_id == contact.id), join_type="LEFT OUTER JOIN")
        .group_by(contact.department_code)
        .order_by(contact.department_code.asc())
        .dicts()
    )
    return [dict(row) for row in rows]


def internal_contact_directory(schema: Schema) -> list[dict[str, Any]]:
    """内部全量联系人目录（含隐藏部门），仅供内部审计核对。"""
    return [
        {
            "contact_id": row.id,
            "name": row.name,
            "department_code": row.department_code,
            "role": row.role,
            "phone": row.phone,
            "email": row.email,
        }
        for row in schema.Contact.select().order_by(schema.Contact.id)
    ]


LEGACY_API_VERSION = "1.0"


def legacy_project_page(
    schema: Schema,
    department_code: str,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """旧查询接口（v1）：保持原签名与返回字典结构继续可用。

    旧实现直接关联三张表并以连接行计算总数，会被隐藏联系人和重复连接
    污染；现在该入口委托 :class:`ProjectReportService` 的同一可见域，
    返回结构保持 ``page/page_size/total/items`` 不变，
    ``total`` 变为可见主表项目数，联系人仅含本部门最小信息。
    """
    reviewer = Reviewer(department_code=department_code)
    result = ProjectReportService(schema, reviewer).fetch_page(page, page_size)
    return {
        "api_version": LEGACY_API_VERSION,
        "page": result.page,
        "page_size": result.page_size,
        "total": result.total,
        "items": [
            {
                "project_id": entry.project_id,
                "project_code": entry.code,
                "project_name": entry.name,
                "contacts": [
                    {
                        "contact_id": contact.contact_id,
                        "contact_name": contact.name,
                    }
                    for contact in entry.contacts
                ],
            }
            for entry in result.items
        ],
    }


def list_projects_legacy(
    schema: Schema,
    department_code: str,
    page: int = 1,
    page_size: int = 10,
) -> dict[str, Any]:
    """旧接口别名，便于历史调用方按原函数名迁移。"""
    return legacy_project_page(schema, department_code, page, page_size)


@dataclass(frozen=True)
class FixtureData:
    project_ids: dict[str, int]
    contact_ids: dict[str, int]
    raw_link_rows: int
    distinct_link_pairs: int


FIXTURE_PROJECTS: tuple[tuple[str, str, int], ...] = (
    ("P1", "年度办公耗材联合采购", 10),
    ("P2", "机房改造复核项目", 20),
    ("P3", "差旅平台选型", 30),
    ("P4", "仓储设备采购", 40),
    ("P5", "法务合同复审", 50),
    ("P6", "食堂供应商招标", 60),
)

FIXTURE_CONTACTS: tuple[tuple[str, str, str, str, str, str], ...] = (
    ("C1", "王复核", DEPARTMENT_REVIEW, "采购复核员", "13800000001", "c1@example.test"),
    ("C2", "李经办", DEPARTMENT_REVIEW, "采购经办", "13800000002", "c2@example.test"),
    ("C3", "张审计", DEPARTMENT_REVIEW, "审计联系人", "13800000003", "c3@example.test"),
    ("C4", "赵协调", DEPARTMENT_REVIEW, "部门协调", "13800000004", "c4@example.test"),
    ("C5", "钱联络", DEPARTMENT_OTHER, "供应商联络", "13900000005", "c5@example.test"),
    ("C6", "孙商务", DEPARTMENT_OTHER, "商务对接", "13900000006", "c6@example.test"),
    ("C7", "周合规", DEPARTMENT_OTHER, "合规专员", "13900000007", "c7@example.test"),
    ("C8", "吴外部", DEPARTMENT_OTHER, "外部联系人", "13900000008", "c8@example.test"),
)

# (项目 code, 联系人 key, 重复连接行数, 连接说明)
FIXTURE_LINKS: tuple[tuple[str, str, int, str | None], ...] = (
    ("P1", "C1", 2, "同一连接重复登记两行"),
    ("P1", "C2", 1, None),
    ("P1", "C5", 3, "隐藏部门连接且重复"),
    ("P2", "C3", 5, "本部门连接被重复登记五次"),
    ("P2", "C6", 1, "隐藏部门连接"),
    ("P3", "C1", 1, None),
    ("P3", "C4", 1, None),
    ("P3", "C7", 2, "隐藏部门连接且重复"),
    ("P4", "C8", 4, "仅隐藏部门连接的项目"),
    ("P5", "C2", 1, None),
    ("P5", "C5", 1, "混合部门连接"),
    ("P6", "C4", 1, None),
    ("P6", "C8", 2, "隐藏部门连接且重复"),
)


def seed_fixture(schema: Schema) -> FixtureData:
    """写入两个部门、三张临时表的标准复核场景。

    覆盖：6 个公开项目、4 个本部门可见联系人、4 个隐藏联系人、
    13 组去重连接对与 25 行含重复的连接记录；P4 仅连接隐藏部门联系人。
    """
    project = schema.Project
    contact = schema.Contact
    link = schema.ProjectContact

    project_ids = {
        code: project.create(code=code, name=name, sort_no=sort_no).id
        for code, name, sort_no in FIXTURE_PROJECTS
    }
    contact_ids = {
        key: contact.create(
            name=name,
            department_code=department_code,
            role=role,
            phone=phone,
            email=email,
        ).id
        for key, name, department_code, role, phone, email in FIXTURE_CONTACTS
    }

    raw_link_rows = 0
    for project_code, contact_key, multiplicity, note in FIXTURE_LINKS:
        for _ in range(multiplicity):
            link.create(
                project_id=project_ids[project_code],
                contact_id=contact_ids[contact_key],
                note=note,
            )
            raw_link_rows += 1

    return FixtureData(
        project_ids=project_ids,
        contact_ids=contact_ids,
        raw_link_rows=raw_link_rows,
        distinct_link_pairs=len(FIXTURE_LINKS),
    )


def seed_augmented_hidden(schema: Schema) -> FixtureData:
    """在标准场景上追加隐藏部门数据（更多隐藏联系人、重复连接与隐藏项目）。

    用于证明外部可见口径与分页总数对隐藏侧增量完全不敏感；
    调用前应先 :func:`seed_fixture`。
    """
    project = schema.Project
    contact = schema.Contact
    link = schema.ProjectContact

    base = seed_fixture(schema)

    extra_contacts = (
        ("C9", "郑隐秘", DEPARTMENT_OTHER, "隐秘联络", "13900000009", "c9@example.test"),
        ("C10", "王保密", DEPARTMENT_OTHER, "保密专员", "13900000010", "c10@example.test"),
    )
    contact_ids = dict(base.contact_ids)
    for key, name, department_code, role, phone, email in extra_contacts:
        contact_ids[key] = contact.create(
            name=name,
            department_code=department_code,
            role=role,
            phone=phone,
            email=email,
        ).id

    project_ids = dict(base.project_ids)
    project_ids["P7"] = project.create(
        code="P7", name="新增的仅隐藏部门项目", sort_no=70
    ).id

    extra_links = (
        ("P1", "C9", 10),
        ("P3", "C10", 3),
        ("P7", "C9", 2),
    )
    extra_rows = 0
    for project_code, contact_key, multiplicity in extra_links:
        for _ in range(multiplicity):
            link.create(
                project_id=project_ids[project_code],
                contact_id=contact_ids[contact_key],
                note="augmented hidden duplicate",
            )
            extra_rows += 1

    return FixtureData(
        project_ids=project_ids,
        contact_ids=contact_ids,
        raw_link_rows=base.raw_link_rows + extra_rows,
        distinct_link_pairs=base.distinct_link_pairs + len(extra_links),
    )


def make_standard_world(
    db: SqliteDatabase | None = None,
) -> tuple[Schema, Reviewer, FixtureData]:
    """便捷构造：临时库 + 三张临时表 + 标准两部门场景 + 复核员（采购复核部）。"""
    schema = install_temp_schema(db)
    fixture = seed_fixture(schema)
    reviewer = Reviewer(
        department_code=DEPARTMENT_REVIEW,
        reviewer_id="R-001",
        display_name="采购复核员",
    )
    return schema, reviewer, fixture

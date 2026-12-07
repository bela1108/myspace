from __future__ import annotations

from jinja2 import DictLoader
from jinja2 import Environment
from jinja2.audience_i18n import AudienceTranslationCatalog
from jinja2.audience_i18n import AudienceTranslationExtension
from jinja2.audience_i18n import install_audience_translations
from jinja2.audience_i18n import INTERNAL_AUDIENCE
from jinja2.audience_i18n import PUBLIC_AUDIENCE
from jinja2.bccache import BytecodeCache

SURVEY_CODE = "DC-20261208-063"
SURVEY_TEXT = f"调查代号 {SURVEY_CODE}：仅限内审回访"
SERVICE_HOURS_ZH = "客服时间：09:00-21:00"
ACCOUNT_HELP_ZH = "账户帮助中心"
ACCOUNT_HELP_EN = "Account help center"
PUBLIC_PLACEHOLDER = "[[PUBLIC:{key}]]"
INTERNAL_PLACEHOLDER = "[[INTERNAL-MISSING:{key}]]"
SURVEY_KEY = "survey_followup_code"

TEMPLATES = {
    "customer.html": """+service_hours={{ t("service_hours") }}
survey={{ t("survey_followup_code") }}
account={{ t("account_help") }}
{% macro survey_macro() %}{{ t("survey_followup_code") }}{% endmacro %}
macro={{ survey_macro() }}
{% set survey_capture %}{{ t("survey_followup_code") }}{% endset %}
capture={{ survey_capture }}
tag={% audience_trans "survey_followup_code" %}
""",
    "block_base.html": (
        'base-block:{% block content %}{{ t("survey_followup_code") }}{% endblock %}'
    ),
    "block_child.html": (
        '{% extends "block_base.html" %}'
        '{% block content %}child-block:{{ t("survey_followup_code") }}'
        "{% endblock %}"
    ),
    "account.html": '{{ t("account_help") }}',
}


def make_catalog() -> AudienceTranslationCatalog:
    return AudienceTranslationCatalog(
        {
            "zh-CN": {
                "service_hours": SERVICE_HOURS_ZH,
                "account_help": ACCOUNT_HELP_ZH,
                SURVEY_KEY: {
                    "text": SURVEY_TEXT,
                    "audience": INTERNAL_AUDIENCE,
                    "survey_code": SURVEY_CODE,
                },
            },
            "en": {
                "account_help": ACCOUNT_HELP_EN,
            },
        },
        public_placeholder=PUBLIC_PLACEHOLDER,
        internal_placeholder=INTERNAL_PLACEHOLDER,
    )


def make_environment(
    catalog: AudienceTranslationCatalog, *, bytecode_cache: BytecodeCache | None = None
) -> Environment:
    environment = Environment(
        loader=DictLoader(TEMPLATES),
        extensions=[AudienceTranslationExtension],
        bytecode_cache=bytecode_cache,
        auto_reload=False if bytecode_cache is not None else True,
    )
    environment.audience_translation_catalog = catalog
    return environment


class RecordingBytecodeCache(BytecodeCache):
    def __init__(self) -> None:
        self._store: dict[str, bytes] = {}
        self.loaded = 0
        self.dumped = 0

    def load_bytecode(self, bucket) -> None:
        data = self._store.get(bucket.key)
        if data is None:
            return
        bucket.bytecode_from_string(data)
        if bucket.code is not None:
            self.loaded += 1

    def dump_bytecode(self, bucket) -> None:
        self._store[bucket.key] = bucket.bytecode_to_string()
        self.dumped += 1


def test_two_locales_succeed_and_missing_language_uses_public_placeholder():
    catalog = make_catalog()
    env = make_environment(catalog)

    zh_public = env.get_template("customer.html").render(
        locale="zh-CN", audience=PUBLIC_AUDIENCE
    )
    assert SERVICE_HOURS_ZH in zh_public
    assert SURVEY_CODE not in zh_public
    assert f"[[PUBLIC:{SURVEY_KEY}]]" in zh_public

    en_customer = env.get_template("customer.html").render(
        locale="en", audience=PUBLIC_AUDIENCE
    )
    assert ACCOUNT_HELP_EN in en_customer
    assert "[[PUBLIC:service_hours]]" in en_customer
    assert f"[[PUBLIC:{SURVEY_KEY}]]" in en_customer
    assert SERVICE_HOURS_ZH not in en_customer
    assert SURVEY_CODE not in en_customer

    en_account = env.get_template("account.html").render(
        locale="en", audience=PUBLIC_AUDIENCE
    )
    assert en_account == ACCOUNT_HELP_EN


def test_internal_audience_receives_restricted_term_through_all_constructs():
    catalog = make_catalog()
    env = make_environment(catalog)

    zh_internal = env.get_template("customer.html").render(
        locale="zh_CN", audience=INTERNAL_AUDIENCE
    )
    assert zh_internal.count(SURVEY_TEXT) == 4
    assert zh_internal.count(SURVEY_CODE) == 4
    assert ACCOUNT_HELP_ZH in zh_internal
    assert "[[PUBLIC:" not in zh_internal

    canonical_context = env.from_string(
        '{{ audience_t("survey_followup_code") }}'
    ).render(
        translation_locale="zh-CN",
        translation_audience="internal",
    )
    assert canonical_context == SURVEY_TEXT

    internal_block = env.get_template("block_child.html").render(
        locale="zh-CN", audience=INTERNAL_AUDIENCE
    )
    assert f"child-block:{SURVEY_TEXT}" in internal_block

    public_block = env.get_template("block_child.html").render(
        locale="zh-CN", audience=PUBLIC_AUDIENCE
    )
    assert SURVEY_CODE not in public_block
    assert public_block.count(f"[[PUBLIC:{SURVEY_KEY}]]") == 1


def test_public_fallback_cannot_reach_internal_layer_even_with_extra_locale():
    catalog = make_catalog()

    assert (
        catalog.resolve(
            SURVEY_KEY,
            locale="en",
            audience=PUBLIC_AUDIENCE,
            fallback_locales=["zh-CN"],
        )
        == f"[[PUBLIC:{SURVEY_KEY}]]"
    )

    assert (
        catalog.resolve(
            SURVEY_KEY,
            locale="en",
            audience=INTERNAL_AUDIENCE,
            fallback_locales=["zh-CN"],
        )
        == SURVEY_TEXT
    )

    catalog.add("base_term", "zh", "基础普通词")
    assert catalog.resolve("base_term", locale="zh-Hans-CN") == "基础普通词"
    assert catalog.resolve("base_term", locale="en") == ("[[PUBLIC:base_term]]")


def test_permission_change_is_locale_scoped_and_visible_after_cache_compile():
    catalog = make_catalog()
    cache = RecordingBytecodeCache()

    first_env = make_environment(catalog, bytecode_cache=cache)
    first_customer = first_env.get_template("customer.html")
    before = first_customer.render(locale="zh-CN", audience=INTERNAL_AUDIENCE)
    assert SURVEY_TEXT in before
    assert cache.dumped >= 1
    assert cache.loaded == 0

    catalog.set_published(SURVEY_KEY, "zh-CN", False)

    same_compiled_template = first_customer.render(
        locale="zh-CN", audience=INTERNAL_AUDIENCE
    )
    assert SURVEY_CODE not in same_compiled_template
    assert INTERNAL_PLACEHOLDER.format(key=SURVEY_KEY) in (same_compiled_template)
    assert ACCOUNT_HELP_ZH in same_compiled_template

    second_env = make_environment(catalog, bytecode_cache=cache)
    second_customer = second_env.get_template("customer.html")
    assert cache.loaded >= 1
    cached_internal = second_customer.render(locale="zh-CN", audience=INTERNAL_AUDIENCE)
    assert SURVEY_CODE not in cached_internal

    cached_english_public = second_customer.render(
        locale="en", audience=PUBLIC_AUDIENCE
    )
    assert ACCOUNT_HELP_EN in cached_english_public
    assert ACCOUNT_HELP_ZH not in cached_english_public
    assert "[[PUBLIC:service_hours]]" in cached_english_public

    catalog.set_published("account_help", "zh-CN", False)
    assert (
        catalog.resolve("account_help", locale="en", audience=PUBLIC_AUDIENCE)
        == ACCOUNT_HELP_EN
    )
    zh_account_after_change = second_env.get_template("account.html").render(
        locale="zh-CN", audience=PUBLIC_AUDIENCE
    )
    assert zh_account_after_change == "[[PUBLIC:account_help]]"

    catalog.set_published(SURVEY_KEY, "zh-CN", True)
    third_env = make_environment(catalog, bytecode_cache=cache)
    restored = third_env.get_template("customer.html").render(
        locale="zh-CN", audience=INTERNAL_AUDIENCE
    )
    assert SURVEY_TEXT in restored


def test_audience_change_for_one_entry_does_not_change_other_locale():
    catalog = AudienceTranslationCatalog(
        {
            "zh-CN": {"greeting": "你好"},
            "en": {"greeting": "Hello"},
        }
    )

    catalog.set_audience("greeting", "zh-CN", INTERNAL_AUDIENCE)

    assert (
        catalog.resolve("greeting", locale="zh-CN", audience=PUBLIC_AUDIENCE)
        == "[public translation missing: greeting]"
    )
    assert (
        catalog.resolve("greeting", locale="zh-CN", audience=INTERNAL_AUDIENCE)
        == "你好"
    )
    assert catalog.resolve("greeting", locale="en", audience=PUBLIC_AUDIENCE) == "Hello"


def test_install_helper_registers_one_context_aware_function():
    catalog = make_catalog()
    environment = Environment(
        loader=DictLoader({"help.html": '{{ answer("account_help") }}'})
    )
    extension = install_audience_translations(
        environment, catalog, global_name="answer"
    )

    assert environment.globals["answer"] == extension.translate
    rendered = environment.get_template("help.html").render(
        locale="en", audience=PUBLIC_AUDIENCE
    )
    assert rendered == ACCOUNT_HELP_EN

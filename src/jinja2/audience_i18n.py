"""Audience-aware translation fallback for customer service templates.

The same t callable is used by every template.  The active locale and
audience are read from the Jinja context, while translation entries carry
their own publication scope.  Public rendering never consults the internal
glossary, even when a public language is missing a word.
"""

from __future__ import annotations

import dataclasses
import threading
import typing as t

from . import nodes
from .ext import Extension
from .runtime import Context
from .utils import pass_context

if t.TYPE_CHECKING:
    from .environment import Environment

PUBLIC_AUDIENCE = "public"
INTERNAL_AUDIENCE = "internal"

LOCALE_CONTEXT_KEYS: tuple[str, ...] = (
    "audience_translation_locale",
    "translation_locale",
    "locale",
    "language",
    "lang",
)

AUDIENCE_CONTEXT_KEYS: tuple[str, ...] = (
    "audience_translation_audience",
    "translation_audience",
    "audience",
    "viewer_audience",
)

FALLBACK_CONTEXT_KEYS: tuple[str, ...] = (
    "audience_translation_fallback_locales",
    "translation_fallback_locales",
    "fallback_locales",
)

PlaceholderRenderer = t.Callable[[str, str], str]
TranslationInput = t.Union[str, "TranslationEntry", t.Mapping[str, t.Any]]
TranslationsMapping = t.Mapping[str, t.Mapping[str, TranslationInput]]


def normalize_locale(locale: str) -> str:
    """Normalize a locale so zh_CN and zh-CN are equivalent."""
    return str(locale).strip().replace("_", "-")


def locale_fallback_chain(
    locale: str, fallback_locales: t.Sequence[str] = ()
) -> list[str]:
    """Return requested locale, language bases, and extra fallbacks."""
    requested = normalize_locale(locale)
    chain: list[str] = []

    def add(candidate: str) -> None:
        normalized = normalize_locale(candidate)
        if normalized and normalized not in chain:
            chain.append(normalized)

    add(requested)
    parts = requested.split("-")
    for index in range(len(parts) - 1, 0, -1):
        add("-".join(parts[:index]))
    for fallback_locale in fallback_locales:
        add(fallback_locale)

    return chain


def normalize_audiences(
    audience: str | t.Iterable[str] | None,
) -> frozenset[str]:
    """Normalize granted audience labels.

    internal is a superset of public because internal reviewers also need
    the ordinary customer-facing wording.
    """
    if audience is None:
        return frozenset({PUBLIC_AUDIENCE})

    values = (audience,) if isinstance(audience, str) else tuple(audience)
    granted: set[str] = set()

    for value in values:
        label = str(value).strip().lower()
        if not label:
            continue
        granted.add(label)
        if label == INTERNAL_AUDIENCE:
            granted.add(PUBLIC_AUDIENCE)

    return frozenset(granted or {PUBLIC_AUDIENCE})


@dataclasses.dataclass(frozen=True, slots=True)
class TranslationEntry:
    """One translated word or phrase in one locale and audience scope."""

    key: str
    locale: str
    text: str
    audiences: frozenset[str] = dataclasses.field(
        default_factory=lambda: frozenset({PUBLIC_AUDIENCE})
    )
    published: bool = True
    survey_code: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "locale", normalize_locale(self.locale))
        if isinstance(self.audiences, str):
            object.__setattr__(self, "audiences", frozenset({self.audiences}))

    @classmethod
    def from_data(
        cls, key: str, locale: str, data: TranslationInput
    ) -> TranslationEntry:
        if isinstance(data, TranslationEntry):
            return dataclasses.replace(data, key=key, locale=locale)
        if isinstance(data, str):
            return cls(key=key, locale=locale, text=data)
        if not isinstance(data, t.Mapping):
            raise TypeError(
                "Translation entries must be strings, TranslationEntry "
                "instances, or mappings."
            )

        text = data.get("text")
        if text is None:
            raise ValueError(f"Translation entry {key!r} has no text.")

        audiences = data.get("audiences")
        if audiences is None:
            audience = data.get("audience", PUBLIC_AUDIENCE)
            audiences = frozenset({str(audience)})
        elif isinstance(audiences, str):
            audiences = frozenset({audiences})
        else:
            audiences = frozenset(str(item) for item in audiences)

        survey_code = data.get("survey_code")
        return cls(
            key=key,
            locale=locale,
            text=str(text),
            audiences=audiences,
            published=bool(data.get("published", True)),
            survey_code=str(survey_code) if survey_code is not None else None,
        )

    def allows(self, granted_audiences: t.Container[str]) -> bool:
        return self.published and bool(self.audiences & granted_audiences)


class AudienceTranslationCatalog:
    """Mutable locale-keyed dictionary with publication and audience metadata."""

    def __init__(
        self,
        translations: TranslationsMapping | None = None,
        *,
        default_locale: str = "en",
        public_placeholder: str | PlaceholderRenderer = (
            "[public translation missing: {key}]"
        ),
        internal_placeholder: str | PlaceholderRenderer = (
            "[internal translation missing: {key}]"
        ),
    ) -> None:
        self.default_locale = normalize_locale(default_locale)
        self.public_placeholder = public_placeholder
        self.internal_placeholder = internal_placeholder
        self._entries: dict[tuple[str, str], TranslationEntry] = {}
        self._lock = threading.RLock()

        if translations is not None:
            for locale, words in translations.items():
                for key, data in words.items():
                    self.add_entry(TranslationEntry.from_data(key, locale, data))

    def add_entry(self, entry: TranslationEntry) -> None:
        with self._lock:
            self._entries[(entry.locale, entry.key)] = entry

    def add(
        self,
        key: str,
        locale: str,
        text: str,
        *,
        audience: str = PUBLIC_AUDIENCE,
        audiences: t.Iterable[str] | None = None,
        published: bool = True,
        survey_code: str | None = None,
    ) -> TranslationEntry:
        entry = TranslationEntry(
            key=key,
            locale=locale,
            text=text,
            audiences=(
                frozenset(audiences) if audiences is not None else frozenset({audience})
            ),
            published=published,
            survey_code=survey_code,
        )
        self.add_entry(entry)
        return entry

    def get(self, key: str, locale: str) -> TranslationEntry | None:
        with self._lock:
            return self._entries.get((normalize_locale(locale), key))

    def set_published(self, key: str, locale: str, published: bool) -> TranslationEntry:
        with self._lock:
            entry = self._require(key, locale)
            updated = dataclasses.replace(entry, published=published)
            self._entries[(updated.locale, updated.key)] = updated
            return updated

    def set_audience(
        self, key: str, locale: str, audience: str | t.Iterable[str]
    ) -> TranslationEntry:
        audiences = (
            frozenset({audience}) if isinstance(audience, str) else frozenset(audience)
        )
        with self._lock:
            entry = self._require(key, locale)
            updated = dataclasses.replace(entry, audiences=audiences)
            self._entries[(updated.locale, updated.key)] = updated
            return updated

    def remove(self, key: str, locale: str) -> None:
        with self._lock:
            del self._entries[(normalize_locale(locale), key)]

    def resolve(
        self,
        key: str,
        *,
        locale: str | None = None,
        audience: str | t.Iterable[str] | None = None,
        fallback_locales: t.Sequence[str] = (),
    ) -> str:
        requested_locale = normalize_locale(locale or self.default_locale)
        granted = normalize_audiences(audience)
        chain = locale_fallback_chain(requested_locale, fallback_locales)

        # Public priority is a complete pass over the language chain.  A
        # restricted entry can never satisfy a public request.
        public_entry = self._find(key, chain, frozenset({PUBLIC_AUDIENCE}))
        if public_entry is not None:
            return public_entry.text

        # The internal layer is reachable only after the public layer misses
        # and the active context grants the internal audience.
        if INTERNAL_AUDIENCE in granted:
            internal_entry = self._find(key, chain, granted)
            if internal_entry is not None:
                return internal_entry.text
            return self._render_placeholder(
                self.internal_placeholder, key, requested_locale
            )

        return self._render_placeholder(self.public_placeholder, key, requested_locale)

    def _find(
        self,
        key: str,
        chain: t.Sequence[str],
        granted_audiences: frozenset[str],
    ) -> TranslationEntry | None:
        with self._lock:
            for locale in chain:
                entry = self._entries.get((locale, key))
                if entry is not None and entry.allows(granted_audiences):
                    return entry
        return None

    def _require(self, key: str, locale: str) -> TranslationEntry:
        normalized = normalize_locale(locale)
        try:
            return self._entries[(normalized, key)]
        except KeyError as error:
            raise KeyError(f"Unknown translation {key!r} for {normalized!r}") from error

    @staticmethod
    def _render_placeholder(
        placeholder: str | PlaceholderRenderer, key: str, locale: str
    ) -> str:
        if callable(placeholder):
            return placeholder(key, locale)
        return placeholder.format(key=key, locale=locale)


class AudienceTranslationExtension(Extension):
    """Register context-aware t and the audience_trans tag."""

    tags = {"audience_trans"}

    def __init__(self, environment: Environment) -> None:
        super().__init__(environment)
        environment.globals.setdefault("audience_t", self.translate)
        environment.globals.setdefault("audience_translate", self.translate)
        environment.globals.setdefault("t", self.translate)

    @property
    def catalog(self) -> AudienceTranslationCatalog:
        catalog = getattr(self.environment, "audience_translation_catalog", None)
        if not isinstance(catalog, AudienceTranslationCatalog):
            catalog = AudienceTranslationCatalog()
            t.cast(t.Any, self.environment).audience_translation_catalog = catalog
        return catalog

    @property
    def default_locale(self) -> str:
        locale = getattr(self.environment, "audience_translation_default_locale", None)
        if isinstance(locale, str) and locale.strip():
            return normalize_locale(locale)
        return self.catalog.default_locale

    @pass_context
    def translate(
        self,
        context: Context,
        key: str,
        locale: str | None = None,
        audience: str | t.Iterable[str] | None = None,
        fallback_locales: t.Sequence[str] | None = None,
    ) -> str:
        if locale is None:
            locale = _context_value(context, LOCALE_CONTEXT_KEYS)
        if audience is None:
            audience = _context_value(context, AUDIENCE_CONTEXT_KEYS)
        if fallback_locales is None:
            fallback_locales = _context_value(context, FALLBACK_CONTEXT_KEYS) or ()

        return self.catalog.resolve(
            str(key),
            locale=(locale if isinstance(locale, str) else self.default_locale),
            audience=audience,
            fallback_locales=fallback_locales,
        )

    def parse(self, parser: t.Any) -> nodes.Output:
        lineno = next(parser.stream).lineno
        key = parser.parse_expression()
        call = self.call_method("translate", [key], lineno=lineno)
        return nodes.Output([call], lineno=lineno)


def install_audience_translations(
    environment: Environment,
    catalog: AudienceTranslationCatalog,
    *,
    global_name: str = "t",
    default_locale: str | None = None,
) -> AudienceTranslationExtension:
    """Attach a catalog and extension to an existing environment."""
    environment_config = t.cast(t.Any, environment)
    environment_config.audience_translation_catalog = catalog
    if default_locale is not None:
        environment_config.audience_translation_default_locale = normalize_locale(
            default_locale
        )

    identifier = AudienceTranslationExtension.identifier
    if identifier not in environment.extensions:
        environment.add_extension(AudienceTranslationExtension)

    extension = t.cast(AudienceTranslationExtension, environment.extensions[identifier])
    environment.globals[global_name] = extension.translate
    return extension


def _context_value(context: Context, names: tuple[str, ...]) -> t.Any:
    for name in names:
        value = context.get(name)
        if value is not None:
            return value
    return None

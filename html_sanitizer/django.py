from functools import lru_cache

from django.conf import settings
from django.core import checks
from django.core.exceptions import ImproperlyConfigured

from .evidence import STAGE_READ, STAGE_SAVE, EvidenceStore, sanitize_with_evidence
from .sanitizer import Sanitizer


def _get_sanitizer(name="default"):
    sanitizers = getattr(settings, "HTML_SANITIZERS", {})
    if name in sanitizers:
        return Sanitizer(sanitizers[name])
    elif name == "default":
        return Sanitizer()
    raise ImproperlyConfigured(
        f"Unknown sanitizer {name!r}, did you define HTML_SANITIZERS[{name!r}] in your"
        " Django settings module?"
    )


get_sanitizer = lru_cache(maxsize=None)(_get_sanitizer)


@checks.register()
def check_configuration(app_configs, **kwargs):
    errors = []
    sanitizers = ["default"] + list(getattr(settings, "HTML_SANITIZERS", {}))
    for name in sorted(set(sanitizers)):
        try:
            _get_sanitizer(name)
        except TypeError as exc:
            errors.append(
                checks.Error(
                    f"Invalid sanitizer configuration '{name}': {exc}",
                    id="html_sanitizer.E001",
                )
            )

    return errors


def _get_evidence_store():
    configuration = getattr(settings, "HTML_SANITIZER_EVIDENCE", None)
    if not configuration:
        return None
    return EvidenceStore(configuration["path"])


def _sanitize_with_stage(value, name, stage):
    sanitizer = get_sanitizer(name)
    store = _get_evidence_store()
    if store is None:
        return sanitizer.sanitize(value)
    cleaned, record = sanitize_with_evidence(sanitizer, value, stage=stage)
    store.append(record)
    return cleaned


def sanitize_on_save(value, *, sanitizer="default"):
    """
    Sanitize content which is edited and stored again, recording
    evidence for the save-time stage when HTML_SANITIZER_EVIDENCE
    is configured.
    """
    return _sanitize_with_stage(value, sanitizer, STAGE_SAVE)


def sanitize_on_read(value, *, sanitizer="default"):
    """
    Sanitize legacy archives which were never migrated and are still
    cleaned lazily at read time, recording evidence for the read-time
    stage when HTML_SANITIZER_EVIDENCE is configured.
    """
    return _sanitize_with_stage(value, sanitizer, STAGE_READ)

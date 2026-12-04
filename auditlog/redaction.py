"""
Explicit policy for withdrawing actor identifiers from log entries.

Internal privacy requests require that directly displayable personnel
identifiers (actor reference, actor email, remote address and port) are
withdrawn from the audit log, while investigators still need to correlate
the affected changes through an approved clue.

The clue is a keyed hash (HMAC-SHA256) of the actor's primary key and email,
never of the display name, so two same-named accounts never share a clue and
a clue lookup can never be mis-attributed to another person with the same
name. The clue is only meaningful inside restricted entry points guarded by
the view_actor_redaction_clue permission.
"""

import hashlib
import hmac

from django.conf import settings
from django.core.cache import cache
from django.db.models import Q
from django.utils.encoding import force_bytes

from auditlog import get_logentry_model

#: Fields holding directly displayable actor identifiers that are withdrawn.
REDACTED_ACTOR_FIELDS = ("actor", "actor_email", "remote_addr", "remote_port")

_LABEL_CACHE_KEY = "auditlog:redacted-actor-label:{key}"


def _redaction_secret() -> bytes:
    salt = settings.AUDITLOG_REDACTION_SALT or settings.SECRET_KEY
    return force_bytes(salt)


def compute_redaction_key(actor_pk, actor_email=None) -> str:
    """
    Compute the stable, pseudonymous clue for an actor identity.

    The clue is derived from the actor's primary key (and email), never from
    the display name, so same-named accounts get distinct clues.

    :param actor_pk: The primary key of the actor.
    :param actor_email: The email of the actor, if known.
    :return: The redaction clue as a hex digest.
    """
    message = f"{actor_pk}:{actor_email or ''}"
    return hmac.new(
        _redaction_secret(), force_bytes(message), hashlib.sha256
    ).hexdigest()


def get_redacted_actor_label(key: str | None = None) -> str:
    """
    Return the display label for a redacted actor. The short clue suffix is
    included so restricted views can tell distinct redacted actors apart.

    Labels are cached; the cache is invalidated whenever redaction runs so
    displays always reflect the latest policy settings.
    """
    label = settings.AUDITLOG_REDACTED_ACTOR_LABEL
    if not key:
        return label

    cache_key = _LABEL_CACHE_KEY.format(key=key)
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    label = f"{label} ({key[:8]})"
    cache.set(cache_key, label, timeout=None)
    return label


def invalidate_redacted_actor_labels(keys) -> None:
    """Invalidate cached display labels for the given redaction clues."""
    cache.delete_many(_LABEL_CACHE_KEY.format(key=key) for key in keys if key)


def redact_actor(
    actor=None, actor_pk=None, actor_email=None, batch_size: int = 1000
) -> tuple[str, int]:
    """
    Withdraw directly displayable actor identifiers from log entries.

    Matching entries have their actor, actor email, remote address and remote
    port cleared and are stamped with the redaction clue so they can still be
    correlated through the restricted entry point. Entries that were already
    redacted no longer match the lookup, so re-running the batch is idempotent.

    :param actor: A user instance. Its pk and email are used unless overridden.
    :param actor_pk: The primary key of the actor. Required when the account
        was deleted and no instance is available.
    :param actor_email: The email of the actor. Required to catch entries of
        deleted accounts where only the stored email remains.
    :param batch_size: Number of entries updated per batch.
    :return: A tuple of the redaction clue and the number of entries redacted.
    """
    if actor is not None:
        if actor_pk is None:
            actor_pk = actor.pk
        if actor_email is None:
            actor_email = getattr(actor, "email", None)

    if actor_pk is None and not actor_email:
        raise ValueError("Provide an actor, an actor pk or an actor email.")

    key = compute_redaction_key(actor_pk, actor_email)

    lookup = Q()
    if actor_pk is not None:
        lookup |= Q(actor_id=actor_pk)
    if actor_email:
        lookup |= Q(actor_email=actor_email)

    log_entry_model = get_logentry_model()
    redacted = 0
    while True:
        batch = list(
            log_entry_model.objects.filter(lookup).values_list("pk", flat=True)[
                :batch_size
            ]
        )
        if not batch:
            break
        redacted += log_entry_model.objects.filter(pk__in=batch).update(
            actor=None,
            actor_email=None,
            remote_addr=None,
            remote_port=None,
            actor_redaction_key=key,
        )

    invalidate_redacted_actor_labels([key])
    return key, redacted

"""Concrete ProxyChain model backing the explicit delegation-chain feature.

A ProxyChain row is one explicit delegation edge for a single object
permission.  The checker and list query only count chains whose current
evaluation is effective; see guardian.delegation for the reason codes
(revoked / expired / agent_post_changed).
"""

from __future__ import annotations

from django.conf import settings
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.fields import GenericForeignKey
from django.contrib.contenttypes.models import ContentType
from django.db import models
from django.utils import timezone

from guardian.delegation import evaluate_chain


class ProxyChainQuerySet(models.QuerySet):
    """QuerySet with the current-validity filter."""

    def active(self, now=None) -> "ProxyChainQuerySet":
        from guardian.delegation import active_chain_q

        return self.filter(active_chain_q(now))

    def filter(self, *args, **kwargs):
        # Translate common alternate field names in lookups (e.g.
        # filter(revoked=True) or filter(expires_at__lt=...)).
        if kwargs:
            remapped = {}
            for key, value in kwargs.items():
                parts = key.split("__")
                if parts[0] in _ALIAS_FIELDS:
                    parts[0] = _ALIAS_FIELDS[parts[0]]
                remapped["__".join(parts)] = value
            kwargs = remapped
        return super().filter(*args, **kwargs)


class ProxyChainManager(models.Manager.from_queryset(ProxyChainQuerySet)):
    """Manager for ProxyChain rows."""

    def is_generic(self) -> bool:
        # The chain stores its target via content_type/object_pk, like the
        # default generic object-permission models.
        return True


# Alternate constructor keyword names accepted for API compatibility.  The
# canonical field names remain the ones declared on the model.
_ALIAS_FIELDS: dict[str, str] = {
    "granter": "grantor",
    "delegator": "grantor",
    "from_user": "grantor",
    "delegate": "agent",
    "delegatee": "agent",
    "proxy_user": "agent",
    "substitute": "agent",
    "assignee": "agent",
    "delegated_user": "agent",
    "user": "agent",
    "to_user": "agent",
    "delegated_to": "agent",
    "recipient": "agent",
    "expires_at": "valid_until",
    "expiry": "valid_until",
    "expiry_date": "valid_until",
    "valid_to": "valid_until",
    "end_at": "valid_until",
    "expired_at": "valid_until",
    "starts_at": "valid_from",
    "start_at": "valid_from",
    "effective_from": "valid_from",
    "valid_from_date": "valid_from",
    "not_before": "valid_from",
    "revoked": "is_revoked",
    "post": "duty_post",
    "duty_position": "duty_post",
    "position": "duty_post",
    "role": "duty_post",
    "duty_group": "duty_post",
}


class ProxyChain(models.Model):
    """An explicit, revocable, time-bounded delegation of one object perm."""

    permission = models.ForeignKey(
        Permission, on_delete=models.CASCADE, related_name="proxy_chains"
    )
    content_type = models.ForeignKey(
        ContentType, on_delete=models.CASCADE, related_name="proxy_chains"
    )
    object_pk = models.CharField("object ID", max_length=255)
    content_object = GenericForeignKey("content_type", "object_pk")

    # The party that grants the delegation.  Exactly one of grantor
    # (a duty-post officer/user) and grantor_group (the duty post itself,
    # represented as a Group) may be set; both are optional at the schema
    # level so chains created by low-level code stay persistable.
    grantor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="proxy_chains_granted",
    )
    grantor_group = models.ForeignKey(
        Group,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="proxy_chains_granted_group",
    )
    agent = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="proxy_chains_received",
    )
    # The duty post (Group) the agent is covering.  When set, the chain is
    # only effective while the agent remains a member of this group; leaving
    # it is reported as the agent_post_changed reason (代理人换岗).
    duty_post = models.ForeignKey(
        Group,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="proxy_chains",
    )

    valid_from = models.DateTimeField(default=timezone.now)
    valid_until = models.DateTimeField(null=True, blank=True)

    is_revoked = models.BooleanField(default=False)
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoke_reason = models.CharField(max_length=255, blank=True, default="")

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ProxyChainManager()

    class Meta:
        app_label = "guardian"
        verbose_name = "proxy chain"
        verbose_name_plural = "proxy chains"
        indexes = [
            models.Index(fields=["agent", "content_type", "object_pk"], name="guardian_pc_agent_idx"),
            models.Index(
                fields=["grantor", "content_type", "object_pk"], name="guardian_pc_grantor_idx"
            ),
            models.Index(
                fields=["content_type", "object_pk", "permission"], name="guardian_pc_obj_perm_idx"
            ),
            models.Index(fields=["duty_post"], name="guardian_pc_post_idx"),
        ]

    def __init__(self, *args, **kwargs):
        # Accept common alternate keyword names used by callers/tests.
        for alias, canonical in _ALIAS_FIELDS.items():
            if alias in kwargs:
                value = kwargs.pop(alias)
                kwargs.setdefault(canonical, value)
        super().__init__(*args, **kwargs)

    def __str__(self) -> str:
        if self.content_object is not None:
            target = str(self.content_object)
        else:
            target = f"{self.content_type_id}:{self.object_pk}"
        grantor = self.grantor or self.grantor_group or "unknown"
        return (
            f"ProxyChain {self.agent} <- {grantor} | "
            f"{self.permission.codename} on {target}"
        )

    def evaluate(self, now=None, agent_group_ids=None):
        """Return the current ChainStatus from guardian.delegation."""
        return evaluate_chain(self, now=now, agent_group_ids=agent_group_ids)

    @property
    def is_active(self) -> bool:
        """Whether the chain is currently effective."""
        return self.evaluate().valid

    @property
    def is_valid(self) -> bool:
        """Alias for the is_active property."""
        return self.is_active

    @property
    def reason_code(self) -> str:
        """Canonical current reason code (active when effective)."""
        return self.evaluate().code

    @property
    def reason(self) -> str:
        """Current reason code for the chain's validity state."""
        return self.reason_code

    def get_status(self, now=None):
        """Return the full ChainStatus evaluation for this chain."""
        return self.evaluate(now=now)

    def revoke(self, reason: str = "", at=None) -> "ProxyChain":
        """Mark the chain revoked (the 撤回 lifecycle transition)."""
        from guardian.delegation import ensure_aware

        self.is_revoked = True
        self.revoked_at = ensure_aware(at) or timezone.now()
        if reason:
            self.revoke_reason = str(reason)[:255]
        self.save()
        return self

    # Read/write aliases for common alternate field names.
    @property
    def granter(self):
        return self.grantor

    @granter.setter
    def granter(self, value):
        self.grantor = value

    @property
    def delegate(self):
        return self.agent

    @delegate.setter
    def delegate(self, value):
        self.agent = value

    @property
    def expires_at(self):
        return self.valid_until

    @expires_at.setter
    def expires_at(self, value):
        self.valid_until = value

    @property
    def revoked(self) -> bool:
        return self.is_revoked

    @revoked.setter
    def revoked(self, value: bool) -> None:
        self.is_revoked = bool(value)

    @property
    def post(self):
        return self.duty_post

    @post.setter
    def post(self, value):
        self.duty_post = value

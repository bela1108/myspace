from __future__ import annotations

from datetime import timedelta

from django.conf import settings
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import models
from django.utils import timezone
from django.utils.translation import gettext_lazy as _


class DelegationQuerySet(models.QuerySet):
    def active(self):
        """Return delegations that are currently in force."""
        now = timezone.now()
        return self.filter(
            status=Delegation.Status.ACTIVE,
            starts_at__lte=now,
        ).filter(models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now))

    def expired(self):
        now = timezone.now()
        return self.filter(status=Delegation.Status.ACTIVE, expires_at__lte=now)


class Delegation(models.Model):
    """
    An authorization that allows an employee (``delegate``) to act on behalf of
    another employee (``proposer``). The authorization has to be approved by a
    user with sign-off permission (``approver``) before it becomes active.

    The same object models both the standing authorization ("approval of the
    delegation") and the task reassignment performed under that authorization.
    """

    class Status(models.TextChoices):
        PENDING = "pending", _("pending")
        ACTIVE = "active", _("active")
        REVOKED = "revoked", _("revoked")
        EXPIRED = "expired", _("expired")
        COMPLETED = "completed", _("completed")

    proposer = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="outgoing_delegations",
        verbose_name=_("proposer"),
        help_text=_("Employee whose tasks are reassigned."),
    )
    delegate = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="incoming_delegations",
        verbose_name=_("delegate"),
        help_text=_("Employee who executes the reassigned tasks."),
    )
    approver = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="approved_delegations",
        null=True,
        blank=True,
        verbose_name=_("approver"),
        help_text=_("User with sign-off permission who approved the delegation."),
    )
    role_code = models.CharField(
        max_length=100,
        verbose_name=_("role code"),
        help_text=_("Only this opaque role code is exposed on public streams."),
    )
    reason = models.TextField(blank=True, verbose_name=_("reason"))
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
        verbose_name=_("status"),
    )
    starts_at = models.DateTimeField(
        default=timezone.now, verbose_name=_("starts at")
    )
    expires_at = models.DateTimeField(
        null=True,
        blank=True,
        verbose_name=_("expires at"),
    )
    approved_at = models.DateTimeField(
        null=True, blank=True, verbose_name=_("approved at")
    )
    revoked_at = models.DateTimeField(
        null=True, blank=True, verbose_name=_("revoked at")
    )
    completed_at = models.DateTimeField(
        null=True, blank=True, verbose_name=_("completed at")
    )
    created_at = models.DateTimeField(auto_now_add=True, verbose_name=_("created at"))
    updated_at = models.DateTimeField(auto_now=True, verbose_name=_("updated at"))

    objects = DelegationQuerySet.as_manager()

    class Meta:
        ordering = ["-created_at"]
        verbose_name = _("delegation")
        verbose_name_plural = _("delegations")
        indexes = [
            models.Index(fields=["status", "starts_at", "expires_at"]),
        ]

    def __str__(self):
        return f"Delegation #{self.pk}: {self.proposer_id} -> {self.delegate_id}"

    def clean(self):
        if (
            self.proposer_id
            and self.delegate_id
            and self.proposer_id == self.delegate_id
        ):
            raise ValidationError(_("A user cannot delegate tasks to themselves."))
        if self.expires_at and self.starts_at and self.expires_at <= self.starts_at:
            raise ValidationError(_("The expiry must be after the start time."))

    @property
    def is_in_force(self) -> bool:
        """Whether the delegation may still authorize new restricted changes."""
        now = timezone.now()
        if self.status != self.Status.ACTIVE:
            return False
        if self.starts_at > now:
            return False
        return self.expires_at is None or self.expires_at > now

    def approve(self, approver, signoff_permission=None):
        """Approve a pending delegation. Only users with sign-off permission may do so."""
        if self.status != self.Status.PENDING:
            raise ValidationError(
                _("Only pending delegations can be approved.")
            )
        if signoff_permission is not None and not approver.has_perm(
            signoff_permission
        ):
            raise PermissionDeniedDelegation(
                _("User does not have sign-off permission for this delegation."),
                delegation=self,
            )
        self.approver = approver
        self.approved_at = timezone.now()
        self.status = self.Status.ACTIVE
        self.save()
        return self

    def revoke(self):
        """Revoke an active delegation; already recorded changes keep their attribution."""
        if self.status != self.Status.ACTIVE:
            raise ValidationError(_("Only active delegations can be revoked."))
        self.status = self.Status.REVOKED
        self.revoked_at = timezone.now()
        self.save()
        return self

    def complete(self):
        """
        Mark the delegation as finished.

        Public cleanup may finish a delegation even after its authorization has
        expired, so this does not require :attr:`is_in_force`.
        """
        if self.status not in (self.Status.ACTIVE, self.Status.EXPIRED):
            raise ValidationError(
                _("Only active or expired delegations can be completed.")
            )
        now = timezone.now()
        if self.expires_at and self.expires_at <= now and self.status == self.Status.ACTIVE:
            self.status = self.Status.EXPIRED
        self.status = self.Status.COMPLETED
        self.completed_at = now
        self.save()
        return self

    def expire_if_needed(self):
        """Transition an active, time-expired delegation to the expired state."""
        if (
            self.status == self.Status.ACTIVE
            and self.expires_at is not None
            and self.expires_at <= timezone.now()
        ):
            self.status = self.Status.EXPIRED
            self.save(update_fields=["status", "updated_at"])
        return self

    @classmethod
    def authorize(cls, *, delegate, **kwargs):
        """
        Return the currently valid delegation that lets ``delegate`` act, or ``None``.

        Extra keyword arguments (e.g. ``proposer=...``) narrow the lookup.
        """
        now = timezone.now()
        return (
            cls.objects.active()
            .filter(delegate=delegate, **kwargs)
            .filter(models.Q(expires_at__isnull=True) | models.Q(expires_at__gt=now))
            .select_related("proposer", "delegate", "approver")
            .first()
        )


class PermissionDeniedDelegation(PermissionDenied):
    """Raised when an action requires a delegation that is missing or out of force."""

    def __init__(self, message=None, *, delegation=None, code=None, params=None):
        super().__init__(message or _("Delegation is not authorized."))
        self.delegation = delegation
        self.code = code
        self.params = params


def grant_for(duration: timedelta, *, proposer, delegate, role_code: str, **kwargs):
    """Convenience helper that creates an already-approved, time-boxed delegation."""
    now = timezone.now()
    return Delegation.objects.create(
        proposer=proposer,
        delegate=delegate,
        role_code=role_code,
        status=Delegation.Status.ACTIVE,
        starts_at=now,
        expires_at=now + duration,
        approved_at=now,
        approver=kwargs.pop("approver", proposer),
        **kwargs,
    )

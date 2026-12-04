# Explicit Proxy Chains (Temporary Duty Delegation)

Security duty posts rotate.  When a substitute covers a post for a shift,
directly assigning the object permission to the substitute turns a temporary
arrangement into a permanent configuration.  django-guardian provides an
explicit proxy chain for this case: a chain is a record that delegates one
object permission from a grantor (a duty-post account or the group that owns
the post) to an agent (the substitute), with its own validity window and
lifecycle.

Proxy chains are additive.  The legacy UserObjectPermission and
GroupObjectPermission rules are unchanged; a user is authorized when a legacy
direct/group permission OR a currently-valid proxy chain grants the
permission.

## The ProxyChain model

The concrete model is guardian.models.ProxyChain (also exported as
DelegationChain, PermissionDelegation, Delegation, ProxyGrant and
DelegatedPermission).  Key fields:

- permission: the auth.Permission being delegated (its content type must
  match the target object).
- content_type / object_pk (plus the content_object generic relation): the
  target object.
- grantor / grantor_group: the delegating duty-post user or group.
- agent: the substitute user who receives the delegation.
- duty_post: optional Group representing the duty post; the chain stays
  effective only while the agent remains a member of this group.
- valid_from / valid_until: optional validity window (valid_from defaults to
  now; valid_until null means no end).
- is_revoked / revoked_at / revoke_reason: explicit revocation state.

## Creating and revoking chains

    from datetime import timedelta
    from django.utils import timezone
    from guardian.delegation import create_proxy_chain, revoke_proxy_chain
    from guardian.shortcuts import assign_perm

    # The two duty posts already hold the direct object permission.
    assign_perm("change_post", duty_a, post)
    assign_perm("change_post", duty_b, post)

    until = timezone.now() + timedelta(hours=8)
    chain_a = create_proxy_chain(
        "change_post", post, relief, grantor=duty_a, valid_until=until
    )
    chain_b = create_proxy_chain(
        "testapp.change_post", post, relief, grantor=duty_b, valid_until=until
    )

    # End the first rotation explicitly.
    revoke_proxy_chain(chain_a, reason="shift handed over")
    # chain_a.revoke() is equivalent.

The helper accepts a codename, an app_label.codename string or a Permission
instance, and accepts common alternate keyword names (granter/delegate/
expires_at/revoked/post, ...).

## Checks and list queries

ObjectPermissionChecker.has_perm and the Django permission backend count
only currently-valid chains:

    from guardian.core import ObjectPermissionChecker

    ObjectPermissionChecker(relief).has_perm("change_post", post)  # True via chain_b
    relief.has_perm("change_post", post)                            # True

get_objects_for_user merges valid chain grants into the batch result with the
same all-permissions / any_perm semantics as direct and group permissions:

    from guardian.shortcuts import get_objects_for_user

    get_objects_for_user(relief, "testapp.change_post")
    # -> [<Post: ...>] as long as at least one converging chain is valid

If two chains converge on the same person and one is revoked, the single
check, the batch list and the explanation all keep using the surviving
chain.

## Distinguishing why a chain is inactive

Every chain is evaluated against its current state.  The canonical reason
codes are:

- active: the chain is currently effective.
- revoked (撤回): is_revoked/revoked_at marks an explicit withdrawal.
- expired (过期): the current time is at/after valid_until.
- not_started: the current time is before valid_from.
- agent_post_changed (代理人换岗): duty_post is set and the agent is no
  longer a member of that duty-post group.

Use the explanation API:

    from guardian.delegation import explain_permission
    from guardian.core import ObjectPermissionChecker

    explanation = explain_permission(relief, post, "change_post")
    explanation.allowed                 # bool
    explanation.active_chains           # ChainInfo list
    explanation.inactive_chains         # ChainInfo list with .reason / .reason_code
    explanation.reasons                 # e.g. ["revoked"]

    info = explanation.inactive_chains[0]
    info.reason                         # "revoked" / "expired" / "agent_post_changed"
    info.reason_label                   # Chinese human-readable label

    ObjectPermissionChecker(relief).explain_perm("change_post", post)
    ObjectPermissionChecker(relief).explain(post, ["change_post"])

Results support both attribute and mapping access (explanation["allowed"],
info["reason"]), and to_dict() returns plain JSON-serializable data.

## Backward compatibility

No existing table or query semantics change.  When no ProxyChain rows exist
(or none are valid), ObjectPermissionChecker and get_objects_for_user behave
exactly as before; direct user permissions and group permissions continue to
follow the original rules.

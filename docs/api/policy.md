# Policy Composition

Opt-in layered permission composition for hierarchical resources such as
browsable directories that contain classified files. The existing
guardian.shortcuts.get_objects_for_user shortcut keeps its single-layer
semantics and is not modified; the entries below combine the inherited
container grant, the per-object classification gate and explicit deny rules
with deny-first ordering and binding-aware instance caching.

A runnable end-to-end scenario (one browsable directory, two files of different
classification levels, list/single consistency, deny ordering and the
directory-move versus warm-prefetch regression) is covered by
guardian/testapp/tests/test_policy_composition.py.

::: guardian.policy.ComposedPolicy

::: guardian.policy.ComposedPermissionChecker

::: guardian.policy.get_composed_objects_for_user

::: guardian.policy.get_combined_objects_for_user

::: guardian.policy.combine_policy_layers

::: guardian.policy.ObjectDenySource

::: guardian.policy.DenySource

::: guardian.policy.PolicyDecision

::: guardian.policy.LayerResult

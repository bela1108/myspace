// Legacy tasks used by the replacement divergence tests.
// Only ordinary text placeholder strings are used.

rule old_shared
{
    meta:
        candidates = "approval_a approval_b"
    condition:
        true
}

rule old_a_only
{
    meta:
        candidates = "approval_a approval_b"
    condition:
        true
}

rule old_b_only
{
    meta:
        candidates = "approval_a approval_b"
    condition:
        true
}

rule old_restricted
{
    meta:
        candidates = "approval_b"
    condition:
        true
}

rule old_contested
{
    meta:
        candidates = "approval_a approval_b"
    condition:
        true
}

rule old_same
{
    meta:
        candidates = "approval_a approval_b"
    condition:
        true
}

rule old_orphan
{
    meta:
        candidates = "approval_a"
    condition:
        true
}

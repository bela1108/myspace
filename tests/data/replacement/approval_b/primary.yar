rule new_shared_b
{
    meta:
        supersedes = "old_shared"
    strings:
        $a = "beta"
    condition:
        $a
}

rule new_b_only
{
    meta:
        supersedes = "old_b_only"
    strings:
        $a = "beta-only"
    condition:
        $a
}

rule new_restricted_b
{
    meta:
        supersedes = "old_restricted"
    strings:
        $a = "restricted-beta"
    condition:
        $a
}

rule new_same_b
{
    meta:
        supersedes = "old_same"
    strings:
        $a = "same"
    condition:
        $a
}

rule new_shared_a
{
    meta:
        supersedes = "old_shared"
    strings:
        $a = "alpha"
    condition:
        $a
}

rule new_a_only
{
    meta:
        supersedes = "old_a_only"
    strings:
        $a = "alpha-only"
    condition:
        $a
}

rule new_restricted_a
{
    meta:
        supersedes = "old_restricted"
    strings:
        $a = "restricted-alpha"
    condition:
        $a
}

rule new_contested
{
    meta:
        supersedes = "old_contested"
    strings:
        $a = "contested-one"
    condition:
        $a
}

rule new_same_a
{
    meta:
        supersedes = "old_same"
    strings:
        $a = "same"
    condition:
        $a
}

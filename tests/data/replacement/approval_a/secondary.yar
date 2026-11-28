// This file intentionally reuses the rule name from primary.yar with different
// logic so that a naive last-definition-wins map would hide the conflict.

rule new_contested
{
    meta:
        supersedes = "old_contested"
    strings:
        $a = "contested-two"
    condition:
        $a
}

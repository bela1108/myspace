// Private dependency fixture: an internal helper must not be signed off
// as part of a public subset when the helper fragment is withheld.

private rule Internal_Helper_086 {
    meta:
        visibility = "private"
    strings:
        $helper_marker = "internal-private-marker-086"
    condition:
        $helper_marker
}

rule Public_With_Private_Rule_086 {
    meta:
        visibility = "public"
    strings:
        $public_marker = "public-marker-086"
    condition:
        $public_marker and Internal_Helper_086
}

rule Public_Standalone_086 {
    meta:
        visibility = "public"
    condition:
        true
}

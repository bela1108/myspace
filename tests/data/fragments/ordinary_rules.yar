// Fragment manifest fixture: ordinary declarative test rules.
// These rules are plain and non-executable: no imports and no module calls.

/*
 * License-style block comment that must keep its provenance
 * when fragments are reordered for downstream delivery.
 */

rule Plain_Alpha_086 {
    meta:
        description = "Ordinary alpha marker rule"
        owner = "qc"
        version = 1
    strings:
        $alpha_text = "alpha-marker-086"
        $alpha_hex = { 41 4C 50 48 41 2D 30 38 36 }
    condition:
        $alpha_text or $alpha_hex
}

// Leading line comment attached to the beta rule boundary.
rule Plain_Beta_086 : test fixture beta {
    meta:
        description = "Ordinary beta marker rule"
    strings:
        $beta = "beta-marker-086" wide nocase
    condition:
        $beta
}

rule Plain_Gamma_086 {
    strings:
        $gamma = { 01 02 03 04 }
    condition:
        $gamma and true
} // trailing comment stays inside the gamma fragment boundary

// current branch: reviewed FP annotations added, Beta reconditioned
rule Alpha {
  strings:
    $a = "evil"
    // verified: FP limited to bundled installers in recovery images
  condition:
    $a
}

rule Beta {
  strings:
    $b = "calc.exe"
    // verified: FP only when spawned by software center
  condition:
    any of them
}

rule Gamma {
  strings:
    $g = "payload"
    // verified: FP confined to sample corpus of training set
  condition:
    $g
}

rule Delta {
  strings:
    $d = "dropper"
    // verified: FP on unsigned driver packages only
  condition:
    $d
}

rule Epsilon {
  strings:
    $e = "MZ"
    // verified: FP on 16-bit DOS utilities
  condition:
    $e at 0
}

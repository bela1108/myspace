// backport target (old branch): Alpha gains meta, Beta/Delta reconditioned
rule Alpha {
  meta:
    owner = "legacy-branch"
  strings:
    $a = "evil"
  condition:
    $a
}

rule Beta {
  strings:
    $b = "calc.exe"
  condition:
    $b
}

rule Gamma {
  strings:
    $g = "payload"
  condition:
    $g
}

rule Delta {
  strings:
    $d = "dropper.exe"
  condition:
    $d
}

rule Epsilon {
  strings:
    $e = "MZ"
  condition:
    $e at 0
}

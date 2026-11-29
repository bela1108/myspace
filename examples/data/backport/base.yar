// common base: plain literal rules before either branch touched them
rule Alpha {
  strings:
    $a = "evil"
  condition:
    $a
}

rule Beta {
  strings:
    $b = "calc.exe"
  condition:
    all of them
}

rule Gamma {
  strings:
    $g = "payload"
  condition:
    $g
}

rule Delta {
  strings:
    $d = "dropper"
  condition:
    $d
}

rule Epsilon {
  strings:
    $e = "MZ"
  condition:
    $e at 0
}

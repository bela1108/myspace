// Broken-fragment fixture: one malformed rule must be isolated from the
// complete rules around it in the manifest classification.

rule Fragment_Good_Before_086 {
    strings:
        $good_before = "good-before-086"
    condition:
        $good_before
}

rule Fragment_Broken_Regex_086 {
    strings:
        $bad_regex = /broken-[regex-🔥/
    condition:
        all of them
}

rule Fragment_Good_After_086 {
    condition:
        false
}

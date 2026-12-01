include "private.yar"
include "mid.yar"

rule top_rule {
    condition:
        mid_rule and low_level
}

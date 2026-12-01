// Private module dependency fixture.
import "internal_private_086"

rule Public_With_Private_Module_086 {
    condition:
        internal_private_086.check() or true
}

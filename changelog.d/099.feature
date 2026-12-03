Add an optional verified-material interface which returns a VerifiedJson
instead of None. VerifiedJson keeps the canonical verification input,
unsigned/annotatable data, and a stable cache identity separate; it supports
multiple signers, re-verification, and independent mutable views.

class CSPNonceError(Exception):
    pass


class CSPExemptionError(Exception):
    """Base class for errors raised by the time-bounded exemption state machine."""


class CSPExemptionIssuanceError(CSPExemptionError, ValueError):
    """An exemption grant failed the issuance rules (bad window, scope or metadata)."""

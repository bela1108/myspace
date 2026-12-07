from enum import Enum

from .core.potential_secret import PotentialSecret
from .core.review import ReviewStatus


class VerifiedResult(Enum):
    VERIFIED_FALSE = 1
    UNVERIFIED = 2
    VERIFIED_TRUE = 3

    @staticmethod
    def from_secret(secret: PotentialSecret) -> 'VerifiedResult':
        # When the optional two-person rule is enabled, only independently
        # confirmed samples count as verified false positives.  Legacy labels
        # and pending/conflicting reviews remain unverified until migrated.
        from .settings import get_settings

        policy = get_settings().review_policy
        if policy.enabled:
            status = secret.review_status(policy)
            if status == ReviewStatus.APPROVED:
                return VerifiedResult.VERIFIED_FALSE
            if status == ReviewStatus.BLOCKED:
                return VerifiedResult.VERIFIED_TRUE
            return VerifiedResult.UNVERIFIED

        if secret.is_secret is None:
            return VerifiedResult.UNVERIFIED
        elif secret.is_secret:
            return VerifiedResult.VERIFIED_TRUE
        else:
            return VerifiedResult.VERIFIED_FALSE

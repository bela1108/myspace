import hashlib
from typing import Any
from typing import Dict
from typing import List
from typing import Optional

from ..util.color import AnsiColor
from ..util.color import colorize
from ..util.path import convert_local_os_path
from .review import assess
from .review import explain
from .review import Review
from .review import ReviewPolicy
from .review import ReviewStatus


class PotentialSecret:
    """This custom data type represents a string found, matching the
    plugin rules defined in SecretsCollection, that has the potential
    to be a secret that we actually care about.

    "Potential" is the operative word here, because of the nature of
    false positives.

    We use this custom class so that we can more easily generate data
    structures and do object-based comparisons with other PotentialSecrets,
    without actually knowing what the secret is.
    """

    def __init__(
        self,
        type: str,
        filename: str,
        secret: str,
        line_number: int = 0,
        is_secret: Optional[bool] = None,
        is_verified: bool = False,
        reviews: Optional[List[Review]] = None,
    ) -> None:
        """
        :param type: human-readable secret type, defined by the plugin
            that generated this PotentialSecret. e.g. "High Entropy String"
        :param filename: name of file that this secret was found
        :param secret: the actual secret identified
        :param line_number: location of secret, within filename.
            Merely used as a reference for easy triage.
        :param is_secret: whether or not the secret is a true- or false- positive
        :param is_verified: whether the secret has been externally verified
        :param reviews: sign-offs recorded during a (possibly two-person) audit
        """
        self.type = type
        self.filename = filename
        self.line_number = line_number
        self.set_secret(secret)
        self.is_secret = is_secret
        self.is_verified = is_verified
        self.reviews: List[Review] = list(reviews or [])

        # If two PotentialSecrets have the same values for these fields,
        # they are considered equal. Note that line numbers aren't included
        # in this, because line numbers are subject to change.
        self.fields_to_compare = ['filename', 'secret_hash', 'type']

    def set_secret(self, secret: str) -> None:
        self.secret_hash: str = self.hash_secret(secret)

        # Note: Originally, we never wanted to keep the secret value in memory,
        #       after finding it in the codebase. However, to support verifiable
        #       secrets (and avoid the pain of re-scanning again), we need to
        #       keep the plaintext in memory as such.
        #
        #       This value should never appear in the baseline though, seeing that
        #       we don't want to create a file that contains all plaintext secrets
        #       in the repository.
        self.secret_value: Optional[str] = secret

    @staticmethod
    def hash_secret(secret: str) -> str:
        """This offers a way to coherently test this class, without mocking self.secret_hash."""
        return hashlib.sha1(secret.encode('utf-8')).hexdigest()

    @classmethod
    def load_secret_from_dict(cls, data: Dict[str, Any]) -> 'PotentialSecret':
        """Custom JSON decoder"""
        kwargs: Dict[str, Any] = {
            'type': str(data['type']),
            'filename': convert_local_os_path(str(data['filename'])),
            'secret': 'will be replaced',
        }

        # Optional parameters
        for parameter in {
            'line_number',
            'is_secret',
            'is_verified',
        }:
            if parameter in data:
                kwargs[parameter] = data[parameter]

        output = cls(**kwargs)
        output.secret_value = None
        output.secret_hash = str(data['hashed_secret'])
        output.reviews = [
            Review.from_dict(review)
            for review in (data.get('reviews') or [])
        ]

        return output

    def json(self) -> Dict[str, Any]:
        """Custom JSON encoder"""
        attributes: Dict[str, Any] = {
            'type': self.type,
            'filename': self.filename,
            'hashed_secret': self.secret_hash,
            'is_verified': self.is_verified,
        }

        if hasattr(self, 'line_number') and self.line_number:
            attributes['line_number'] = self.line_number

        if hasattr(self, 'is_secret') and self.is_secret is not None:
            attributes['is_secret'] = self.is_secret

        if self.reviews:
            attributes['reviews'] = [review.json() for review in self.reviews]

        return attributes

    def record_review(
        self,
        reviewer: str,
        decision: str,
        created_at: Optional[str] = None,
    ) -> 'PotentialSecret':
        """Append a sign-off. Re-signing with the same identity is retained as evidence."""
        self.reviews.append(
            Review(reviewer=reviewer, decision=decision, created_at=created_at),
        )
        return self

    def review_status(
        self,
        policy: Optional[ReviewPolicy] = None,
    ) -> ReviewStatus:
        return assess(self.reviews, self.is_secret, policy or ReviewPolicy.dual())

    def explain_review(
        self,
        policy: Optional[ReviewPolicy] = None,
    ) -> str:
        return explain(self.reviews, self.is_secret, policy or ReviewPolicy.dual())

    def apply_review_policy(self, policy: ReviewPolicy) -> ReviewStatus:
        """Recompute ``is_secret`` from the recorded evidence and policy.

        Pending and conflicting findings are left unlabelled so that they remain
        visible to the next audit, while still being treated as potential secrets
        by the rest of the pipeline.
        """
        status = self.review_status(policy)
        if status == ReviewStatus.APPROVED:
            self.is_secret = False
        elif status == ReviewStatus.BLOCKED:
            self.is_secret = True
        elif status in {ReviewStatus.PENDING, ReviewStatus.CONFLICT}:
            self.is_secret = None

        return status

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, PotentialSecret):
            return NotImplemented

        return all(
            getattr(self, field) == getattr(other, field)
            for field in self.fields_to_compare
        )

    def __ne__(self, other: Any) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return hash(
            tuple(
                getattr(self, x)
                for x in self.fields_to_compare
            ),
        )

    def __str__(self) -> str:
        return (
            f'Secret Type: {colorize(self.type, AnsiColor.BOLD)}\n'
            f'Location:    {self.filename}:{self.line_number}\n'
        )

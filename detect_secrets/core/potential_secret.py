import hashlib
import os
from typing import Any
from typing import Dict
from typing import Optional
from typing import Union

from ..util.color import AnsiColor
from ..util.color import colorize
from ..util.path import convert_local_os_path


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
        approved_directory: str = '',
        approved_purpose: str = '',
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
        """
        self.type = type
        self.filename = filename
        self.line_number = line_number
        self.set_secret(secret)
        self.is_secret = is_secret
        self.is_verified = is_verified
        self.approved_directory = approved_directory
        self.approved_purpose = approved_purpose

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
    def load_secret_from_dict(cls, data: Dict[str, Union[str, int, bool]]) -> 'PotentialSecret':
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
            'approved_directory',
            'approved_purpose',
        }:
            if parameter in data:
                if parameter == 'line_number':
                    kwargs[parameter] = int(data[parameter])
                elif parameter in {'is_secret', 'is_verified'}:
                    kwargs[parameter] = bool(data[parameter])
                else:
                    kwargs[parameter] = str(data[parameter])

        output = cls(**kwargs)
        output.secret_value = None
        output.secret_hash = str(data['hashed_secret'])

        return output

    def json(self) -> Dict[str, Union[str, int, bool]]:
        """Custom JSON encoder"""
        attributes: Dict[str, Union[str, int, bool]] = {
            'type': self.type,
            'filename': self.filename,
            'hashed_secret': self.secret_hash,
            'is_verified': self.is_verified,
        }

        if hasattr(self, 'line_number') and self.line_number:
            attributes['line_number'] = self.line_number

        if hasattr(self, 'is_secret') and self.is_secret is not None:
            attributes['is_secret'] = self.is_secret

        if self.approved_directory:
            attributes['approved_directory'] = self.approved_directory

        if self.approved_purpose:
            attributes['approved_purpose'] = self.approved_purpose

        return attributes

    def is_approved_for(self, other: 'PotentialSecret') -> bool:
        has_complete_approval = (
            bool(self.approved_purpose.strip())
            and bool(self.approved_directory.strip())
        )
        return (
            self.is_secret is False
            and has_complete_approval
            and self.secret_hash == other.secret_hash
            and self.type == other.type
            and _is_path_in_directory(other.filename, self.approved_directory)
        )

    def has_complete_approval(self) -> bool:
        return (
            self.is_secret is False
            and bool(self.approved_purpose.strip())
            and bool(self.approved_directory.strip())
        )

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


def _is_path_in_directory(filename: str, directory: str) -> bool:
    normalized_filename = os.path.normpath(convert_local_os_path(filename))
    normalized_directory = os.path.normpath(convert_local_os_path(directory))
    if (
        not normalized_filename
        or not normalized_directory
        or normalized_directory == '.'
        or normalized_filename.startswith('..')
        or normalized_directory.startswith('..')
        or os.path.isabs(normalized_filename)
        or os.path.isabs(normalized_directory)
    ):
        return False

    if normalized_filename == normalized_directory:
        return True

    directory_prefix = normalized_directory.rstrip(os.sep) + os.sep
    if normalized_filename.startswith(directory_prefix):
        return True

    return False

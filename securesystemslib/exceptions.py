"""
<Program Name>
  exceptions.py

<Author>
  Geremy Condra
  Vladimir Diaz <vladimir.v.diaz@gmail.com>

<Started>
  VD: April 4, 2012 Revision.

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Define exceptions.  The names chosen for exception classes should end in
  'Error' (except where there is a good reason not to).
"""


class Error(Exception):
    """Indicate a generic error."""


class FormatError(Error):
    """Indicate an error while validating an object's format."""


class UnsupportedAlgorithmError(Error):
    """Indicate an error while trying to identify a user-specified algorithm."""


class UnsupportedLibraryError(Error):
    """Indicate that a supported library could not be located or imported."""


class KeyMismatchError(ValueError):
    """Indicate that a private key does not match the expected public key."""


class StorageError(Error):
    """Indicate an error occured during interaction with an abstracted storage
    backend."""


class UnverifiedSignatureError(Error):
    """Signature could not be verified: either signature was incorrect or
    something failed during process (see VerificationError)"""


class VerificationError(UnverifiedSignatureError):
    """Signature could not be verified because something failed in the process"""


class PublishError(Error):
    """Indicate that a publication failed a post-verification check."""


class PublishVerificationError(PublishError):
    """Indicate that an envelope failed signature verification."""

    def __init__(
        self, channel: str, receiver_id: str, payload_type: str, reason: str
    ):
        self.channel = channel
        self.receiver_id = receiver_id
        self.payload_type = payload_type
        self.reason = reason
        super().__init__(
            "signature verification failed for publication to receiver "
            f"{receiver_id!r} on channel {channel!r} "
            f"(payloadType {payload_type!r}): {reason}"
        )


class PublishAuthorizationError(PublishError):
    """Indicate that a receiver is not authorized for the published payloadType."""

    def __init__(
        self, channel: str, receiver_id: str, payload_type: str, reason: str
    ):
        self.channel = channel
        self.receiver_id = receiver_id
        self.payload_type = payload_type
        self.reason = reason
        super().__init__(
            f"unauthorized publication to receiver {receiver_id!r} on channel "
            f"{channel!r} for payloadType {payload_type!r}: {reason}"
        )


class ReceiverUnsubscribedError(PublishError):
    """Indicate that a receiver explicitly unsubscribed from a channel."""

    def __init__(self, channel: str, receiver_id: str):
        self.channel = channel
        self.receiver_id = receiver_id
        super().__init__(
            f"receiver {receiver_id!r} has unsubscribed from channel {channel!r}"
        )

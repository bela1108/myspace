from __future__ import print_function

from .jks import KeyStore, PrivateKeyEntry, TrustedCertEntry
from .util import AbstractKeystore


__all__ = [
    "MigrationReceipt",
    "MigrationReport",
    "migrate_keystore",
    "migrate_keystore_data",
]


class MigrationReceipt(object):
    """Receipts for one entry during a keystore migration."""

    def __init__(self, alias):
        self.alias = alias
        self.read_succeeded = False
        self.identity_verified = False
        self.manual_retirement_accepted = False

    def mark_read(self):
        self.read_succeeded = True

    def mark_verified(self):
        self.identity_verified = True

    def accept_manual_retirement(self):
        if not self.identity_verified:
            raise RuntimeError(
                "Cannot retire entry '%s' before its migrated identity is verified" % self.alias
            )
        self.manual_retirement_accepted = True

    @property
    def is_retired(self):
        return self.manual_retirement_accepted


class MigrationReport(object):
    """Per-entry receipts and the entries still requiring repair."""

    def __init__(self):
        self.receipts = {}

    def get_receipt(self, alias):
        return self.receipts[alias]

    @property
    def valid_pending_repair(self):
        return sorted([
            alias for alias, receipt in self.receipts.items()
            if receipt.read_succeeded and not receipt.is_retired
        ])

    @property
    def verified_aliases(self):
        return sorted([
            alias for alias, receipt in self.receipts.items()
            if receipt.identity_verified
        ])

    @property
    def retired_aliases(self):
        return sorted([
            alias for alias, receipt in self.receipts.items()
            if receipt.is_retired
        ])


def migrate_keystore(source_keystore, target_keystore, retire_entry=None):
    """
    Verify migrated certificate entries and produce explicit migration receipts.

    A readable target keystore only records a read receipt. An old entry is not
    retired until its target identity has been verified and the supplied
    ``retire_entry`` callback has accepted the manual retirement.

    :param source_keystore: The source :class:`KeyStore`.
    :param target_keystore: The migrated :class:`KeyStore`.
    :param callable retire_entry: Optional callback called with
      ``(source_keystore, target_keystore, alias)`` for each verified entry.
      A true return value records that manual retirement was accepted.
    :rtype: MigrationReport
    """
    report = MigrationReport()

    target_readable = _keystore_is_readable(target_keystore)

    for alias, source_entry in source_keystore.entries.items():
        if not _entry_has_certificate(source_entry):
            continue

        receipt = MigrationReceipt(alias)
        report.receipts[alias] = receipt
        if target_readable:
            receipt.mark_read()

        target_entry = target_keystore.entries.get(alias) if target_readable else None
        if _has_matching_certificate(source_entry, target_entry):
            receipt.mark_verified()

            if retire_entry and retire_entry(source_keystore, target_keystore, alias):
                receipt.accept_manual_retirement()

    return report


def migrate_keystore_data(source_data, target_data, source_password, target_password=None,
                          retire_entry=None, try_decrypt_keys=True):
    """Load two keystores and then verify the migrated certificate entries."""
    if target_password is None:
        target_password = source_password

    source_keystore = KeyStore.loads(
        source_data, source_password, try_decrypt_keys=try_decrypt_keys
    )
    target_keystore = KeyStore.loads(
        target_data, target_password, try_decrypt_keys=try_decrypt_keys
    )
    return migrate_keystore(source_keystore, target_keystore, retire_entry)


def _entry_has_certificate(entry):
    if isinstance(entry, TrustedCertEntry):
        return True
    if isinstance(entry, PrivateKeyEntry):
        return bool(entry.cert_chain)
    return False


def _keystore_is_readable(keystore):
    return isinstance(keystore, AbstractKeystore)


def _has_matching_certificate(source_entry, target_entry):
    if not _entry_has_certificate(target_entry):
        return False

    source_certificates = _certificate_bytes(source_entry)
    target_certificates = _certificate_bytes(target_entry)
    return any(certificate in target_certificates for certificate in source_certificates)


def _certificate_bytes(entry):
    if isinstance(entry, TrustedCertEntry):
        return [entry.cert]
    if isinstance(entry, PrivateKeyEntry):
        return [certificate[1] for certificate in entry.cert_chain]
    return []

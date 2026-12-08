"""Compatibility import path for :class:`probables.receipts.ReceiptRegistry`."""

from probables.receipts import (
    ReceiptDedupRegistry,
    ReceiptIndexRegistry,
    ReceiptLedger,
    ReceiptRegistry,
    ReceiptRegistryError,
    ReceiptState,
    ReceiptTable,
    RevocableReceiptRegistry,
)

__all__ = [
    "ReceiptRegistry",
    "ReceiptRegistryError",
    "ReceiptState",
    "ReceiptLedger",
    "ReceiptTable",
    "ReceiptIndexRegistry",
    "RevocableReceiptRegistry",
    "ReceiptDedupRegistry",
]

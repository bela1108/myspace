"""Queryable, JSON-persisted store for action receipts.

The publishing system talks to this store through the query API or the
python -m notify_receipt query CLI instead of reading article bodies.
Receipts are keyed by (article_id, stage); every link action inside a
receipt is also queryable by its stable action id and decision source.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from notify_receipt.model import ActionReceipt, LinkAction


class ReceiptStore:
    """In-memory receipt collection with JSON snapshot support."""

    def __init__(self) -> None:
        self._receipts: dict[tuple[str, str], ActionReceipt] = {}

    def add(self, receipt: ActionReceipt) -> None:
        """Store (or replace) the receipt for (article_id, stage)."""
        self._receipts[(receipt.article_id, receipt.stage)] = receipt

    def get(
        self, article_id: str, stage: str | None = None
    ) -> ActionReceipt | list[ActionReceipt]:
        """Get one stage receipt or all stage receipts for an article."""
        if stage is not None:
            return self._receipts[(article_id, stage)]
        return [
            receipt
            for (aid, _stage), receipt in sorted(self._receipts.items())
            if aid == article_id
        ]

    def all_receipts(self) -> list[ActionReceipt]:
        return list(self._receipts.values())

    def query(
        self,
        *,
        article_id: str | None = None,
        stage: str | None = None,
        action_id: str | None = None,
        kind: str | None = None,
        route: str | None = None,
        decision: str | None = None,
        reject_source: str | None = None,
        host: str | None = None,
        rendered_as_link: bool | None = None,
    ) -> list[LinkAction]:
        """Return link actions matching every supplied filter.

        Filters are combined with AND.  Results are ordered by article,
        stage and action order so callers get a stable audit sequence.
        """
        hits: list[LinkAction] = []
        for receipt in sorted(
            self._receipts.values(), key=lambda item: (item.article_id, item.stage)
        ):
            if article_id is not None and receipt.article_id != article_id:
                continue
            if stage is not None and receipt.stage != stage:
                continue
            for action in sorted(receipt.actions, key=lambda item: item.order):
                if action_id is not None and action.action_id != action_id:
                    continue
                if kind is not None and action.kind != kind:
                    continue
                if route is not None and action.route != route:
                    continue
                if decision is not None and action.decision != decision:
                    continue
                if reject_source is not None and action.reject_source != reject_source:
                    continue
                if host is not None and action.host != host:
                    continue
                if (
                    rendered_as_link is not None
                    and action.rendered_as_link != rendered_as_link
                ):
                    continue
                hits.append(action)
        return hits

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipts": [receipt.to_dict() for receipt in self._receipts.values()],
        }

    def save_json(self, path: str | Path) -> Path:
        """Write the whole store as UTF-8 JSON (the publishing-system feed)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return target

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ReceiptStore:
        store = cls()
        for receipt_data in data.get("receipts", []):
            store.add(ActionReceipt.from_dict(receipt_data))
        return store

    @classmethod
    def load_json(cls, path: str | Path) -> ReceiptStore:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

"""
Visibility scopes for table views.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Optional

__all__ = (
    'AccessScope',
    'ScopeDecision',
    'UpsertReport',
    'PUBLIC_SCOPE',
    'ADMIN_SCOPE',
)


@dataclass(frozen=True, eq=False)
class AccessScope:
    """
    A named visibility scope used by a table view.
    """

    name: str
    predicate: Optional[Callable[[Mapping], bool]] = None
    include_private: bool = False
    visible_field: str = 'visibility'
    private_value: str = 'private'

    def is_visible(self, document: Mapping) -> bool:
        if self.include_private:
            return True

        if self.predicate is not None:
            return self.predicate(document)

        return document.get(self.visible_field) != self.private_value


PUBLIC_SCOPE = AccessScope(name='public')
ADMIN_SCOPE = AccessScope(name='admin', include_private=True)


@dataclass(frozen=True)
class ScopeDecision:
    doc_id: int
    visible: bool
    reason: str
    document: Mapping


@dataclass(frozen=True)
class UpsertReport:
    action: str
    doc_ids: list[int]
    reasons: list[ScopeDecision] = field(default_factory=list)
    explanation: Optional[str] = None

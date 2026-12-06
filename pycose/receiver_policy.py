from typing import Iterable, List, Mapping, Optional, Set, Tuple, TYPE_CHECKING

from pycose import headers
from pycose.exceptions import ReceiverResponsibilityError

if TYPE_CHECKING:  # pragma: no cover
    from pycose.messages.recipient import CoseRecipient


class ReceiverManifest:
    def __init__(self, assignments: Mapping[bytes, str], required_units: Optional[Iterable[str]] = None):
        self._assignments = dict(assignments)
        self._required_units = set(required_units) if required_units is not None else set(self._assignments.values())

    @property
    def required_units(self) -> Set[str]:
        return set(self._required_units)

    def unit_for(self, identity: bytes) -> Optional[str]:
        return self._assignments.get(identity)

    def authorize(
        self, recipients: Iterable['CoseRecipient']
    ) -> Tuple[Set[bytes], Set[str], List[Tuple[bytes, str]]]:
        identities: Set[bytes] = set()
        units: Set[str] = set()
        unknown: List[Tuple[bytes, str]] = []

        for recipient in self._flatten(recipients):
            identity = recipient.get_attr(headers.KID)
            if identity is None:
                unknown.append((b'', 'recipient without KID'))
                continue

            identities.add(identity)
            unit = self.unit_for(identity)
            if unit is None:
                unknown.append((identity, 'identity not in deployment manifest'))
            else:
                units.add(unit)

        missing_units = self._required_units.difference(units)
        if missing_units or unknown:
            raise ReceiverResponsibilityError(
                self._message(identities, units, missing_units, unknown))

        return identities, units, unknown

    @staticmethod
    def _flatten(recipients: Iterable['CoseRecipient']) -> Iterable['CoseRecipient']:
        for recipient in recipients:
            yield recipient
            for nested in ReceiverManifest._flatten(recipient.recipients):
                yield nested

    @staticmethod
    def _message(identities: Set[bytes], units: Set[str], missing_units: Set[str],
                 unknown: List[Tuple[bytes, str]]) -> str:
        details = []
        if missing_units:
            details.append(f"missing duty units: {sorted(missing_units)}")
        if unknown:
            details.append(f"unknown recipients: {unknown}")
        details.append(f"unique identities: {sorted(identities)}")
        details.append(f"authorized units: {sorted(units)}")
        return "; ".join(details)

from __future__ import annotations

import itertools
import subprocess
from typing import TYPE_CHECKING

from defusedxml import ElementTree as ET

from dissect.eventlog.utils import KeyValueCollection, ValueOrigin

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path
    from typing import Any
    from xml.etree.ElementTree import Element

CHAR_TRANSLATION = {num: 48 + num for num in range(10)}


class WevtutilWrapper:
    path = None
    count = 0
    origin = ValueOrigin.EXPORTER

    def __init__(self, path: str | Path, *, compare: Iterable[Any] | None = None):
        self.path = path
        self._comparison_source = compare

    def __iter__(self) -> Iterator[Any]:
        if self._comparison_source is not None:
            yield from self.iter_comparison(self._comparison_source)
            return

        yield from self._iter_records()

    def _iter_records(self) -> Iterator[KeyValueCollection]:
        p = subprocess.Popen(
            ["wevtutil", "qe", "/lf:true", self.path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        p.stdin.close()

        buffer = ""

        for line in p.stdout:
            buffer += line

            if "</Event>" not in buffer:
                continue

            buffer = buffer.replace(" xmlns='http://schemas.microsoft.com/win/2004/08/events/event'", "")
            buffer = buffer.translate(CHAR_TRANSLATION)
            for character in [0xB, 0xC, 0xE, 0xF]:
                buffer = buffer.replace(chr(character), str(character))

            buffer = buffer.decode("windows-1252").encode("utf-8")

            try:
                element: Element = ET.fromstring(buffer)
            except ET.ParseError:
                buffer = ""
                continue

            result = KeyValueCollection()
            result.origin = ValueOrigin.EXPORTER
            result.metadata["exporter"] = "wevtutil"
            result.metadata["declared_rewrites"] = (
                "xml_entity_decode",
                "char_translation",
                "windows_1252_to_utf8",
            )
            self.fullmap(element, [], result)

            yield result
            self.count += 1

            buffer = ""

    def iter_events(self, *, compare: Iterable[Any] | None = None) -> Iterator[Any]:
        """Iterate exported events, optionally yielding identity-aligned comparison results."""
        from dissect.eventlog.compare import EventView, compare_event_sets

        views = (EventView.from_record(record) for record in self._iter_records())
        if compare is None:
            yield from views
        else:
            yield from compare_event_sets(views, compare).comparisons

    def iter_comparison(self, other: Iterable[Any] | Any) -> Iterator[Any]:
        """Iterate comparison results for this export against another event source."""
        yield from self.iter_events(compare=other)

    def compare(self, other: Iterable[Any] | Any) -> Any:
        """Compare this export against another event source by verifiable identity."""
        from dissect.eventlog.compare import compare_event_sets

        return compare_event_sets(self.iter_events(), other)

    def fullmap(
        self, element: Element, path: list[Element], value_collection: KeyValueCollection
    ) -> KeyValueCollection:
        for e in element.iter():
            if e is element:
                continue
            self.fullmap(e, [*path, element], value_collection)

        if element.text:
            if element.tag == "Data" and "Name" in element.attrib:
                value_collection.add(element.attrib["Name"], element.text, ValueOrigin.EXPORTER)
            else:
                pathstr = "_".join(itertools.chain((elem.tag for elem in path[2:]), [element.tag]))

                value_collection.add(pathstr, element.text, ValueOrigin.EXPORTER)

        for key, value in element.attrib.items():
            if element.tag == "Data" and key == "Name":
                continue

            pathstr = "_".join(itertools.chain((elem.tag for elem in path[2:]), [element.tag, key]))
            value_collection.add(pathstr, value, ValueOrigin.EXPORTER)

        return value_collection

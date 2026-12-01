"""Offline service facade: load dual-point pcaps + mapping events, analyze."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, Sequence, Tuple

from .correlator import analyze_report
from .mappings import load_mapping_events
from .models import AnalysisReport, MappingEvent, WindowPolicy
from .pcap_io import read_pcap

__all__ = ["analyze", "analyze_files"]


def analyze(
    point_packets: Dict[str, list],
    mapping_events: Sequence[MappingEvent],
    policy: WindowPolicy | None = None,
    **kwargs,
) -> AnalysisReport:
    """Run the evidence merger over in-memory ``{point_id: [PointPacket]}``."""
    return analyze_report(
        point_packets,
        mapping_events,
        policy=policy,
        **kwargs,
    )


def analyze_files(
    point_paths: Sequence[Tuple[str, str | Path]],
    mappings_path: str | Path,
    policy: WindowPolicy | None = None,
    **kwargs,
) -> AnalysisReport:
    """Load pcaps for ``[(point_id, pcap_path), ...]`` and mapping JSONL."""
    point_packets: Dict[str, list] = {}
    source_paths: Dict[str, str] = {}
    for point_id, path in point_paths:
        path = Path(path)
        point_packets[point_id] = read_pcap(path, point_id)
        source_paths[point_id] = str(path)
    events = load_mapping_events(mappings_path)
    return analyze_report(
        point_packets,
        events,
        policy=policy,
        source_paths=source_paths,
        **kwargs,
    )

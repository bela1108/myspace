"""Local compliance evidence summarization over pcap captures.

Compares uplink/downlink activity observed inside registered time windows.
Each capture point declares which directions it is responsible for; a point
that only handles downlink can never testify about uplink.  All byte counts
are *provable lower bounds* (summed captured lengths), and every zero value
carries a typed explanation so that a gap in coverage is never misread as
bidirectional silence.
"""

from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass, field
from enum import Enum
from ipaddress import ip_address, ip_network

import dpkt

UPLINK = "uplink"
DOWNLINK = "downlink"
DIRECTIONS = (UPLINK, DOWNLINK)


class ZeroKind(Enum):
    """Typed explanation attached to a zero byte count."""

    NOT_RESPONSIBLE = "not_responsible"
    NO_COVERAGE = "no_coverage"
    PARTIAL_COVERAGE = "partial_coverage"
    OBSERVED_SILENCE = "observed_silence"


ZERO_DESCRIPTIONS = {
    ZeroKind.NOT_RESPONSIBLE: "采集点不承担该方向职责，零值无证据意义",
    ZeroKind.NO_COVERAGE: "窗口内无任何采集覆盖，零值不可解释为静默",
    ZeroKind.PARTIAL_COVERAGE: "已覆盖段内未观察到该方向流量；覆盖缺口时段状态未知",
    ZeroKind.OBSERVED_SILENCE: "窗口全程覆盖且未观察到该方向流量，可证静默",
}


class WindowVerdict(Enum):
    ACTIVITY_OBSERVED = "activity_observed"
    BIDIRECTIONAL_SILENCE_PROVEN = "bidirectional_silence_proven"
    SILENCE_NOT_PROVABLE = "silence_not_provable"


@dataclass(frozen=True)
class Window:
    name: str
    start: float
    end: float

    @property
    def duration(self):
        return self.end - self.start


@dataclass(frozen=True)
class CapturePoint:
    name: str
    pcap: str
    responsibilities: frozenset


@dataclass
class DirectionReport:
    """Evidence for one (capture point, window, direction) triple."""

    point: str
    window: str
    direction: str
    responsible: bool
    bytes_lower_bound: int = 0
    packets: int = 0
    coverage_ratio: float = 0.0
    covered_segments: list = field(default_factory=list)
    zero_kind: ZeroKind | None = None

    def to_dict(self):
        return {
            "point": self.point,
            "window": self.window,
            "direction": self.direction,
            "responsible": self.responsible,
            "bytes_lower_bound": self.bytes_lower_bound if self.responsible else None,
            "packets": self.packets if self.responsible else None,
            "coverage_ratio": round(self.coverage_ratio, 4) if self.responsible else None,
            "covered_segments": (
                [[round(s, 6), round(e, 6)] for s, e in self.covered_segments]
                if self.responsible
                else None
            ),
            "zero_kind": self.zero_kind.value if self.zero_kind else None,
            "zero_meaning": (
                ZERO_DESCRIPTIONS.get(self.zero_kind) if self.zero_kind else None
            ),
        }


def classify_direction(src_text, dst_text, subscriber_nets):
    """Return UPLINK/DOWNLINK, or None for non-subscriber traffic.

    Packets that do not involve a subscriber address (e.g. probe heartbeats)
    still prove the capture was alive but contribute no directional bytes.
    """
    src = ip_address(src_text)
    dst = ip_address(dst_text)
    src_sub = any(src in net for net in subscriber_nets)
    dst_sub = any(dst in net for net in subscriber_nets)
    if src_sub and not dst_sub:
        return UPLINK
    if dst_sub and not src_sub:
        return DOWNLINK
    return None


def _ip_text(ip):
    if isinstance(ip, dpkt.ip.IP):
        return socket.inet_ntoa(ip.src), socket.inet_ntoa(ip.dst)
    return str(ip_address(ip.src)), str(ip_address(ip.dst))


def read_capture(path, subscriber_nets):
    """Read a pcap once; return (all_timestamps, {direction: [(ts, size)]}).

    The lower bound uses captured lengths, which never exceed wire lengths,
    so the summed value is always provable from the local evidence file.
    """
    all_ts = []
    directional = {UPLINK: [], DOWNLINK: []}
    with open(path, "rb") as fh:
        try:
            reader = dpkt.pcap.Reader(fh)
        except ValueError:
            fh.seek(0)
            reader = dpkt.pcapng.Reader(fh)
        for ts, buf in reader:
            all_ts.append(ts)
            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
                continue
            ip = eth.data
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                continue
            src_text, dst_text = _ip_text(ip)
            direction = classify_direction(src_text, dst_text, subscriber_nets)
            if direction is not None:
                directional[direction].append((ts, len(buf)))
    all_ts.sort()
    return all_ts, directional


def coverage_segments(timestamps, gap_tolerance):
    """Collapse sorted timestamps into covered [start, end] segments.

    A new segment starts whenever the inter-packet gap exceeds the
    tolerance; anything inside a gap is *not* covered by local evidence.
    """
    segments = []
    for ts in timestamps:
        if segments and ts - segments[-1][1] <= gap_tolerance:
            segments[-1][1] = ts
        else:
            segments.append([ts, ts])
    return [(s, e) for s, e in segments]


def clip_to_window(segments, window):
    clipped = []
    for start, end in segments:
        if start < window.end and end >= window.start:
            clipped.append((max(start, window.start), min(end, window.end)))
    return clipped


def covered_duration(segments):
    return sum(end - start for start, end in segments)


def summarize_direction(all_ts, directional, point, window, direction,
                        gap_tolerance, full_ratio):
    """Build the DirectionReport for one responsible direction."""
    segments = clip_to_window(coverage_segments(all_ts, gap_tolerance), window)
    ratio = covered_duration(segments) / window.duration if window.duration > 0 else 0.0
    byte_count = sum(
        size
        for ts, size in directional[direction]
        if window.start <= ts < window.end
    )
    packet_count = sum(
        1 for ts, _ in directional[direction] if window.start <= ts < window.end
    )
    report = DirectionReport(
        point=point.name,
        window=window.name,
        direction=direction,
        responsible=True,
        bytes_lower_bound=byte_count,
        packets=packet_count,
        coverage_ratio=ratio,
        covered_segments=segments,
    )
    if byte_count == 0:
        if not segments:
            report.zero_kind = ZeroKind.NO_COVERAGE
        elif ratio >= full_ratio:
            report.zero_kind = ZeroKind.OBSERVED_SILENCE
        else:
            report.zero_kind = ZeroKind.PARTIAL_COVERAGE
    return report


def summarize_point(point, windows, subscriber_nets, gap_tolerance, full_ratio):
    """Summarize one capture point across every registered window."""
    all_ts, directional = read_capture(point.pcap, subscriber_nets)
    reports = []
    for window in windows:
        for direction in DIRECTIONS:
            if direction not in point.responsibilities:
                reports.append(
                    DirectionReport(
                        point=point.name,
                        window=window.name,
                        direction=direction,
                        responsible=False,
                        zero_kind=ZeroKind.NOT_RESPONSIBLE,
                    )
                )
            else:
                reports.append(
                    summarize_direction(
                        all_ts,
                        directional,
                        point,
                        window,
                        direction,
                        gap_tolerance,
                        full_ratio,
                    )
                )
    return reports


def window_verdict(window, reports):
    """Combine per-point reports into one verdict for a registered window.

    Bidirectional silence is only provable when *both* directions are
    covered end-to-end by responsible points and neither saw a byte.  A
    window whose coverage only spans a single direction, or whose coverage
    has gaps, can never be reported as bidirectional silence.
    """
    direction_state = {}
    for direction in DIRECTIONS:
        responsible = [r for r in reports if r.direction == direction and r.responsible]
        if not responsible:
            direction_state[direction] = ("unmonitored", 0, 0.0)
            continue
        active = any(r.bytes_lower_bound > 0 for r in responsible)
        best_bound = max(r.bytes_lower_bound for r in responsible)
        best_ratio = max(r.coverage_ratio for r in responsible)
        if active:
            direction_state[direction] = ("active", best_bound, best_ratio)
        elif any(r.zero_kind == ZeroKind.OBSERVED_SILENCE for r in responsible):
            direction_state[direction] = ("silent_proven", 0, best_ratio)
        else:
            direction_state[direction] = ("silent_unproven", 0, best_ratio)

    states = {d: s for d, (s, _, _) in direction_state.items()}
    if "active" in states.values():
        verdict = WindowVerdict.ACTIVITY_OBSERVED
    elif all(s == "silent_proven" for s in states.values()):
        verdict = WindowVerdict.BIDIRECTIONAL_SILENCE_PROVEN
    else:
        verdict = WindowVerdict.SILENCE_NOT_PROVABLE

    reasons = []
    for direction, (state, bound, ratio) in direction_state.items():
        if state == "unmonitored":
            reasons.append(direction + ": 无负责采集点")
        elif state == "silent_unproven":
            reasons.append(direction + ": 覆盖率 {:.1%}，缺口时段不可证静默".format(ratio))
    return {
        "window": window.name,
        "start": window.start,
        "end": window.end,
        "verdict": verdict.value,
        "directions": {
            d: {
                "state": s,
                "bytes_lower_bound": b,
                "best_coverage_ratio": round(r, 4),
            }
            for d, (s, b, r) in direction_state.items()
        },
        "reasons": reasons,
    }


def load_config(path):
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    base_dir = os.path.dirname(os.path.abspath(path))
    subscriber_nets = [ip_network(net) for net in raw["subscriber_nets"]]
    points = [
        CapturePoint(
            name=p["name"],
            pcap=(
                p["pcap"]
                if os.path.isabs(p["pcap"])
                else os.path.join(base_dir, p["pcap"])
            ),
            responsibilities=frozenset(p["responsibilities"]),
        )
        for p in raw["capture_points"]
    ]
    windows = [
        Window(name=w["name"], start=w["start"], end=w["end"])
        for w in raw["windows"]
    ]
    return (
        subscriber_nets,
        points,
        windows,
        float(raw.get("gap_tolerance_sec", 2.5)),
        float(raw.get("full_coverage_ratio", 0.99)),
    )


def run(config_path):
    subscriber_nets, points, windows, gap_tolerance, full_ratio = load_config(
        config_path
    )
    all_reports = []
    for point in points:
        all_reports.extend(
            summarize_point(point, windows, subscriber_nets, gap_tolerance, full_ratio)
        )
    verdicts = [
        window_verdict(window, [r for r in all_reports if r.window == window.name])
        for window in windows
    ]
    return {
        "direction_reports": [r.to_dict() for r in all_reports],
        "window_verdicts": verdicts,
    }

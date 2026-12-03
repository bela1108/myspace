'''Convenience alias module for recovering records from truncated arrays.

This is an alternative import path for the offline evidence implementation
in ijson.evidence.
'''

from ijson.evidence import (  # noqa: F401
    TailReason,
    EvidenceRecord,
    TailMarker,
    EvidenceReport,
    EvidenceFrame,
    EvidenceTail,
    EvidenceFramer,
    evidence_stream,
    evidence_parse,
    evidence_records,
    evidence_stream_async,
    evidence_frames,
    salvage,
    salvage_array,
    salvage_records,
    evidence_report,
    read_evidence,
    recover,
    recover_array,
    rescue,
    rescue_array,
    offline_evidence,
    collect_evidence,
)

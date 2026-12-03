'''Alternative import path for the ijson offline evidence path.

The implementation lives in ijson.evidence; this module exposes the same
API under the offline/evidence vocabulary.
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
    salvage_evidence,
    evidence_recover,
    recover_records,
    evidence_path,
    parse_evidence,
    evidence_event_stream,
    evidence_items,
)

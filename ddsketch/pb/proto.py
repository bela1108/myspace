from ddsketch.ddsketch import BaseDDSketch
from ..mapping import (
    CubicallyInterpolatedMapping,
    LinearlyInterpolatedMapping,
    LogarithmicMapping,
)
from ..store import DenseStore
from ..summary import SummaryEvidence
from ..summary import SummaryStatus

import google.protobuf


pb_version = tuple(map(int, google.protobuf.__version__.split(".")[0:2]))

if pb_version >= (3, 19, 0):
    import ddsketch.pb.ddsketch_pb2 as pb
else:
    import ddsketch.pb.ddsketch_pre319_pb2 as pb


class KeyMappingProto:
    @classmethod
    def _proto_interpolation(cls, mapping):
        if type(mapping) is LogarithmicMapping:
            return pb.IndexMapping.NONE
        if type(mapping) is LinearlyInterpolatedMapping:
            return pb.IndexMapping.LINEAR
        if type(mapping) is CubicallyInterpolatedMapping:
            return pb.IndexMapping.CUBIC

    @classmethod
    def to_proto(cls, mapping):
        """serialize to protobuf"""
        return pb.IndexMapping(
            gamma=mapping.gamma,
            indexOffset=mapping._offset,
            interpolation=cls._proto_interpolation(mapping),
        )

    @classmethod
    def from_proto(cls, proto):
        """deserialize from protobuf"""
        if proto.interpolation == pb.IndexMapping.NONE:
            return LogarithmicMapping.from_gamma_offset(proto.gamma, proto.indexOffset)
        elif proto.interpolation == pb.IndexMapping.LINEAR:
            return LinearlyInterpolatedMapping.from_gamma_offset(
                proto.gamma, proto.indexOffset
            )
        elif proto.interpolation == pb.IndexMapping.CUBIC:
            return CubicallyInterpolatedMapping.from_gamma_offset(
                proto.gamma, proto.indexOffset
            )
        else:
            raise ValueError("Unrecognized interpolation %r" % proto.interpolation)


class StoreProto:
    """Currently only supports DenseStore"""

    @classmethod
    def to_proto(cls, store):
        """serialize to protobuf"""
        return pb.Store(
            contiguousBinCounts=store.bins, contiguousBinIndexOffset=store.offset
        )

    @classmethod
    def from_proto(cls, proto):
        """deserialize from protobuf"""
        store = DenseStore()
        index = proto.contiguousBinIndexOffset
        store.offset = index
        for count in proto.contiguousBinCounts:
            store.add(index, count)
            index += 1
        return store


class DDSketchProto:
    _STATUS_TO_PROTO = {
        SummaryStatus.COMPLETE: "COMPLETE",
        SummaryStatus.PARTIAL: "PARTIAL",
        SummaryStatus.MISSING: "MISSING",
        SummaryStatus.UNKNOWN: "UNKNOWN",
    }

    _PROTO_TO_STATUS = {
        pb.SummaryEvidence.Status.COMPLETE: SummaryStatus.COMPLETE,
        pb.SummaryEvidence.Status.PARTIAL: SummaryStatus.PARTIAL,
        pb.SummaryEvidence.Status.MISSING: SummaryStatus.MISSING,
        pb.SummaryEvidence.Status.UNKNOWN: SummaryStatus.UNKNOWN,
    }

    @classmethod
    def _evidence_to_proto(cls, evidence, verified_count):
        status_name = cls._STATUS_TO_PROTO.get(evidence.status, "UNKNOWN")
        return pb.SummaryEvidence(
            status=getattr(pb.SummaryEvidence.Status, status_name),
            count_verified=evidence.count_available,
            sum_verified=evidence.sum_available,
            mean_verified=evidence.mean_available
            and evidence.status == SummaryStatus.COMPLETE,
            min_verified=evidence.min_available,
            max_verified=evidence.max_available,
            verified_count=float(verified_count),
        )

    @classmethod
    def _evidence_from_proto(cls, summary_proto, sketch):
        if not summary_proto.HasField("evidence"):
            return SummaryEvidence.complete(summary_proto.count)

        evidence_proto = summary_proto.evidence
        status = cls._PROTO_TO_STATUS.get(evidence_proto.status, SummaryStatus.UNKNOWN)
        return SummaryEvidence(
            status=status,
            count_available=evidence_proto.count_verified,
            sum_available=evidence_proto.sum_verified,
            mean_available=evidence_proto.mean_verified,
            min_available=evidence_proto.min_verified,
            max_available=evidence_proto.max_verified,
            verified_count=evidence_proto.verified_count,
            source="protobuf-archive-summary",
        )

    @classmethod
    def to_proto(self, ddsketch):
        """serialize to protobuf"""
        evidence = ddsketch._summary_evidence
        summary_proto = pb.Summary(
            count=float(ddsketch.count),
            evidence=self._evidence_to_proto(evidence, ddsketch._verified_count),
        )
        if evidence.sum_available:
            summary_proto.sum = float(ddsketch._sum)
        if evidence.min_available:
            summary_proto.min = float(ddsketch._min)
        if evidence.max_available:
            summary_proto.max = float(ddsketch._max)

        return pb.DDSketch(
            mapping=KeyMappingProto.to_proto(ddsketch._mapping),
            positiveValues=StoreProto.to_proto(ddsketch._store),
            negativeValues=StoreProto.to_proto(ddsketch._negative_store),
            zeroCount=ddsketch._zero_count,
            summary=summary_proto,
        )

    @classmethod
    def from_proto(cls, proto):
        """deserialize from protobuf"""
        mapping = KeyMappingProto.from_proto(proto.mapping)
        negative_store = StoreProto.from_proto(proto.negativeValues)
        store = StoreProto.from_proto(proto.positiveValues)
        zero_count = proto.zeroCount
        sketch = BaseDDSketch(
            mapping=mapping,
            store=store,
            negative_store=negative_store,
            zero_count=zero_count,
        )

        if proto.HasField("summary"):
            summary_proto = proto.summary
            evidence = cls._evidence_from_proto(summary_proto, sketch)
            sketch._summary_evidence = evidence

            verified_count = evidence.verified_count
            if verified_count == 0.0 and evidence.status == SummaryStatus.COMPLETE:
                verified_count = float(summary_proto.count)
            sketch._verified_count = float(verified_count)

            if evidence.count_available:
                sketch._count = float(summary_proto.count)
            if evidence.sum_available:
                sketch._sum = float(summary_proto.sum)
            if evidence.min_available:
                sketch._min = float(summary_proto.min)
            if evidence.max_available:
                sketch._max = float(summary_proto.max)
        else:
            sketch._summary_evidence = SummaryEvidence.legacy_quantile_only(
                sketch.count
            )
            sketch._verified_count = 0.0

        return sketch

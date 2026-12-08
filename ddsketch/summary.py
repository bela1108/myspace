"""Evidence-aware summary metadata for archived DDSketches.

Quantile bins are an independent approximation of the distribution.  The exact
summary statistics (count, sum, mean, minimum and maximum) are separately
maintained evidence and must not be reconstructed by silently treating missing
summary state as zero.
"""


class SummaryStatus(object):
    COMPLETE = "complete"
    PARTIAL = "partial"
    MISSING = "missing"
    UNKNOWN = "unknown"


class SummaryEvidence(object):
    """Provenance and availability of the non-quantile summary fields."""

    def __init__(
        self,
        status=SummaryStatus.COMPLETE,
        count_available=True,
        sum_available=True,
        mean_available=True,
        min_available=True,
        max_available=True,
        verified_count=0.0,
        source="runtime",
    ):
        self.status = status
        self.count_available = bool(count_available)
        self.sum_available = bool(sum_available)
        self.mean_available = bool(mean_available)
        self.min_available = bool(min_available)
        self.max_available = bool(max_available)
        self.verified_count = float(verified_count)
        self.source = source

    @classmethod
    def complete(cls, count=0.0):
        count = float(count)
        has_observations = count > 0.0
        return cls(
            status=SummaryStatus.COMPLETE,
            count_available=True,
            sum_available=True,
            mean_available=has_observations,
            min_available=has_observations,
            max_available=has_observations,
            verified_count=count,
            source="runtime",
        )

    @classmethod
    def legacy_quantile_only(cls, count=0.0):
        return cls(
            status=SummaryStatus.MISSING,
            count_available=True,
            sum_available=False,
            mean_available=False,
            min_available=False,
            max_available=False,
            verified_count=0.0,
            source="legacy-quantile-snapshot",
        )

    def copy(self):
        return SummaryEvidence(
            status=self.status,
            count_available=self.count_available,
            sum_available=self.sum_available,
            mean_available=self.mean_available,
            min_available=self.min_available,
            max_available=self.max_available,
            verified_count=self.verified_count,
            source=self.source,
        )

    @property
    def missing_fields(self):
        missing = []
        if not self.count_available:
            missing.append("count")
        if not self.sum_available:
            missing.append("sum")
        if not self.mean_available:
            missing.append("mean")
        if not self.min_available:
            missing.append("min")
        if not self.max_available:
            missing.append("max")
        return tuple(missing)

    def as_dict(self):
        return {
            "status": self.status,
            "count_available": self.count_available,
            "sum_available": self.sum_available,
            "mean_available": self.mean_available,
            "min_available": self.min_available,
            "max_available": self.max_available,
            "missing_fields": list(self.missing_fields),
            "verified_count": self.verified_count,
            "source": self.source,
        }


class SummaryReport(dict):
    """Mapping and attribute view of a sketch's summary evidence."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


def build_summary_report(sketch):
    evidence = sketch._summary_evidence
    count = float(sketch.count)
    verified_count = float(sketch._verified_count)
    complete = evidence.status == SummaryStatus.COMPLETE and verified_count >= count
    coverage = 1.0 if count == 0.0 else min(1.0, verified_count / count)
    has_observations = count > 0.0
    missing_fields = evidence.missing_fields if has_observations else ()

    full_total = sketch._sum if complete and evidence.sum_available else None
    full_mean = (
        sketch._sum / count if full_total is not None and has_observations else None
    )
    full_minimum = (
        sketch._min
        if complete and evidence.min_available and has_observations
        else None
    )
    full_maximum = (
        sketch._max
        if complete and evidence.max_available and has_observations
        else None
    )

    verified_total = (
        sketch._sum if evidence.sum_available and verified_count > 0.0 else None
    )
    verified_mean = (
        sketch._sum / verified_count
        if verified_total is not None and verified_count > 0.0
        else None
    )
    verified_minimum = (
        sketch._min if evidence.min_available and verified_count > 0.0 else None
    )
    verified_maximum = (
        sketch._max if evidence.max_available and verified_count > 0.0 else None
    )

    return SummaryReport(
        status=evidence.status,
        complete=complete,
        count=count,
        total=full_total,
        mean=full_mean,
        min=full_minimum,
        max=full_maximum,
        minimum=full_minimum,
        maximum=full_maximum,
        evidence_count=verified_count,
        coverage=coverage,
        verified_total=verified_total,
        verified_mean=verified_mean,
        verified_min=verified_minimum,
        verified_max=verified_maximum,
        missing_fields=list(missing_fields),
        source=evidence.source,
    )

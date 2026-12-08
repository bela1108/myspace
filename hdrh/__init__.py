__all__ = [
    'BENCHMARK_OBSERVATION_COUNT',
    'BENCHMARK_OVERFLOW_COUNT',
    'BENCHMARK_SEED',
    'CoverageBin',
    'CoverageHistogram',
    'QuantileVerdict',
    'build_coverage_histogram',
    'iter_benchmark_latencies',
    'merge_coverage_histograms',
]


def __getattr__(name):
    if name in __all__:
        from hdrh import coverage

        return getattr(coverage, name)
    raise AttributeError('module %r has no attribute %r' % (__name__, name))

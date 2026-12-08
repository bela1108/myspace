from collections import defaultdict
from functools import lru_cache
import glob
import hashlib
import json
import math
import os
import warnings

from .metrics import Gauge
from .metrics_core import Metric
from .mmap_dict import MmapedDict
from .samples import Sample
from .utils import floatToGoString

try:  # Python3
    FileNotFoundError
except NameError:  # Python >= 2.5
    FileNotFoundError = IOError


class _ExactSum:
    """Incrementally sum floats without losing small contributions.

    The partial sums are the same representation used by ``math.fsum``.  Their
    number is bounded by the range of floating point exponents, not by the
    number of values added, so repeated observations do not grow resident
    state.
    """

    __slots__ = ('_partials', '_nan', '_posinf', '_neginf')

    def __init__(self):
        self._partials = []
        self._nan = False
        self._posinf = False
        self._neginf = False

    def add(self, value):
        value = float(value)
        if math.isnan(value):
            self._nan = True
            return
        if math.isinf(value):
            if value > 0:
                self._posinf = True
            else:
                self._neginf = True
            return
        if value == 0.0:
            return

        partials = self._partials
        i = 0
        for partial in partials:
            if abs(value) < abs(partial):
                value, partial = partial, value
            high = value + partial
            if math.isinf(high):
                partials.clear()
                if high > 0:
                    self._posinf = True
                else:
                    self._neginf = True
                return
            low = partial - (high - value)
            if low:
                partials[i] = low
                i += 1
            value = high
        del partials[i:]
        if value:
            partials.append(value)

    def value(self):
        if self._nan or (self._posinf and self._neginf):
            return float('nan')
        if self._posinf:
            return float('inf')
        if self._neginf:
            return float('-inf')
        return sum(self._partials, 0.0)


def _total(value):
    return value.value() if isinstance(value, _ExactSum) else value


def _file_key(filename):
    """Return the logical process snapshot identity encoded in a db name."""
    parts = os.path.basename(filename).split('_')
    if not parts or not parts[0] or not filename.endswith('.db'):
        return None
    typ = parts[0]
    if typ == 'gauge':
        if len(parts) < 3 or not parts[1]:
            return None
        return typ, parts[1], parts[2].split('.', 1)[0]
    if len(parts) < 2:
        return None
    return typ, '', parts[1].split('.', 1)[0]


def _unique_files(files):
    """Collapse repeated snapshots and order files deterministically.

    A db filename identifies a process, its metric type and gauge mode.  Within
    that identity, byte-for-byte identical files are replayed copies of one
    snapshot.  Keeping one of them avoids double counting, while files with new
    content are retained as separate observations.
    """
    groups = defaultdict(list)
    for filename in files:
        key = _file_key(filename)
        if key is None:
            key = ('path', os.path.abspath(filename))
        groups[key].append(filename)

    chosen = []
    for candidates in groups.values():
        if len(candidates) == 1:
            chosen.append(candidates[0])
            continue
        by_path = {}
        for filename in candidates:
            try:
                stat = os.stat(filename)
            except OSError:
                freshness = (-1, -1)
            else:
                freshness = (stat.st_mtime_ns, stat.st_size)
            current = by_path.get(filename)
            if current is None or freshness > current:
                by_path[filename] = freshness
        by_content = {}
        for filename, freshness in by_path.items():
            try:
                with open(filename, 'rb') as infp:
                    hasher = hashlib.blake2b()
                    while True:
                        chunk = infp.read(1 << 16)
                        if not chunk:
                            break
                        hasher.update(chunk)
                    digest = hasher.digest()
            except OSError:
                digest = ('missing', os.path.abspath(filename))
            candidate = (freshness, filename)
            current = by_content.get(digest)
            if current is None or candidate > current:
                by_content[digest] = candidate
        chosen.extend(candidate[1] for candidate in by_content.values())
    return sorted(chosen)


class MultiProcessCollector:
    """Collector for files for multi-process mode."""

    def __init__(self, registry, path=None):
        if path is None:
            # This deprecation warning can go away in a few releases when removing the compatibility
            if 'prometheus_multiproc_dir' in os.environ and 'PROMETHEUS_MULTIPROC_DIR' not in os.environ:
                os.environ['PROMETHEUS_MULTIPROC_DIR'] = os.environ['prometheus_multiproc_dir']
                warnings.warn("prometheus_multiproc_dir variable has been deprecated in favor of the upper case naming PROMETHEUS_MULTIPROC_DIR", DeprecationWarning)
            path = os.environ.get('PROMETHEUS_MULTIPROC_DIR')
        if not path or not os.path.isdir(path):
            raise ValueError('env PROMETHEUS_MULTIPROC_DIR is not set or not a directory')
        self._path = path
        if registry:
            registry.register(self)

    @staticmethod
    def merge(files, accumulate=True):
        """Merge metrics from given mmap files.

        By default, histograms are accumulated, as per prometheus wire format.
        But if writing the merged data back to mmap files, use
        accumulate=False to avoid compound accumulation.
        """
        metrics = MultiProcessCollector._read_metrics(_unique_files(files))
        return MultiProcessCollector._accumulate_metrics(metrics, accumulate)

    @staticmethod
    @lru_cache(maxsize=32)
    def _parse_key(key):
        metric_name, name, labels, help_text = json.loads(key)
        labels_key = tuple(sorted(labels.items()))
        return metric_name, name, labels_key, help_text

    @staticmethod
    def _read_metrics(files):
        metrics = {}
        parse_key = MultiProcessCollector._parse_key

        for f in files:
            parts = os.path.basename(f).split('_')
            typ = parts[0]
            try:
                file_values = MmapedDict.read_all_values_from_file(f)
            except FileNotFoundError:
                if typ == 'gauge' and parts[1].startswith('live'):
                    # Files for 'live*' gauges can be deleted between the glob of collect
                    # and now (via a mark_process_dead call) so don't fail if
                    # the file is missing
                    continue
                raise
            for key, value, timestamp, _ in file_values:
                metric_name, name, labels_key, help_text = parse_key(key)

                metric = metrics.get(metric_name)
                if metric is None:
                    metric = Metric(metric_name, help_text, typ)
                    metrics[metric_name] = metric

                if typ == 'gauge':
                    pid = parts[2].split('.', 1)[0]
                    metric._multiprocess_mode = parts[1]
                    metric.add_sample(name, labels_key + (('pid', pid),), value, timestamp)
                else:
                    # The duplicates and labels are fixed in the next for.
                    metric.add_sample(name, labels_key, value)
        return metrics

    @staticmethod
    def _accumulate_metrics(metrics, accumulate):
        for metric in metrics.values():
            samples = defaultdict(lambda: defaultdict(float))
            mostrecent_samples = defaultdict(dict)
            buckets = defaultdict(lambda: defaultdict(float))
            for s in metric.samples:
                name, labels, value, timestamp, exemplar, native_histogram_value = s

                pid = ''

                if (
                    metric.type == 'gauge'
                    and metric._multiprocess_mode in (
                        'min', 'livemin',
                        'max', 'livemax',
                        'sum', 'livesum',
                        'mostrecent', 'livemostrecent',
                    )
                ):
                    pid = next((label[1] for label in labels if label[0] == 'pid'), '')
                    labels = tuple(l for l in labels if l[0] != 'pid')

                if metric.type == 'gauge':
                    if metric._multiprocess_mode in ('min', 'livemin'):
                        current = samples[labels].setdefault((name, labels), value)
                        if value < current:
                            samples[labels][(name, labels)] = value
                    elif metric._multiprocess_mode in ('max', 'livemax'):
                        current = samples[labels].setdefault((name, labels), value)
                        if value > current:
                            samples[labels][(name, labels)] = value
                    elif metric._multiprocess_mode in ('sum', 'livesum'):
                        sample_key = (name, labels)
                        current = samples[labels].get(sample_key)
                        if current is None:
                            current = samples[labels][sample_key] = _ExactSum()
                        current.add(value)
                    elif metric._multiprocess_mode in ('mostrecent', 'livemostrecent'):
                        timestamp = float(timestamp or 0)
                        current = mostrecent_samples[labels].get(name)
                        if current is None or current < (timestamp, pid):
                            samples[labels][(name, labels)] = value
                            mostrecent_samples[labels][name] = (timestamp, pid)
                    else:  # all/liveall
                        samples[labels][(name, labels)] = value

                elif metric.type == 'histogram':
                    # A for loop with early exit is faster than a genexpr
                    # or a listcomp that ends up building unnecessary things
                    for l in labels:
                        if l[0] == 'le':
                            bucket_value = float(l[1])
                            # _bucket
                            without_le = tuple(l for l in labels if l[0] != 'le')
                            current = buckets[without_le].get(bucket_value)
                            if current is None:
                                current = buckets[without_le][bucket_value] = _ExactSum()
                            current.add(value)
                            break
                    else:  # did not find the `le` key
                        # _sum/_count
                        sample_key = (name, labels)
                        current = samples[labels].get(sample_key)
                        if current is None:
                            current = samples[labels][sample_key] = _ExactSum()
                        current.add(value)
                else:
                    # Counter and Summary.
                    sample_key = (name, labels)
                    current = samples[labels].get(sample_key)
                    if current is None:
                        current = samples[labels][sample_key] = _ExactSum()
                    current.add(value)

            # Accumulate bucket values.
            if metric.type == 'histogram':
                for labels, values in buckets.items():
                    acc = _ExactSum()
                    for bucket, value in sorted(values.items()):
                        acc.add(_total(value))
                        bucket_sample_key = (
                            metric.name + '_bucket',
                            labels + (('le', floatToGoString(bucket)),),
                        )
                        if accumulate:
                            samples[labels][bucket_sample_key] = acc.value()
                        else:
                            samples[labels][bucket_sample_key] = _total(value)
                    if accumulate:
                        samples[labels][(metric.name + '_count', labels)] = acc.value()

            # Convert to correct sample format.
            metric.samples = []
            for _, samples_by_labels in samples.items():
                for (name_, labels), value in samples_by_labels.items():
                    metric.samples.append(Sample(name_, dict(labels), _total(value)))
        return metrics.values()

    def collect(self):
        files = glob.glob(os.path.join(self._path, '*.db'))
        return self.merge(files, accumulate=True)


_LIVE_GAUGE_MULTIPROCESS_MODES = {m for m in Gauge._MULTIPROC_MODES if m.startswith('live')}


def mark_process_dead(pid, path=None):
    """Do bookkeeping for when one process dies in a multi-process setup."""
    if path is None:
        path = os.environ.get('PROMETHEUS_MULTIPROC_DIR', os.environ.get('prometheus_multiproc_dir'))
    if not path:
        return
    for mode in _LIVE_GAUGE_MULTIPROCESS_MODES:
        for f in glob.glob(os.path.join(path, f'gauge_{mode}_{pid}.db')):
            os.remove(f)

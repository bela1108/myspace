from collections import defaultdict
import glob
import json
import logging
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


logger = logging.getLogger(__name__)

# Sentinels make NaNs comparable by identity when collecting ties, while
# still being distinguishable from every regular float value.
_NAN_VALUE = object()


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
        self.diagnostics = []
        if registry:
            registry.register(self)

    @staticmethod
    def merge(files, accumulate=True, diagnostics=None):
        """Merge metrics from given mmap files.

        By default, histograms are accumulated, as per prometheus wire format.
        But if writing the merged data back to mmap files, use
        accumulate=False to avoid compound accumulation.

        If a list is supplied as `diagnostics`, ambiguous mostrecent gauge
        groups are appended to it instead of silently picking one reading.
        """
        metrics = MultiProcessCollector._read_metrics(files)
        return MultiProcessCollector._accumulate_metrics(metrics, accumulate, diagnostics)

    @staticmethod
    def _read_metrics(files):
        metrics = {}
        key_cache = {}

        def _parse_key(key):
            val = key_cache.get(key)
            if not val:
                metric_name, name, labels, help_text = json.loads(key)
                labels_key = tuple(sorted(labels.items()))
                val = key_cache[key] = (metric_name, name, labels, labels_key, help_text)
            return val

        # The order in which files are enumerated must not influence the
        # result.  In particular floating point sums and the insertion order
        # of samples are affected by the read order.
        for f in sorted(files, key=lambda name: os.path.basename(name)):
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
                metric_name, name, labels, labels_key, help_text = _parse_key(key)

                metric = metrics.get(metric_name)
                if metric is None:
                    metric = Metric(metric_name, help_text, typ)
                    metrics[metric_name] = metric

                if typ == 'gauge':
                    pid = parts[2][:-3]
                    metric._multiprocess_mode = parts[1]
                    metric.add_sample(name, labels_key + (('pid', pid),), value, timestamp)
                else:
                    # The duplicates and labels are fixed in the next for.
                    metric.add_sample(name, labels_key, value)
        return metrics

    @staticmethod
    def _accumulate_metrics(metrics, accumulate, diagnostics=None):
        for metric in metrics.values():
            samples = defaultdict(lambda: defaultdict(float))
            buckets = defaultdict(lambda: defaultdict(float))
            # Most-recent gauges need to know every value written at the
            # newest timestamp for a label set.  Keeping only the first one
            # would make the result depend on the order the files were read in.
            recent = {}
            conflicts = {}
            metric_diagnostics = []
            for s in metric.samples:
                name, labels, value, timestamp, exemplar, native_histogram_value = s

                pid = None

                if (
                    metric.type == 'gauge'
                    and metric._multiprocess_mode in (
                        'min', 'livemin',
                        'max', 'livemax',
                        'sum', 'livesum',
                        'mostrecent', 'livemostrecent',
                    )
                ):
                    for label in labels:
                        if label[0] == 'pid':
                            pid = label[1]
                            break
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
                        samples[labels][(name, labels)] += value
                    elif metric._multiprocess_mode in ('mostrecent', 'livemostrecent'):
                        sample_timestamp = float(timestamp or 0)
                        key = (name, labels)
                        state = recent.get(key)
                        is_nan = math.isnan(value)
                        value_key = _NAN_VALUE if is_nan else value
                        if state is None or state[0] < sample_timestamp:
                            # [timestamp, first_value, first_value_key, first_pid]
                            recent[key] = [sample_timestamp, value, value_key, pid]
                            conflicts.pop(key, None)
                        elif state[0] == sample_timestamp:
                            if value_key == state[2]:
                                continue
                            conflict = conflicts.get(key)
                            if conflict is None:
                                conflict = conflicts[key] = [{state[2]}, []]
                                if state[3] is not None:
                                    conflict[1].append(state[3])
                            conflict[0].add(value_key)
                            if pid is not None:
                                conflict[1].append(pid)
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
                            buckets[without_le][bucket_value] += value
                            break
                    else:  # did not find the `le` key
                        # _sum/_count
                        samples[labels][(name, labels)] += value
                else:
                    # Counter and Summary.
                    samples[labels][(name, labels)] += value

            # Resolve most-recent gauges.  A tie at the newest timestamp is
            # only usable when every worker reported the same value; otherwise
            # the group is ambiguous and must not produce a reading.
            for key, state in recent.items():
                name, labels = key
                conflict = conflicts.get(key)
                if conflict is None:
                    samples[labels][key] = state[1]
                else:
                    values = sorted(v for v in conflict[0] if v is not _NAN_VALUE)
                    if _NAN_VALUE in conflict[0]:
                        values.append(float('nan'))
                    diagnostic = {
                        'metric': metric.name,
                        'sample': name,
                        'labels': dict(labels),
                        'timestamp': state[0],
                        'values': values,
                        'pids': conflict[1],
                    }
                    metric_diagnostics.append(diagnostic)
                    if diagnostics is not None:
                        diagnostics.append(diagnostic)

            # Accumulate bucket values.
            if metric.type == 'histogram':
                for labels, values in buckets.items():
                    acc = 0.0
                    for bucket, value in sorted(values.items()):
                        sample_key = (
                            metric.name + '_bucket',
                            labels + (('le', floatToGoString(bucket)),),
                        )
                        if accumulate:
                            acc += value
                            samples[labels][sample_key] = acc
                        else:
                            samples[labels][sample_key] = value
                    if accumulate:
                        samples[labels][(metric.name + '_count', labels)] = acc

            # Convert to correct sample format.
            metric.samples = []
            for _, samples_by_labels in samples.items():
                for (name_, labels), value in samples_by_labels.items():
                    metric.samples.append(Sample(name_, dict(labels), value))
            setattr(metric, '_multiprocess_diagnostics', metric_diagnostics)
        return metrics.values()

    def collect(self):
        files = glob.glob(os.path.join(self._path, '*.db'))
        diagnostics = []
        metrics = self.merge(files, accumulate=True, diagnostics=diagnostics)
        self.diagnostics = diagnostics
        if diagnostics:
            examples = '; '.join(
                "{} {} at {}".format(item['sample'], item['labels'], item['timestamp'])
                for item in diagnostics[:10]
            )
            if len(diagnostics) > 10:
                examples += '; ...'
            warnings.warn(
                "{} mostrecent gauge group(s) left unresolved because of "
                "conflicting readings at the same timestamp ({}) and are "
                "omitted from the collection".format(
                    len(diagnostics), examples),
                UserWarning,
                stacklevel=2,
            )
            logger.warning(
                "%s mostrecent gauge group(s) left unresolved because of "
                "conflicting readings at the same timestamp (%s) and are "
                "omitted from the collection",
                len(diagnostics), examples,
            )
        return metrics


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

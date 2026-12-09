"""Streaming resampling interface."""

import numpy as np

from .filters import get_filter
from .interpn import resample_ring_f_s

__all__ = ["StreamResampler", "StreamingResampler", "stream_resample"]


class StreamResampler:
    """Resample a stream of consecutive input samples.

    Parameters
    ----------
    sr_orig : int > 0
        Input sample rate.
    sr_new : int > 0
        Output sample rate.
    filter : str or callable
        Resampling filter accepted by `resampy.filters.get_filter`.
    **kwargs
        Additional keyword arguments passed to the filter.

    Notes
    -----
    Each input chunk belongs to one continuous input sample numbering.
    Chunks may be submitted in any size, including zero samples. Replaying
    an already accepted range is idempotent. A range that starts before the
    next expected sample and extends beyond it is rejected.

    Output samples whose full right-hand filter support is not yet available
    remain buffered until `flush`. Calling `flush` ends the stream and emits
    those samples using the same boundary behavior as one-shot resampling.
    """

    def __init__(self, sr_orig, sr_new, filter="kaiser_best", **kwargs):
        if sr_orig <= 0:
            raise ValueError("Invalid sample rate: sr_orig={}".format(sr_orig))
        if sr_new <= 0:
            raise ValueError("Invalid sample rate: sr_new={}".format(sr_new))

        self.sr_orig = sr_orig
        self.sr_new = sr_new
        self.sample_ratio = float(sr_new) / sr_orig
        self.time_increment = 1.0 / self.sample_ratio

        interp_win, precision, _ = get_filter(filter, **kwargs)
        if self.sample_ratio < 1:
            interp_win = self.sample_ratio * interp_win

        self.interp_win = interp_win
        self.interp_delta = np.diff(interp_win, append=interp_win[-1])
        self.precision = precision
        self.scale = min(1.0, self.sample_ratio)
        index_step = int(self.scale * precision)
        self.filter_width = interp_win.shape[0] // index_step
        self.lookahead = self.filter_width + 1

        self._dtype = None
        self._buffer = None
        self._buffer_start = 0
        self._buffer_origin = 0
        self._buffer_fill = 0
        self._next_sample = 0
        self._next_output = 0
        self._flushed = False

    @property
    def next_sample(self):
        """Sample number expected at the beginning of the next new chunk."""
        return self._next_sample

    @property
    def next_output_sample(self):
        """Output sample number assigned to the next emitted value."""
        return self._next_output

    @property
    def is_finished(self):
        """Whether `flush` has ended the stream."""
        return self._flushed

    def output_time(self, output_sample):
        """Return the input-domain time coordinate of an output sample."""
        return output_sample * self.time_increment

    def reset(self):
        """Reset all stream state while retaining filter configuration."""
        self._dtype = None
        self._buffer = None
        self._buffer_start = 0
        self._buffer_origin = 0
        self._buffer_fill = 0
        self._next_sample = 0
        self._next_output = 0
        self._flushed = False

    def process(self, x, start=None):
        """Process one input chunk and return every immediately ready output.

        Parameters
        ----------
        x : np.ndarray
            One-dimensional input chunk.
        start : int, optional
            Input sample number of `x[0]`. If omitted, the chunk is appended
            at the next expected sample number.

        Returns
        -------
        np.ndarray
            Output samples whose full filter support is available.
        """
        if self._flushed:
            raise RuntimeError("Cannot process samples after flush")

        chunk = self._as_valid_chunk(x)
        if start is None:
            start = self._next_sample
        start = int(start)

        if self._buffer is not None and start > self._next_sample:
            raise ValueError(
                "Non-contiguous input: expected sample {}, got {}".format(
                    self._next_sample, start
                )
            )
        if start < self._next_sample and start + len(chunk) > self._next_sample:
            raise ValueError("Replayed chunk overlaps unprocessed samples")
        if start + len(chunk) <= self._next_sample:
            return np.empty(0, dtype=np.float64)

        if self._buffer is None:
            self._dtype = chunk.dtype
            capacity = 2 * self.lookahead
            self._buffer = np.zeros(capacity, dtype=chunk.dtype)
            self._buffer_start = start
            self._buffer_origin = start
            self._buffer_fill = 0

        total_input = start + len(chunk)
        ready_outputs = self._count_ready_outputs(total_input)
        output_count = max(0, ready_outputs - self._next_output)
        y = np.zeros(output_count, dtype=chunk.dtype)
        emitted = 0
        chunk_offset = 0
        while chunk_offset < len(chunk):
            write_length = self._append_chunk(chunk[chunk_offset:])
            chunk_offset += write_length
            self._next_sample = start + chunk_offset
            if self._count_ready_outputs(self._next_sample) <= self._next_output:
                continue
            while self._count_ready_outputs(self._next_sample) > self._next_output:
                current_ready = self._count_ready_outputs(self._next_sample)
                batch_end = min(
                    current_ready, self._next_output + self.lookahead
                )
                batch_count = batch_end - self._next_output
                batch = self._emit_ready_outputs(batch_end)
                y[emitted:emitted + batch_count] = batch
                emitted += batch_count
                if chunk_offset < len(chunk):
                    break

        return y

    def flush(self):
        """End the stream and return all remaining output samples."""
        dtype = self._dtype or np.float64
        if self._flushed:
            return np.empty(0, dtype=dtype)
        if self._buffer is None:
            self._flushed = True
            return np.empty(0, dtype=dtype)

        expected_outputs = int(self._next_sample * self.sample_ratio)
        output_count = expected_outputs - self._next_output
        y = np.zeros(output_count, dtype=dtype)

        if output_count > 0:
            output_indices = np.arange(
                self._next_output, expected_outputs, dtype=np.float64
            )
            local_times = output_indices * self.time_increment
            resample_ring_f_s(
                self._buffer,
                local_times,
                self.interp_win,
                self.interp_delta,
                self.precision,
                self.scale,
                y,
                self._buffer_start,
                self._buffer_origin,
                self._buffer_fill,
            )
            self._next_output = expected_outputs

        self._flushed = True
        self._buffer = None
        self._buffer_fill = 0
        self._buffer_origin = self._next_sample
        self._buffer_start = self._next_sample
        return y

    def _as_valid_chunk(self, x):
        chunk = np.asarray(x)
        if chunk.ndim != 1:
            raise ValueError("Streaming resampling expects a one-dimensional chunk")
        if chunk.size == 0:
            return chunk
        if np.issubdtype(chunk.dtype, np.integer):
            return chunk.astype(np.float32, copy=False)
        if not (
            np.issubdtype(chunk.dtype, np.floating)
            or np.issubdtype(chunk.dtype, np.complexfloating)
        ):
            raise TypeError("Unsupported input dtype: {}".format(chunk.dtype))
        if self._dtype is not None and chunk.dtype != self._dtype:
            raise TypeError(
                "Chunk dtype {} does not match stream dtype {}".format(
                    chunk.dtype, self._dtype
                )
            )
        return chunk

    def _emit_ready_outputs(self, output_end=None):
        ready_outputs = self._count_ready_outputs(self._next_sample)
        if output_end is None:
            output_end = ready_outputs
        output_count = max(0, min(ready_outputs, output_end) - self._next_output)
        if output_count == 0:
            return np.empty(0, dtype=self._dtype)

        y = np.zeros(output_count, dtype=self._dtype)
        output_indices = np.arange(self._next_output, output_end, dtype=np.float64)
        resample_ring_f_s(
            self._buffer,
            output_indices * self.time_increment,
            self.interp_win,
            self.interp_delta,
            self.precision,
            self.scale,
            y,
            self._buffer_start,
            self._buffer_origin,
            self._buffer_fill,
        )

        self._next_output += output_count
        next_center = int(self._next_output * self.time_increment)
        retain_start = min(self._next_sample, next_center - self.filter_width)
        retain_start = max(0, retain_start)
        if retain_start > self._buffer_start:
            self._discard_buffer_prefix(retain_start - self._buffer_start)
        return y

    def _append_chunk(self, chunk):
        next_sample = self._buffer_start + self._buffer_fill
        write_start = (next_sample - self._buffer_origin) % self._buffer.shape[0]
        available = self._buffer.shape[0] - self._buffer_fill
        first_length = min(len(chunk), self._buffer.shape[0] - write_start, available)
        self._buffer[write_start:write_start + first_length] = chunk[:first_length]
        if first_length < available and first_length < len(chunk):
            remaining = min(len(chunk) - first_length, available - first_length)
            self._buffer[:remaining] = chunk[first_length:first_length + remaining]
            first_length += remaining
        self._buffer_fill += first_length
        return first_length

    def _discard_buffer_prefix(self, count):
        count = min(count, self._buffer_fill)
        self._buffer_start += count
        self._buffer_fill -= count
        if self._buffer_fill == 0:
            self._buffer_origin = self._buffer_start

    def _count_ready_outputs(self, total_input):
        if total_input < self.lookahead:
            return 0
        latest_center = total_input - self.lookahead
        return int(np.ceil((latest_center + 1) / self.time_increment))


StreamingResampler = StreamResampler


def stream_resample(x, sr_orig, sr_new, chunk_size=1024, filter="kaiser_best", **kwargs):
    """Resample a complete array through the streaming interface."""
    stream = StreamResampler(sr_orig, sr_new, filter=filter, **kwargs)
    chunks = []
    for start in range(0, len(x), chunk_size):
        chunks.append(stream.process(x[start:start + chunk_size], start=start))
    chunks.append(stream.flush())
    return np.concatenate(chunks) if chunks else np.empty(0, dtype=np.float64)

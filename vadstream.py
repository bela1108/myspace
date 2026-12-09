"""Streaming front-end for webrtcvad.

Accepts 16-bit mono PCM in arbitrarily sized byte chunks (the transport
may split the stream at any byte, including in the middle of a sample),
reassembles the bytes into the promised audio frames and emits one VAD
decision per frame together with the frame's absolute sample interval.

The native frame length may only be changed at an explicit frame
boundary, i.e. when no partial frame is buffered.  When the stream
stops, leftover samples that do not fill a whole frame are reported by
flush() with an identifiable result: either zero-padded and classified
(padded=True) or dropped (dropped=True), at the caller's choice.
"""

import collections

import webrtcvad


FrameDecision = collections.namedtuple(
    'FrameDecision',
    ['start_sample', 'end_sample', 'is_speech', 'samples',
     'padded', 'dropped'])
"""VAD decision for one promised frame.

start_sample / end_sample: absolute sample interval of the frame in
    the stream (end exclusive).  For a padded tail frame the interval
    covers the whole promised frame; for a dropped tail it covers only
    the samples that actually arrived.
is_speech: VAD verdict, or None for a dropped tail frame.
samples: number of real samples that contributed to this decision
    (equals the frame length unless this is a tail frame).
padded: True if the frame was zero-padded to a full frame by flush().
dropped: True if the frame reports residual samples dropped by
    flush(pad=False).
"""


class VadStreamer(object):
    """Reassembles a byte stream into frames and runs VAD per frame."""

    BYTES_PER_SAMPLE = 2

    def __init__(self, sample_rate, frame_duration_ms=30, mode=None):
        self._sample_rate = sample_rate
        self._mode = mode
        self._vad = webrtcvad.Vad(self._mode)
        self._buffer = bytearray()
        self._next_sample = 0
        self._frame_duration_ms = None
        self._frame_samples = None
        self.set_frame_duration(frame_duration_ms)

    @property
    def sample_rate(self):
        return self._sample_rate

    @property
    def frame_duration_ms(self):
        return self._frame_duration_ms

    @property
    def frame_samples(self):
        return self._frame_samples

    @property
    def frame_bytes(self):
        return self._frame_samples * self.BYTES_PER_SAMPLE

    @property
    def buffered_bytes(self):
        """Bytes currently held back; always less than one frame plus
        at most one dangling half-sample byte, hence well under the
        two-frame input buffer budget."""
        return len(self._buffer)

    @property
    def next_sample(self):
        """Absolute index of the first sample not yet classified."""
        return self._next_sample

    def set_mode(self, mode):
        self._mode = mode
        self._vad.set_mode(mode)

    def set_frame_duration(self, frame_duration_ms):
        """Switches the native frame length.

        Only allowed at an explicit frame boundary: the internal buffer
        must be empty, so no partial frame of the previous length is
        in flight.
        """
        if self._buffer:
            raise RuntimeError(
                'frame duration can only be changed at a frame '
                'boundary (%d bytes of a partial frame are buffered)'
                % len(self._buffer))
        frame_samples = int(self._sample_rate * frame_duration_ms / 1000.0)
        if (frame_samples <= 0
                or not webrtcvad.valid_rate_and_frame_length(
                    self._sample_rate, frame_samples)):
            raise ValueError(
                'invalid frame length %d samples (%s ms at %d Hz)'
                % (frame_samples, frame_duration_ms, self._sample_rate))
        self._frame_duration_ms = frame_duration_ms
        self._frame_samples = frame_samples

    def feed(self, data):
        """Feeds a chunk of bytes and returns the FrameDecisions for
        every frame that was completed by this chunk (possibly none).

        Empty chunks are accepted and complete nothing.  A decision is
        returned as soon as the last byte of its frame arrives.
        """
        if data:
            self._buffer += bytes(data)
        decisions = []
        frame_bytes = self.frame_bytes
        ready = len(self._buffer) // frame_bytes
        for index in range(ready):
            start = index * frame_bytes
            frame = bytes(self._buffer[start:start + frame_bytes])
            is_speech = self._vad.is_speech(frame, self._sample_rate)
            first = self._next_sample
            self._next_sample = first + self._frame_samples
            decisions.append(FrameDecision(
                first, self._next_sample, is_speech,
                self._frame_samples, False, False))
        if ready:
            del self._buffer[:ready * frame_bytes]
        return decisions

    def flush(self, pad=True):
        """Ends the stream and resolves leftover samples.

        Returns None if no residual bytes are pending.  Otherwise
        returns one identifiable tail FrameDecision: with pad=True the
        residual samples are zero-padded to a full promised frame and
        classified (padded=True); with pad=False they are dropped
        (dropped=True, is_speech=None).  A dangling half-sample byte
        (odd byte count) never forms a sample and is discarded.
        """
        residual = bytes(self._buffer)
        del self._buffer[:]
        if not residual:
            return None
        samples = len(residual) // self.BYTES_PER_SAMPLE
        start = self._next_sample
        if pad:
            frame = residual[:samples * self.BYTES_PER_SAMPLE]
            frame += b'\x00' * (self.frame_bytes - len(frame))
            is_speech = self._vad.is_speech(frame, self._sample_rate)
            self._next_sample = start + self._frame_samples
            return FrameDecision(
                start, self._next_sample, is_speech, samples, True, False)
        self._next_sample = start + samples
        return FrameDecision(
            start, self._next_sample, None, samples, False, True)

    def reset(self):
        """Cancels the stream: drops buffered bytes and rewinds the
        sample timeline, so a fresh stream can be fed immediately."""
        del self._buffer[:]
        self._next_sample = 0
        # The native VAD keeps state across frames, so a cancelled
        # stream must restart from a pristine instance to replay
        # identically.
        self._vad = webrtcvad.Vad(self._mode)

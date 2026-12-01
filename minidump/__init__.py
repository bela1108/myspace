name = "minidump"

_THREAD_CORRELATION_EXPORTS = {
	"CaptureRegistration",
	"ProcessIdentity",
	"ReadOnlyCaptureBackend",
	"CaptureRegistry",
	"ThreadComparisonReport",
	"ThreadObservation",
	"compare_captures",
	"compare_minidumps",
}

__all__ = ["name"] + sorted(_THREAD_CORRELATION_EXPORTS)


def __getattr__(attribute):
	if attribute in _THREAD_CORRELATION_EXPORTS:
		from minidump import thread_correlation
		value = getattr(thread_correlation, attribute)
		globals()[attribute] = value
		return value
	raise AttributeError("module %r has no attribute %r" % (__name__, attribute))

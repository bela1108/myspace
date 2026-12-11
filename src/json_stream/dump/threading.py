from threading import local, Lock

from json_stream.dump import JSONStreamEncoder, _original_default

_lock = Lock()  # locked during state changes
_counter = 0  # number of active patched contexts (across all threads)
_thread = local()  # how deep is *this* thread patched
_patched = Lock()  # locked while patch is active


class ThreadSafeJSONStreamEncoder(JSONStreamEncoder):
    def __enter__(self):
        global _counter
        with _lock:
            if _counter == 0:
                # patch if we are first
                _patched.acquire()
                super().__enter__()
            _thread.depth = getattr(_thread, "depth", 0) + 1
            _counter += 1

    def __exit__(self, exc_type, exc_val, exc_tb):
        global _counter
        with _lock:
            _counter -= 1
            _thread.depth -= 1
            if _counter == 0:
                # unpatch if we are last
                super().__exit__(exc_type, exc_val, exc_tb)
                _patched.release()

    def default(self, obj):
        # if we end up being called by a thread that is _not_
        # patch (i.e. in a ThreadSafeJSONStreamEncoder
        # context), we must ensure that the patch is not active
        if getattr(_thread, "depth", 0) <= 0:
            # block until any patching has been removed
            with _patched:
                # patch cannot be applied while in here
                assert getattr(_thread, "depth", 0) <= 0
                return _original_default(obj)
        return super().default(obj)

import json

from json_stream import to_standard_types
from json_stream.base import StreamingJSONBase

_original_default = json.JSONEncoder().default


class JSONStreamEncoder(json.JSONEncoder):
    _context_depth = 0  # number of active nested encoder contexts

    def default(self, obj):
        if isinstance(obj, StreamingJSONBase):
            return to_standard_types(obj)
        return _original_default(obj)

    def __enter__(self):
        if JSONStreamEncoder._context_depth == 0:
            # patch only on the outermost context
            json.JSONEncoder.default = self.default
        JSONStreamEncoder._context_depth += 1

    def __exit__(self, exc_type, exc_val, exc_tb):
        JSONStreamEncoder._context_depth -= 1
        if JSONStreamEncoder._context_depth == 0:
            # unpatch only once the outermost context exits
            json.JSONEncoder.default = _original_default


default = JSONStreamEncoder().default

import contextlib


__version__ = "2.7.0"


with contextlib.suppress(ImportError):
    from .sanitizer import *  # noqa: F403
    from .template_review import *  # noqa: F403

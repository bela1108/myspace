__all__ = ['Plyara', 'analyze_impact']
from plyara.core import Plyara


def __getattr__(name):
    """Lazily expose impact analysis without pre-importing the submodule.

    Args:
        name: Attribute name.

    Returns:
        object: Requested attribute.
    """
    if name == 'analyze_impact':
        from plyara.impact import analyze_impact

        return analyze_impact
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')

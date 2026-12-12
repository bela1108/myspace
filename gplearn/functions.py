"""The functions used to create programs.

The :mod:`gplearn.functions` module contains all of the functions used by
gplearn programs. It also contains helper methods for a user to define their
own custom functions.
"""

# Author: Trevor Stephens <trevorstephens.com>
#
# License: BSD 3 clause

import numpy as np
from joblib import wrap_non_picklable_objects

__all__ = ['make_function']


class _Function(object):

    """A representation of a mathematical relationship, a node in a program.

    This object is able to be called with NumPy vectorized arguments and return
    a resulting vector based on a mathematical relationship.

    Parameters
    ----------
    function : callable
        A function with signature function(x1, *args) that returns a Numpy
        array of the same shape as its arguments.

    name : str
        The name for the function as it should be represented in the program
        and its visualizations.

    arity : int
        The number of arguments that the ``function`` takes.

    elementwise : bool, optional (default=False)
        Whether the function can be applied independently to each row of its
        arguments. Only functions declared element-wise may be evaluated by
        ``_Program.execute`` with a ``chunk_size``. This defaults to False so
        that user supplied functions are never silently treated as splittable
        across rows.

    """

    def __init__(self, function, name, arity, elementwise=False,
                 is_elementwise=None):
        if is_elementwise is not None:
            elementwise = is_elementwise
        if not isinstance(elementwise, (bool, np.bool_)):
            raise ValueError('elementwise must be a bool, got %s'
                             % type(elementwise))
        self.function = function
        self.name = name
        self.arity = arity
        self.elementwise = bool(elementwise)
        # Aliases make the support boundary explicit for introspection.
        self.is_elementwise = self.elementwise
        self.supports_chunking = self.elementwise

    def __call__(self, *args):
        return self.function(*args)


def make_function(*, function, name, arity, wrap=True, elementwise=False,
                  is_elementwise=None):
    """Make a function node, a representation of a mathematical relationship.

    This factory function creates a function node, one of the core nodes in any
    program. The resulting object is able to be called with NumPy vectorized
    arguments and return a resulting vector based on a mathematical
    relationship.

    Parameters
    ----------
    function : callable
        A function with signature `function(x1, *args)` that returns a Numpy
        array of the same shape as its arguments.

    name : str
        The name for the function as it should be represented in the program
        and its visualizations.

    arity : int
        The number of arguments that the `function` takes.

    wrap : bool, optional (default=True)
        When running in parallel, pickling of custom functions is not supported
        by Python's default pickler. This option will wrap the function using
        cloudpickle allowing you to pickle your solution, but the evolution may
        run slightly more slowly. If you are running single-threaded in an
        interactive Python session or have no need to save the model, set to
        `False` for faster runs.

    elementwise : bool, optional (default=False)
        Declare that the function may be applied independently to each row of
        its inputs. This is required before the function can be used with
        chunked execution. The default of ``False`` is deliberate: functions
        that aggregate or otherwise depend on other rows must not be split.

    is_elementwise : bool, optional (default=None)
        Alias for ``elementwise``. If supplied it takes precedence.

    """
    if not isinstance(arity, int):
        raise ValueError('arity must be an int, got %s' % type(arity))
    if not isinstance(function, np.ufunc):
        if function.__code__.co_argcount != arity:
            raise ValueError('arity %d does not match required number of '
                             'function arguments of %d.'
                             % (arity, function.__code__.co_argcount))
    if not isinstance(name, str):
        raise ValueError('name must be a string, got %s' % type(name))
    if not isinstance(wrap, bool):
        raise ValueError('wrap must be an bool, got %s' % type(wrap))
    if is_elementwise is not None:
        elementwise = is_elementwise
    if not isinstance(elementwise, (bool, np.bool_)):
        raise ValueError('elementwise must be a bool, got %s'
                         % type(elementwise))
    elementwise = bool(elementwise)

    # Check output shape
    args = [np.ones(10) for _ in range(arity)]
    try:
        function(*args)
    except (ValueError, TypeError):
        raise ValueError('supplied function %s does not support arity of %d.'
                         % (name, arity))
    if not hasattr(function(*args), 'shape'):
        raise ValueError('supplied function %s does not return a numpy array.'
                         % name)
    if function(*args).shape != (10,):
        raise ValueError('supplied function %s does not return same shape as '
                         'input vectors.' % name)

    # Check closure for zero & negative input arguments
    args = [np.zeros(10) for _ in range(arity)]
    if not np.all(np.isfinite(function(*args))):
        raise ValueError('supplied function %s does not have closure against '
                         'zeros in argument vectors.' % name)
    args = [-1 * np.ones(10) for _ in range(arity)]
    if not np.all(np.isfinite(function(*args))):
        raise ValueError('supplied function %s does not have closure against '
                         'negatives in argument vectors.' % name)

    if wrap:
        return _Function(function=wrap_non_picklable_objects(function),
                         name=name,
                         arity=arity,
                         elementwise=elementwise)
    return _Function(function=function,
                     name=name,
                     arity=arity,
                     elementwise=elementwise)


def _protected_division(x1, x2):
    """Closure of division (x1/x2) for zero denominator."""
    with np.errstate(divide='ignore', invalid='ignore'):
        return np.where(np.abs(x2) > 0.001, np.divide(x1, x2), 1.)


def _protected_sqrt(x1):
    """Closure of square root for negative arguments."""
    return np.sqrt(np.abs(x1))


def _protected_log(x1):
    """Closure of log for zero and negative arguments."""
    with np.errstate(divide='ignore', invalid='ignore'):
        return np.where(np.abs(x1) > 0.001, np.log(np.abs(x1)), 0.)


def _protected_inverse(x1):
    """Closure of inverse for zero arguments."""
    with np.errstate(divide='ignore', invalid='ignore'):
        return np.where(np.abs(x1) > 0.001, 1. / x1, 0.)


def _sigmoid(x1):
    """Special case of logistic function to transform to probabilities."""
    with np.errstate(over='ignore', under='ignore'):
        return 1 / (1 + np.exp(-x1))


add2 = _Function(function=np.add, name='add', arity=2, elementwise=True)
sub2 = _Function(function=np.subtract, name='sub', arity=2, elementwise=True)
mul2 = _Function(function=np.multiply, name='mul', arity=2, elementwise=True)
div2 = _Function(function=_protected_division, name='div', arity=2,
                 elementwise=True)
sqrt1 = _Function(function=_protected_sqrt, name='sqrt', arity=1,
                  elementwise=True)
log1 = _Function(function=_protected_log, name='log', arity=1,
                 elementwise=True)
neg1 = _Function(function=np.negative, name='neg', arity=1, elementwise=True)
inv1 = _Function(function=_protected_inverse, name='inv', arity=1,
                 elementwise=True)
abs1 = _Function(function=np.abs, name='abs', arity=1, elementwise=True)
max2 = _Function(function=np.maximum, name='max', arity=2, elementwise=True)
min2 = _Function(function=np.minimum, name='min', arity=2, elementwise=True)
sin1 = _Function(function=np.sin, name='sin', arity=1, elementwise=True)
cos1 = _Function(function=np.cos, name='cos', arity=1, elementwise=True)
tan1 = _Function(function=np.tan, name='tan', arity=1, elementwise=True)
sig1 = _Function(function=_sigmoid, name='sig', arity=1, elementwise=True)

_function_map = {'add': add2,
                 'sub': sub2,
                 'mul': mul2,
                 'div': div2,
                 'sqrt': sqrt1,
                 'log': log1,
                 'abs': abs1,
                 'neg': neg1,
                 'inv': inv1,
                 'max': max2,
                 'min': min2,
                 'sin': sin1,
                 'cos': cos1,
                 'tan': tan1}

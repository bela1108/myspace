# Reusing Paths

If you expect to use a particular contraction repeatedly, it can make things simpler and more efficient not to compute the path each time.
Instead, supplying [`opt_einsum.contract_expression`](../api_reference.md#opt_einsumcontract_expression) with the contraction string and the shapes of the tensors generates a [`opt_einsum.ContractExpression`](../api_reference.md#opt_einsumcontractcontractexpression) which can then be repeatedly called with any matching set of arrays.
For example:

```python
my_expr = oe.contract_expression("abc,cd,dbe->ea", (2, 3, 4), (4, 5), (5, 3, 6))
print(my_expr)
#> <ContractExpression('abc,cd,dbe->ea')>
#>   1.  'dbe,cd->bce' [GEMM]
#>   2.  'bce,abc->ea' [GEMM]
```

The `ContractExpression` can be called with 3 arrays that match the original shapes without having to recompute the path:

```python
x, y, z = (np.random.rand(*s) for s in [(2, 3, 4), (4, 5), (5, 3, 6)])
my_expr(x, y, z)
#> array([[ 3.08331541,  4.13708916],
#>        [ 2.92793729,  4.57945185],
#>        [ 3.55679457,  5.56304115],
#>        [ 2.6208398 ,  4.39024187],
#>        [ 3.66736543,  5.41450334],
#>        [ 3.67772272,  5.46727192]])
```

Note that few checks are performed when calling the expression, and while it will work for a set of arrays with the same ranks as the original shapes but differing sizes, it might no longer be optimal.


## Specifying Constants

Often one generates contraction expressions where some of the tensor arguments
will remain *constant* across many calls.
[`opt_einsum.contract_expression`](../api_reference.md#opt_einsumcontract_expression) allows you to specify the indices of
these constant arguments, allowing `opt_einsum` to build and then reuse as
many constant contractions as possible.

Take for example the equation:

```python
eq = "ij,jk,kl,lm,mn->ni"
```

where we know that *only* the first and last tensors will vary between calls.
We can specify this by marking the middle three as constant - we then need to
supply the actual arrays rather than just the shapes to
[`opt_einsum.contract_expression`](../api_reference.md#opt_einsumcontract_expression):

```python
#           A       B       C       D       E
shapes = [(9, 5), (5, 5), (5, 5), (5, 5), (5, 8)]

# mark the middle three arrays as constant
constants = [1, 2, 3]

# generate the constant arrays
B, C, D = [np.random.randn(*shapes[i]) for i in constants]

# supplied ops are now mix of shapes and arrays
ops = (9, 5), B, C, D, (5, 8)

expr = oe.contract_expression(eq, *ops, constants=constants)
expr
#> <ContractExpression('ij,[jk,kl,lm],mn->ni', constants=[1, 2, 3])>
```

The expression now only takes the remaining two arrays as arguments (the
tensors with `'ij'` and `'mn'` indices), and will store as many reusable
constant contractions as possible.

.. code:: python

```python
A1, E1 = np.random.rand(*shapes[0]), np.random.rand(*shapes[-1])
out1 = expr(A1, E1)
out1.shap
#> (8, 9)

A2, E2 = np.random.rand(*shapes[0]), np.random.rand(*shapes[-1])
out2 = expr(A2, E2)
out2.shape
#> (8, 9)

np.allclose(out1, out2)
#> False

print(expr)
#> <ContractExpression('ij,[jk,kl,lm],mn->ni', constants=[1, 2, 3])>
#>   1.  'jm,mn->jn' [GEMM]
#>   2.  'jn,ij->ni' [GEMM]
```

Where we can see that the expression now only has to perform
two contractions to compute the output.

!!! note
    The constant part of an expression is lazily generated upon the first call
    (specific to each backend), though it can also be explicitly built by calling
    [`opt_einsum.contract.ContractExpression.evaluate_constants`](../api_reference.md#opt_einsumcontractcontractexpression).

We can confirm the advantage of using expressions and constants by timing the
following scenarios, first setting
`A = np.random.rand(*shapes[0])` and `E = np.random.rand(*shapes[-1])`.

### Contract from scratch

```python
%timeit oe.contract(eq, A, B, C, D, E)
#> 239 µs ± 5.06 µs per loop (mean ± std. dev. of 7 runs, 1000 loops each)
```

### Contraction with an expression but no constants

```python
expr_no_consts = oe.contract_expression(eq, *shapes)
%timeit expr_no_consts(A, B, C, D, E)
#> 76.7 µs ± 2.47 µs per loop (mean ± std. dev. of 7 runs, 10000 loops each)
```

### Contraction with an expression and constants marked

```python
%timeit expr(A, E)
#> 40.8 µs ± 1.22 µs per loop (mean ± std. dev. of 7 runs, 10000 loops each)
```

Although this gives us a rough idea, of course the efficiency savings are
hugely dependent on the size of the contraction and number of possible constant
contractions.

We also note that even if there are *no* constant contractions to perform, it
can be very advantageous to specify constant tensors for particular backends.
For instance, if a GPU backend is used, the constant tensors will be kept on
the device rather than being transferred each time.

## Updating approved constant versions

Constant contractions are prepared lazily and cached per backend. Replacing
the values of a constant array in place does not automatically invalidate the
already prepared constant intermediates; rebuild the expression only when the
contraction shape or path changes. For approved parameter versions that share
the same shapes and path, `ContractExpression` can keep one reusable task
entry while switching between immutable constant versions.

Enable version management with the constants supplied to
`contract_expression`:

```python
import numpy as np
import opt_einsum as oe

calibration_a = np.eye(8)
calibration_b = np.eye(8)
request = np.ones((8, 8))

scorer = oe.contract_expression(
    "ab,bc,cd->ad",
    calibration_a,
    calibration_b,
    request.shape,
    constants=[0, 1],
)
scorer.enable_constant_versions("calibration-2026-01")

print(scorer(request)[0, 0])
#> 1.0

approved_a = 2.0 * np.eye(8)
approved_b = np.eye(8)
scorer.register_constant_version(
    "calibration-2026-02", [approved_a, approved_b], activate=True
)

# The first request after the switch prepares the new version and matches a
# freshly constructed expression for that version.
print(scorer(request)[0, 0])
#> 2.0

# The immediately previous approved version remains available for one rollback.
scorer.rollback_constant_version()
print(scorer(request)[0, 0])
#> 1.0
```

Version IDs must be unique for different payloads. Registering the same ID with
equal arrays is idempotent and does not create another cache generation;
registering the same ID with different arrays, or arrays with the wrong shape,
raises before the active version changes. Only the active and immediately
previous versions retain prepared backend-specific constant state, so repeated
switches do not accumulate intermediate caches. Calls that never use the
version API continue through the original constant-cache path.

The repository includes a deterministic acceptance replay at
`scripts/calibration_version_replay.py`. It runs 256 same-shaped requests
with eight interleaved switches, checks the first request of every switch
against a fresh expression, exercises NumPy, PyTorch when installed, and the
`object` backend, and asserts the no-switch hot path remains at least
90% of the original reused-expression throughput while rollback state stays
below 6 MiB:

```bash
python scripts/calibration_version_replay.py
```

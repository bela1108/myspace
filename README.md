
Fast Differentiable Sorting and Ranking
=======================================

Differentiable sorting and ranking operations in O(n log n).

Dependencies
------------

* NumPy
* SciPy
* Numba
* Tensorflow (optional)
* PyTorch (optional)

TensorFlow Example
-------------------

```python
>>> import tensorflow as tf
>>> from fast_soft_sort.tf_ops import soft_rank, soft_sort
>>> values = tf.convert_to_tensor([[5., 1., 2.], [2., 1., 5.]], dtype=tf.float64)
>>> soft_sort(values, regularization_strength=1.0)
<tf.Tensor: shape=(2, 3), dtype=float64, numpy= array([[1.66666667, 2.66666667, 3.66666667], [1.66666667, 2.66666667, 3.66666667]])>
>>> soft_sort(values, regularization_strength=0.1)
<tf.Tensor: shape=(2, 3), dtype=float64, numpy= array([[1., 2., 5.], [1., 2., 5.]])>
>>> soft_rank(values, regularization_strength=2.0)
<tf.Tensor: shape=(2, 3), dtype=float64, numpy= array([[3. , 1.25, 1.75], [1.75, 1.25, 3. ]])>
>>> soft_rank(values, regularization_strength=1.0)
<tf.Tensor: shape=(2, 3), dtype=float64, numpy= array([[3., 1., 2.], [2., 1., 3.]])>
```

JAX Example
-----------

```python
>>> import jax.numpy as jnp
>>> from fast_soft_sort.jax_ops import soft_rank, soft_sort
>>> values = jnp.array([[5., 1., 2.], [2., 1., 5.]], dtype=jnp.float64)
>>> soft_sort(values, regularization_strength=1.0)
[[1.66666667 2.66666667 3.66666667]
 [1.66666667 2.66666667 3.66666667]]
>>> soft_sort(values, regularization_strength=0.1)
[[1. 2. 5.]
 [1. 2. 5.]]
>>> soft_rank(values, regularization_strength=2.0)
[[3.   1.25 1.75]
 [1.75 1.25 3.  ]]
>>> soft_rank(values, regularization_strength=1.0)
[[3. 1. 2.]
 [2. 1. 3.]]
```

PyTorch Example
---------------

```python
>>> import torch
>>> from pytorch_ops import soft_rank, soft_sort
>>> values = fast_soft_sort.torch.tensor([[5., 1., 2.], [2., 1., 5.]], dtype=torch.float64)
>>> soft_sort(values, regularization_strength=1.0)
tensor([[1.6667, 2.6667, 3.6667]
        [1.6667, 2.6667, 3.6667]], dtype=torch.float64)
>>> soft_sort(values, regularization_strength=0.1)
tensor([[1., 2., 5.]
        [1., 2., 5.]], dtype=torch.float64)
>>> soft_rank(values, regularization_strength=2.0)
tensor([[3.0000, 1.2500, 1.7500],
        [1.7500, 1.2500, 3.0000]], dtype=torch.float64)
>>> soft_rank(values, regularization_strength=1.0)
tensor([[3., 1., 2.]
        [2., 1., 3.]], dtype=torch.float64)
```


Learning the smoothing strength (PyTorch)
-----------------------------------------

The PyTorch soft-rank op accepts the regularization strength as a tensor and
differentiates through it together with the scores in the same batch pass.
A 0-d tensor is one strength shared by the whole batch (its gradient is summed
over rows); a 1-d tensor or sequence of length batch gives one independent
strength per row, so one batch can contain groups with the same score ordering
but different smoothness.

    import torch
    from fast_soft_sort import pytorch_ops as soft_ops

    scores = torch.randn(64, 1024, dtype=torch.float64)
    strength = torch.tensor(1.0, dtype=torch.float64, requires_grad=True)
    ranks = soft_ops.soft_rank(scores, regularization_strength=strength)
    loss = ranks.square().sum()
    loss.backward()
    print(strength.grad)  # analytic d loss / d strength, summed over rows

    per_row = torch.linspace(0.1, 5.0, 64, dtype=torch.float64,
                             requires_grad=True)
    ranks = soft_ops.soft_rank(scores, regularization_strength=per_row)

For custom differentiation loops, the explicit strength-VJP entry returns the
forward result and the strength gradient for a given upstream gradient:

    ranks, grad_strength = soft_ops.soft_rank_strength_vjp(
        scores, strength, grad_output)

The strength must be finite and strictly positive; zero, negative, NaN and
infinite values raise ValueError. Rows with widely separated scores and a
very small strength reach the stable hard-rank regime, where the strength
gradient is exactly zero. The strength derivative reuses the forward PAV
partition: one sort/PAV pass per row, no recomputation per strength scalar and
no batch-wide derivative tensor. The acceptance suite is
tests/strength_calibration_test.py and the 64 groups x 1024 comparison is
benchmark_strength.py.

Install
--------

Run `python setup.py install` or copy the `fast_soft_sort/` folder to your
project.


Reference
------------

> Fast Differentiable Sorting and Ranking
> Mathieu Blondel, Olivier Teboul, Quentin Berthet, Josip Djolonga
> In proceedings of ICML 2020
> [arXiv:2002.08871](https://arxiv.org/abs/2002.08871)

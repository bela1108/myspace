#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <numpy/arrayobject.h>
#include <math.h>
#include <limits.h>

#ifndef NAN
#define NAN (0.0 / 0.0)
#endif

static PyObject *
push_state_chunk(PyObject *self, PyObject *args)
{
    PyObject *a_obj;
    PyObject *value_obj;
    PyObject *index_obj;
    double limit;
    long long position;
    int return_info;

    if (!PyArg_ParseTuple(args, "OdOOLp", &a_obj, &limit, &value_obj,
                          &index_obj, &position, &return_info)) {
        return NULL;
    }
    if (!PyArray_Check(a_obj) || !PyArray_Check(value_obj) ||
        !PyArray_Check(index_obj)) {
        PyErr_SetString(PyExc_TypeError, "expected NumPy arrays");
        return NULL;
    }

    PyArrayObject *a = (PyArrayObject *)a_obj;
    PyArrayObject *values = (PyArrayObject *)value_obj;
    PyArrayObject *indices = (PyArrayObject *)index_obj;
    if (PyArray_NDIM(a) != 2 || !PyArray_IS_C_CONTIGUOUS(a)) {
        PyErr_SetString(PyExc_ValueError, "input must be a C-contiguous 2-D array");
        return NULL;
    }
    if (PyArray_NDIM(values) != 1 || PyArray_NDIM(indices) != 1) {
        PyErr_SetString(PyExc_ValueError, "state arrays must be one-dimensional");
        return NULL;
    }
    if (!PyArray_IS_C_CONTIGUOUS(values) || !PyArray_IS_C_CONTIGUOUS(indices)) {
        PyErr_SetString(PyExc_ValueError, "state arrays must be contiguous");
        return NULL;
    }
    if (PyArray_TYPE(indices) != NPY_INT64) {
        PyErr_SetString(PyExc_TypeError, "last_index must have dtype int64");
        return NULL;
    }

    const npy_intp channels = PyArray_DIM(a, 0);
    const npy_intp length = PyArray_DIM(a, 1);
    if (PyArray_DIM(values, 0) != channels || PyArray_DIM(indices, 0) != channels) {
        PyErr_SetString(PyExc_ValueError, "state length does not match input channels");
        return NULL;
    }
    if (position < 0) {
        PyErr_SetString(PyExc_ValueError, "position must be nonnegative");
        return NULL;
    }

    const int dtype = PyArray_TYPE(a);
    if (dtype != NPY_FLOAT64 && dtype != NPY_FLOAT32 &&
        dtype != NPY_INT64 && dtype != NPY_INT32) {
        PyErr_SetString(PyExc_TypeError, "unsupported dtype for native push state");
        return NULL;
    }

    npy_intp dims[2] = {channels, length};
    PyObject *out_obj = PyArray_SimpleNew(2, dims, dtype);
    if (out_obj == NULL) return NULL;
    PyObject *valid_obj = NULL;
    PyObject *source_obj = NULL;
    PyObject *observed_obj = NULL;
    PyObject *age_obj = NULL;
    if (return_info) {
        valid_obj = PyArray_SimpleNew(2, dims, NPY_BOOL);
        source_obj = PyArray_SimpleNew(2, dims, NPY_INT64);
        observed_obj = PyArray_SimpleNew(2, dims, NPY_BOOL);
        age_obj = PyArray_SimpleNew(2, dims, NPY_INT64);
        if (valid_obj == NULL || source_obj == NULL || observed_obj == NULL ||
            age_obj == NULL) {
            Py_DECREF(out_obj);
            Py_XDECREF(valid_obj);
            Py_XDECREF(source_obj);
            Py_XDECREF(observed_obj);
            Py_XDECREF(age_obj);
            return NULL;
        }
    }

    npy_bool *valid = return_info ? (npy_bool *)PyArray_DATA((PyArrayObject *)valid_obj) : NULL;
    npy_int64 *source = return_info ? (npy_int64 *)PyArray_DATA((PyArrayObject *)source_obj) : NULL;
    npy_bool *observed = return_info ? (npy_bool *)PyArray_DATA((PyArrayObject *)observed_obj) : NULL;
    npy_int64 *age = return_info ? (npy_int64 *)PyArray_DATA((PyArrayObject *)age_obj) : NULL;
    npy_int64 *last_index = (npy_int64 *)PyArray_DATA(indices);

#define PUSH_ONE(TYPE, LAST_TYPE, IS_NAN, MISSING) \
    do { \
        TYPE *input = (TYPE *)PyArray_DATA(a); \
        TYPE *output = (TYPE *)PyArray_DATA((PyArrayObject *)out_obj); \
        LAST_TYPE *last_value = (LAST_TYPE *)PyArray_DATA(values); \
        for (npy_intp channel = 0; channel < channels; channel++) { \
            npy_int64 last_i = last_index[channel]; \
            LAST_TYPE last_v = last_value[channel]; \
            for (npy_intp time = 0; time < length; time++) { \
                const npy_intp at = channel * length + time; \
                const npy_int64 pos = position + (npy_int64)time; \
                const TYPE x = input[at]; \
                if (!(IS_NAN)) { \
                    output[at] = x; \
                    last_v = (LAST_TYPE)x; \
                    last_i = pos; \
                    if (return_info) { \
                        valid[at] = 1; \
                        observed[at] = 1; \
                        source[at] = pos; \
                        age[at] = 0; \
                    } \
                } else { \
                    if (last_i >= 0 && (double)(pos - last_i) <= limit) { \
                        output[at] = (TYPE)last_v; \
                        if (return_info) { \
                            valid[at] = 1; \
                            observed[at] = 0; \
                            source[at] = last_i; \
                            age[at] = pos - last_i; \
                        } \
                    } else { \
                        output[at] = (TYPE)(MISSING); \
                        if (return_info) { \
                            valid[at] = 0; \
                            observed[at] = 0; \
                            source[at] = -1; \
                            age[at] = -1; \
                        } \
                    } \
                } \
            } \
            last_index[channel] = last_i; \
            last_value[channel] = last_v; \
        } \
    } while (0)

    if (dtype == NPY_FLOAT64) {
        if (PyArray_TYPE(values) != NPY_FLOAT64) {
            PyErr_SetString(PyExc_TypeError, "last_value dtype does not match input");
            goto error;
        }
        PUSH_ONE(npy_float64, npy_float64, x != x, NAN);
    } else if (dtype == NPY_FLOAT32) {
        if (PyArray_TYPE(values) != NPY_FLOAT32) {
            PyErr_SetString(PyExc_TypeError, "last_value dtype does not match input");
            goto error;
        }
        PUSH_ONE(npy_float32, npy_float32, x != x, NAN);
    } else if (dtype == NPY_INT64) {
        if (PyArray_TYPE(values) != NPY_FLOAT64) {
            PyErr_SetString(PyExc_TypeError, "last_value must be float64 for integer input");
            goto error;
        }
        PUSH_ONE(npy_int64, npy_float64, 0, 0);
    } else {
        if (PyArray_TYPE(values) != NPY_FLOAT64) {
            PyErr_SetString(PyExc_TypeError, "last_value must be float64 for integer input");
            goto error;
        }
        PUSH_ONE(npy_int32, npy_float64, 0, 0);
    }

#undef PUSH_ONE

    const npy_int64 next_position = position + (npy_int64)length;
    if (isfinite(limit)) {
        for (npy_intp channel = 0; channel < channels; channel++) {
            if (last_index[channel] >= 0 &&
                (double)(next_position - last_index[channel]) > limit) {
                last_index[channel] = -1;
                if (dtype == NPY_FLOAT64) {
                    ((npy_float64 *)PyArray_DATA(values))[channel] = NAN;
                } else if (dtype == NPY_FLOAT32) {
                    ((npy_float32 *)PyArray_DATA(values))[channel] = NAN;
                } else {
                    ((npy_float64 *)PyArray_DATA(values))[channel] = NAN;
                }
            }
        }
    }

    if (!return_info) {
        PyObject *result = PyTuple_New(2);
        if (result == NULL) goto error;
        PyTuple_SET_ITEM(result, 0, out_obj);
        PyTuple_SET_ITEM(result, 1, PyLong_FromLongLong(next_position));
        return result;
    }

    PyObject *result = PyTuple_New(6);
    if (result == NULL) goto error;
    PyTuple_SET_ITEM(result, 0, out_obj);
    PyTuple_SET_ITEM(result, 1, valid_obj);
    PyTuple_SET_ITEM(result, 2, source_obj);
    PyTuple_SET_ITEM(result, 3, observed_obj);
    PyTuple_SET_ITEM(result, 4, age_obj);
    PyTuple_SET_ITEM(result, 5, PyLong_FromLongLong(next_position));
    return result;

error:
    Py_DECREF(out_obj);
    Py_XDECREF(valid_obj);
    Py_XDECREF(source_obj);
    Py_XDECREF(observed_obj);
    Py_XDECREF(age_obj);
    return NULL;
}

static PyMethodDef methods[] = {
    {"push_state_chunk", push_state_chunk, METH_VARARGS, "Native stateful push chunk"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef module = {
    PyModuleDef_HEAD_INIT, "_push_ext", NULL, -1, methods
};

PyMODINIT_FUNC
PyInit__push_ext(void)
{
    import_array();
    return PyModule_Create(&module);
}

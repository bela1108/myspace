import numpy as np


_INTEGER_KINDS = "iub"


def _path_text(path):
    return ".".join(str(part) for part in path) if path else "<root>"


def _field_names(dtype, path):
    names = dtype.names
    if names is None:
        return None
    if len(set(names)) != len(names):
        raise ValueError(
            "duplicate field name in dtype at {}: {!r}".format(
                _path_text(path), names
            )
        )
    return names


def validate_field_mapping(target_dtype, source_dtype):
    """Check that source can be mapped onto target by field name.

    The dtype already stored in the file is authoritative.  Fields are matched
    recursively by name (never by position), subarray shapes must agree, and
    integer narrowing is allowed only when it is checked value-wise later.
    """
    _validate_dtype(
        np.dtype(target_dtype), np.dtype(source_dtype), ()
    )


def _validate_dtype(target, source, path):
    if target.hasobject or source.hasobject:
        raise ValueError(
            "object dtype at {} cannot be appended by field name".format(
                _path_text(path)
            )
        )

    target_names = _field_names(target, path)
    source_names = _field_names(source, path)

    if target_names is not None:
        if source_names is None:
            raise ValueError(
                "field {} is structured in the file but not in the input".format(
                    _path_text(path)
                )
            )

        missing = [name for name in target_names if name not in source_names]
        if missing:
            raise ValueError(
                "missing field(s) at {}: {}".format(
                    _path_text(path), ", ".join(map(repr, missing))
                )
            )

        extra = [name for name in source_names if name not in target_names]
        if extra:
            raise ValueError(
                "unexpected field(s) at {}: {}".format(
                    _path_text(path), ", ".join(map(repr, extra))
                )
            )

        for name in target_names:
            _validate_dtype(
                target.fields[name][0],
                source.fields[name][0],
                path + (name,),
            )
        return

    if source_names is not None:
        raise ValueError(
            "field {} is not structured in the file but is in the input".format(
                _path_text(path)
            )
        )

    target_sub = target.subdtype
    source_sub = source.subdtype

    if target_sub is None or source_sub is None:
        if target_sub is not None or source_sub is not None:
            raise ValueError(
                "fixed-length vector shape mismatch at {}: {} vs {}".format(
                    _path_text(path), target, source
                )
            )
        _validate_leaf(target, source, path)
        return

    target_base, target_shape = target_sub
    source_base, source_shape = source_sub
    if tuple(target_shape) != tuple(source_shape):
        raise ValueError(
            "fixed-length vector shape mismatch at {}: {} vs {}".format(
                _path_text(path), tuple(target_shape), tuple(source_shape)
            )
        )

    _validate_dtype(target_base, source_base, path)


def _validate_leaf(target, source, path):
    where = _path_text(path)

    if target.kind == "b":
        if source.kind != "b":
            raise ValueError(
                "field {} is boolean in the file but {} in the input".format(
                    where, source
                )
            )
        return

    if target.kind in "iu":
        if source.kind not in _INTEGER_KINDS:
            raise ValueError(
                "field {} is integer in the file but {} in the input".format(
                    where, source
                )
            )
        return

    if target.kind == "f":
        if source.kind not in "fiub" or not np.can_cast(
            source, target, casting="safe"
        ):
            raise ValueError(
                "field {} cannot be safely converted from {} to {}".format(
                    where, source, target
                )
            )
        return

    if target.kind == "c":
        if source.kind not in "cfiub" or not np.can_cast(
            source, target, casting="safe"
        ):
            raise ValueError(
                "field {} cannot be safely converted from {} to {}".format(
                    where, source, target
                )
            )
        return

    if target.kind in "SU":
        if source.kind != target.kind or not np.can_cast(
            source, target, casting="safe"
        ):
            raise ValueError(
                "field {} cannot be safely converted from {} to {}".format(
                    where, source, target
                )
            )
        return

    if target.kind in "mM":
        if source.kind != target.kind or not np.can_cast(
            source, target, casting="safe"
        ):
            raise ValueError(
                "field {} cannot be safely converted from {} to {}".format(
                    where, source, target
                )
            )
        return

    if target.kind == "O" or source.kind == "O":
        raise ValueError("object field at {} cannot be appended".format(where))

    if target != source:
        raise ValueError(
            "field {} cannot be converted from {} to {}".format(
                where, source, target
            )
        )


def _needs_range_check(target, source):
    return (
        target.kind in "iu"
        and source.kind in _INTEGER_KINDS
        and not np.can_cast(source, target, casting="safe")
    )


def _check_range(values, target, path):
    if values.size == 0:
        return

    info = np.iinfo(target)
    lower = int(info.min)
    upper = int(info.max)
    minimum = int(values.min())
    maximum = int(values.max())

    if minimum < lower or maximum > upper:
        raise ValueError(
            "values for field {} do not fit {}: [{}, {}] is outside "
            "[{}, {}]".format(
                _path_text(path), target, minimum, maximum, lower, upper
            )
        )


def convert_window(values, target_dtype, source_dtype):
    """Convert one fixed-size window, mapping structured fields by name."""
    return _convert(
        np.asarray(values), np.dtype(target_dtype), np.dtype(source_dtype), ()
    )


def _convert(values, target, source, path):
    target_names = target.names

    if target_names is not None:
        out = np.empty(values.shape, dtype=target)
        for name in target_names:
            out[name] = _convert(
                values[name],
                target.fields[name][0],
                source.fields[name][0],
                path + (name,),
            )
        return out

    target_sub = target.subdtype
    if target_sub is not None:
        target_base, _ = target_sub
        source_base, _ = source.subdtype
        return _convert(values, target_base, source_base, path)

    if _needs_range_check(target, source):
        _check_range(values, target, path)

    if values.dtype == target:
        return values
    return values.astype(target, copy=False)

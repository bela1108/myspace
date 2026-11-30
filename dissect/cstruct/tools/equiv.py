"""Deterministic property testing for equivalent C-style declarations.

The checker is intended for generated declarations that should describe the
same on-disk format as a shorter, hand-maintained declaration.  It only
generates bounded, static structures: no pointers, unions, bit fields,
null-terminated arrays, or dynamic array sizes.

The two views are compared on three independent axes:

* member values in the parsed object;
* declaration identity (type graph, field offsets, sizes and type sharing);
* the actual byte ranges consumed from the input stream.

When a comparison fails, :func:`shrink_case` reduces the declaration to a
one-step-minimal counterexample using deterministic single reductions.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import io
import random
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from dissect.cstruct import cstruct
from dissect.cstruct.types import BaseArray, Structure

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence


PADDING_PREFIX = "__equiv_pad_"

PRIMITIVE_LAYOUT: dict[str, tuple[int, int]] = {
    "char": (1, 1),
    "int8": (1, 1),
    "int16": (2, 2),
    "int32": (4, 4),
    "int64": (8, 8),
    "uint8": (1, 1),
    "uint16": (2, 2),
    "uint32": (4, 4),
    "uint64": (8, 8),
}

# A conservative subset of aliases that are available in every cstruct instance.
BUILTIN_ALIASES: dict[str, str] = {
    "BYTE": "uint8",
    "CHAR": "char",
    "DWORD": "uint32",
    "INT": "int32",
    "LONG": "int32",
    "QWORD": "uint64",
    "SHORT": "int16",
    "UCHAR": "uint8",
    "UINT": "uint32",
    "ULONG": "uint32",
    "USHORT": "uint16",
    "WORD": "uint16",
    "int": "int32",
    "long": "int32",
    "short": "int16",
    "uchar": "uint8",
    "uint": "uint32",
    "ulong": "uint32",
    "ushort": "uint16",
}

SMALLER_PRIMITIVE: dict[str, str] = {
    "int16": "int8",
    "int32": "int16",
    "int64": "int32",
    "uint16": "uint8",
    "uint32": "uint16",
    "uint64": "uint32",
}


@dataclass(frozen=True)
class TypeUse:
    """A named type with zero or more C-order array dimensions."""

    name: str
    dims: tuple[int, ...] = ()


@dataclass(frozen=True)
class Field:
    """A structure field."""

    name: str
    type: TypeUse


@dataclass(frozen=True)
class Struct:
    """A named structure declaration."""

    name: str
    fields: tuple[Field, ...]


@dataclass(frozen=True)
class Alias:
    """A typedef declaration."""

    name: str
    target: TypeUse


@dataclass(frozen=True)
class Constant:
    """An integer constant used for one or more array dimensions."""

    name: str
    value: int


@dataclass(frozen=True)
class Case:
    """A complete declaration model."""

    structs: tuple[Struct, ...]
    aliases: tuple[Alias, ...]
    constants: tuple[Constant, ...]
    root: str
    align: bool = False

    def resolve(self, use: TypeUse) -> TypeUse:
        """Expand aliases in ``use`` to a primitive or structure type."""
        aliases = {alias.name: alias for alias in self.aliases}
        structs = {struct.name for struct in self.structs}
        seen = set()

        while True:
            if use.name in aliases:
                if use.name in seen:
                    raise ValueError(f"Cyclic typedef: {use.name}")
                seen.add(use.name)
                target = aliases[use.name].target
                use = TypeUse(target.name, use.dims + target.dims)
            elif use.name in BUILTIN_ALIASES:
                use = TypeUse(BUILTIN_ALIASES[use.name], use.dims)
            elif use.name in PRIMITIVE_LAYOUT or use.name in structs:
                return use
            else:
                raise ValueError(f"Unknown type: {use.name}")

    def constant_names(self) -> dict[int, str]:
        """Return the constant name for each value."""
        return {constant.value: constant.name for constant in self.constants}

    def complexity(self) -> tuple[int, ...]:
        """A deterministic ordering for shrinking, smallest first."""
        fields = sum(len(struct.fields) for struct in self.structs)
        dims = sum(len(field.type.dims) for struct in self.structs for field in struct.fields)
        dims += sum(len(alias.target.dims) for alias in self.aliases)
        leaves = sum(_leaf_count(self, field.type) for struct in self.structs for field in struct.fields)
        weight = sum(_type_weight(self, field.type) for struct in self.structs for field in struct.fields)
        rendered = len(render_short(self))
        return (
            leaves,
            fields,
            dims,
            len(self.aliases),
            len(self.structs),
            len(self.constants),
            weight,
            rendered,
            repr(self),
        )


@dataclass(frozen=True)
class LayoutField:
    """The independently calculated layout of one field."""

    name: str
    offset: int
    size: int


@dataclass(frozen=True)
class LayoutStruct:
    """The independently calculated layout of one structure."""

    name: str
    size: int
    alignment: int
    fields: tuple[LayoutField, ...]


@dataclass(frozen=True)
class Failure:
    """One failed comparison axis."""

    axis: str
    compiled: bool | None
    pattern: int | None
    detail: str


@dataclass(frozen=True)
class Comparison:
    """The result of comparing a short and expanded declaration."""

    failures: tuple[Failure, ...]

    @property
    def ok(self) -> bool:
        """Whether all compared axes are equal."""
        return not self.failures

    def describe(self) -> str:
        """Render a compact failure description."""
        return "\n".join(
            f"{failure.axis} (compiled={failure.compiled}, pattern={failure.pattern}): {failure.detail}"
            for failure in self.failures
        )


class TraceStream(io.BytesIO):
    """A BytesIO stream that records every actual read operation."""

    def __init__(self, data: bytes):
        super().__init__(data)
        self.reads: list[tuple[int, int, bytes]] = []

    def read(self, size: int = -1) -> bytes:
        offset = self.tell()
        data = super().read(size)
        self.reads.append((offset, size, data))
        return data

    def readinto(self, buffer: Any) -> int:
        offset = self.tell()
        written = super().readinto(buffer)
        self.reads.append((offset, len(buffer), bytes(memoryview(buffer)[:written])))
        return written


def canonical_read_trace(
    stream: TraceStream, skip_ranges: Sequence[tuple[int, int]] = ()
) -> tuple[tuple[int, bytes], ...]:
    """Collapse adjacent reads into the byte ranges that were actually consumed.

    Read grouping is an implementation detail: a compiler may read an array in
    one call while an explicit padded declaration reads it in smaller pieces.
    The canonical trace preserves offsets, order, overlap, re-reads and the
    actual bytes, while merging only contiguous calls.
    """
    ranges = _merge_ranges(skip_ranges)
    chunks: list[tuple[int, bytes]] = []

    def append(offset: int, data: bytes) -> None:
        if not data:
            return
        if chunks and chunks[-1][0] + len(chunks[-1][1]) == offset:
            previous_offset, previous_data = chunks[-1]
            chunks[-1] = (previous_offset, previous_data + data)
        else:
            chunks.append((offset, data))

    for offset, _, data in stream.reads:
        if not data:
            continue

        end = offset + len(data)
        cursor = offset
        for range_start, range_end in ranges:
            if range_end <= cursor:
                continue
            if range_start >= end:
                break
            if range_start > cursor:
                append(cursor, data[cursor - offset : range_start - offset])
            cursor = max(cursor, min(end, range_end))
        append(cursor, data[cursor - offset :])

    return tuple(chunks)


def _merge_ranges(ranges: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    merged: list[tuple[int, int]] = []
    for start, end in sorted(ranges):
        if end <= start:
            continue
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return tuple(merged)


def generate_cases(
    seed: int,
    count: int,
    *,
    max_fields: int = 4,
    max_array_rank: int = 3,
    max_array_size: int = 3,
) -> Iterator[Case]:
    """Generate ``count`` deterministic, legal and bounded declaration models."""
    if count < 0:
        raise ValueError("count must be non-negative")
    if max_fields < 1 or max_array_rank < 0 or max_array_size < 1:
        raise ValueError("bounds must describe at least one field and positive array dimensions")

    rng = random.Random(seed)
    for index in range(count):
        yield _generate_case(
            rng,
            index,
            max_fields=max_fields,
            max_array_rank=max_array_rank,
            max_array_size=max_array_size,
        )


def _generate_case(
    rng: random.Random,
    index: int,
    *,
    max_fields: int,
    max_array_rank: int,
    max_array_size: int,
) -> Case:
    primitives = tuple(PRIMITIVE_LAYOUT)
    alias_count = rng.randint(1, 3)
    aliases = []
    for alias_index in range(alias_count):
        targets = primitives + tuple(alias.name for alias in aliases)
        target_name = rng.choice(targets)
        available_rank = max_array_rank - _alias_rank(aliases, target_name)
        target_dims = _random_dims(rng, 0, min(1, available_rank), max_array_size)
        aliases.append(Alias(f"A{alias_index}", TypeUse(target_name, target_dims)))

    structs = []
    if rng.random() < 0.7 and max_fields > 1:
        inner_fields = tuple(
            Field(
                f"g{field_index}",
                TypeUse(
                    field_type := rng.choice(primitives + tuple(alias.name for alias in aliases)),
                    _random_dims(
                        rng,
                        0,
                        min(1, max_array_rank - _alias_rank(aliases, field_type)),
                        max_array_size,
                    ),
                ),
            )
            for field_index in range(rng.randint(1, 2))
        )
        structs.append(Struct("Inner", inner_fields))

    root_fields = []
    for field_index in range(rng.randint(1, max_fields)):
        roll = rng.random()
        if structs and roll < 0.25:
            base_name = structs[0].name
        elif aliases and roll < 0.6:
            base_name = rng.choice(aliases).name
        else:
            base_name = rng.choice(primitives)

        available_rank = max_array_rank - _alias_rank(aliases, base_name)
        rank = rng.randint(0, min(available_rank, 2))
        root_fields.append(Field(f"f{field_index}", TypeUse(base_name, _random_dims(rng, rank, rank, max_array_size))))

    root = Struct("Record", tuple(root_fields))
    structs.append(root)
    align = index % 3 == 0
    case = _normalize_case(Case(tuple(structs), tuple(aliases), (), root.name, align))
    validate_case(case)
    return case


def _random_dims(rng: random.Random, minimum_rank: int, maximum_rank: int, maximum_size: int) -> tuple[int, ...]:
    rank = rng.randint(minimum_rank, maximum_rank)
    return tuple(rng.randint(1, maximum_size) for _ in range(rank))


def _alias_rank(aliases: Sequence[Alias], name: str) -> int:
    rank = 0
    aliases_by_name = {alias.name: alias for alias in aliases}
    while name in aliases_by_name:
        alias = aliases_by_name[name]
        rank += len(alias.target.dims)
        name = alias.target.name
    return rank


def validate_case(case: Case) -> None:
    """Validate the deliberately small declaration language used by the tester."""
    if not case.structs:
        raise ValueError("a case needs at least one structure")

    struct_names = [struct.name for struct in case.structs]
    alias_names = [alias.name for alias in case.aliases]
    constant_names = [constant.name for constant in case.constants]
    definitions = struct_names + alias_names
    if len(definitions) != len(set(definitions)):
        raise ValueError("structure and typedef names must be unique")
    if len(constant_names) != len(set(constant_names)):
        raise ValueError("constant names must be unique")
    if case.root not in struct_names:
        raise ValueError(f"unknown root structure: {case.root}")

    for struct in case.structs:
        if not struct.fields:
            raise ValueError(f"structure {struct.name} has no fields")
        if len({field.name for field in struct.fields}) != len(struct.fields):
            raise ValueError(f"duplicate field name in {struct.name}")
        for field in struct.fields:
            if field.name.startswith(PADDING_PREFIX):
                raise ValueError(f"reserved field name: {field.name}")
            _validate_use(case, field.type)

    for alias in case.aliases:
        _validate_use(case, alias.target)

    for constant in case.constants:
        if constant.value < 1:
            raise ValueError("constant array dimensions must be positive")

    _layout_case(case)


def _validate_use(case: Case, use: TypeUse) -> None:
    if any(dim < 1 for dim in use.dims):
        raise ValueError("array dimensions must be positive")
    case.resolve(use)


def render_short(case: Case) -> str:
    """Render the compact declaration with typedefs and named dimensions."""
    constants = case.constant_names()
    blocks = []
    if case.constants:
        blocks.append("\n".join(f"#define {constant.name} {constant.value}" for constant in case.constants))

    for kind, value in _definition_order(case):
        if kind == "alias":
            alias: Alias = value
            blocks.append(
                f"typedef {alias.target.name} {alias.name}{_render_dims(alias.target.dims, constants, rewrite=False)};"
            )
        else:
            struct: Struct = value
            lines = [f"struct {struct.name} {{"]
            for field in struct.fields:
                dims = _render_dims(field.type.dims, constants, rewrite=False)
                lines.append(f"    {field.type.name} {field.name}{dims};")
            lines.append("};")
            blocks.append("\n".join(lines))

    return "\n\n".join(blocks)


def render_expanded(
    case: Case,
    *,
    expand_typedefs: bool = True,
    explicit_padding: bool = True,
    rewrite_constants: bool = True,
) -> str:
    """Render the mechanically expanded declaration.

    The default output expands typedefs, replaces named dimensions with
    equivalent expressions and turns implicit alignment into explicit padding.
    """
    constants = case.constant_names()
    blocks = []
    if not rewrite_constants and case.constants:
        blocks.append("\n".join(f"#define {constant.name} {constant.value}" for constant in case.constants))

    layout = _layout_case(case)
    for kind, value in _definition_order(case):
        if kind == "alias":
            if expand_typedefs:
                continue
            alias: Alias = value
            blocks.append(
                f"typedef {alias.target.name} {alias.name}"
                f"{_render_dims(alias.target.dims, constants, rewrite=rewrite_constants)};"
            )
            continue

        struct: Struct = value
        struct_layout = layout[struct.name]
        lines = [f"struct {struct.name} {{"]
        cursor = 0
        pad_index = 0
        for field, field_layout in zip(struct.fields, struct_layout.fields, strict=True):
            if explicit_padding and case.align and field_layout.offset > cursor:
                pad_size = field_layout.offset - cursor
                lines.append(_render_padding_field(struct.name, pad_index, pad_size, constants, rewrite_constants))
                pad_index += 1
                cursor = field_layout.offset

            type_use = case.resolve(field.type) if expand_typedefs else field.type
            dims = _render_dims(type_use.dims, constants, rewrite=rewrite_constants)
            lines.append(f"    {type_use.name} {field.name}{dims};")
            cursor += field_layout.size

        if explicit_padding and case.align and struct_layout.size > cursor:
            lines.append(
                _render_padding_field(struct.name, pad_index, struct_layout.size - cursor, constants, rewrite_constants)
            )

        lines.append("};")
        blocks.append("\n".join(lines))

    return "\n\n".join(blocks)


def _render_padding_field(
    struct_name: str, index: int, size: int, constants: dict[int, str], rewrite_constants: bool
) -> str:
    dims = _render_dims((size,), constants, rewrite=rewrite_constants) if size != 1 else ""
    return f"    uint8 {PADDING_PREFIX}{struct_name}_{index}{dims};"


def _render_dims(dims: Sequence[int], constants: dict[int, str], *, rewrite: bool) -> str:
    if rewrite:
        return "".join(f"[{_equivalent_dim(dim)}]" for dim in dims)
    return "".join(f"[{constants.get(dim, str(dim))}]" for dim in dims)


def _equivalent_dim(dim: int) -> str:
    return str(dim) if dim == 1 else f"(1 + {dim - 1})"


def _definition_order(case: Case) -> Iterator[tuple[str, Alias | Struct]]:
    definitions: dict[str, tuple[str, Alias | Struct]] = {}
    for alias in case.aliases:
        definitions[alias.name] = ("alias", alias)
    for struct in case.structs:
        if struct.name in definitions:
            raise ValueError(f"Duplicate definition: {struct.name}")
        definitions[struct.name] = ("struct", struct)

    order: list[str] = []
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(name: str) -> None:
        if name in visited or name not in definitions:
            return
        if name in visiting:
            raise ValueError(f"Cyclic definition: {name}")
        visiting.add(name)
        kind, value = definitions[name]
        if kind == "alias":
            visit(value.target.name)  # type: ignore[union-attr]
        else:
            for field in value.fields:  # type: ignore[union-attr]
                visit(field.type.name)
        visiting.remove(name)
        visited.add(name)
        order.append(name)

    for name in definitions:
        visit(name)

    for name in order:
        yield definitions[name]


def _layout_case(case: Case) -> dict[str, LayoutStruct]:
    structs = {struct.name: struct for struct in case.structs}
    memo: dict[str, LayoutStruct] = {}
    visiting: set[str] = set()

    def layout_named(name: str) -> LayoutStruct:
        if name in memo:
            return memo[name]
        if name in visiting:
            raise ValueError(f"Recursive structure: {name}")
        visiting.add(name)

        struct = structs[name]
        fields = []
        cursor = 0
        alignment = 1
        for field in struct.fields:
            size, field_alignment = layout_type(field.type)
            if case.align:
                cursor = _round_up(cursor, field_alignment)
            fields.append(LayoutField(field.name, cursor, size))
            cursor += size
            alignment = max(alignment, field_alignment)

        size = _round_up(cursor, alignment) if case.align else cursor
        result = LayoutStruct(name, size, alignment, tuple(fields))
        visiting.remove(name)
        memo[name] = result
        return result

    def layout_type(use: TypeUse) -> tuple[int, int]:
        resolved = case.resolve(use)
        if resolved.name in structs:
            base = layout_named(resolved.name)
            size, alignment = base.size, base.alignment
        else:
            size, alignment = PRIMITIVE_LAYOUT[resolved.name]

        for dim in resolved.dims:
            size *= dim
        return size, alignment

    for struct in case.structs:
        layout_named(struct.name)
    return memo


def _round_up(value: int, alignment: int) -> int:
    return value + (-value & (alignment - 1))


def _leaf_count(case: Case, use: TypeUse) -> int:
    resolved = case.resolve(use)
    count = 1
    for dim in resolved.dims:
        count *= dim
    return count


def _type_weight(case: Case, use: TypeUse) -> int:
    resolved = case.resolve(use)
    base = PRIMITIVE_LAYOUT[resolved.name][0] if resolved.name in PRIMITIVE_LAYOUT else 1
    return base * _leaf_count(case, use)


def compare_case(
    case: Case,
    *,
    seed: int = 0xC0FFEE,
    compiled_modes: Sequence[bool] = (True, False),
    data_patterns: int = 4,
    expand: Callable[[Case], str] = render_expanded,
    expanded_align: bool = False,
) -> Comparison:
    """Compare the short declaration with an expanded rendering of ``case``."""
    failures: list[Failure] = []
    try:
        validate_case(case)
        short_cdef = render_short(case)
        expanded_cdef = expand(case)
        expected_identity = _expected_identity(case)
        expected_size = _layout_case(case)[case.root].size
    except Exception as error:
        return Comparison((Failure("render", None, None, f"{type(error).__name__}: {error}"),))

    for compiled in compiled_modes:
        try:
            short_cs = cstruct().load(short_cdef, compiled=compiled, align=case.align)
            expanded_cs = cstruct().load(expanded_cdef, compiled=compiled, align=expanded_align)
        except Exception as error:
            failures.append(Failure("parse", compiled, None, f"{type(error).__name__}: {error}"))
            continue

        for side, cs in (("short", short_cs), ("expanded", expanded_cs)):
            actual_identity, identity_error = _safe_identity(case, cs)
            if identity_error is not None:
                failures.append(Failure("identity", compiled, None, f"{side}: {identity_error}"))
            elif actual_identity != expected_identity:
                failures.append(
                    Failure(
                        "identity",
                        compiled,
                        None,
                        f"{side}: {_first_difference(expected_identity, actual_identity)}",
                    )
                )

        for alias in case.aliases:
            try:
                expected_type = _expected_parsed_type(case, short_cs, case.resolve(alias.target))
                actual_type = short_cs.resolve(alias.name)
            except Exception as error:
                failures.append(Failure("identity", compiled, None, f"typedef {alias.name}: {error}"))
                continue
            if actual_type is not expected_type:
                failures.append(
                    Failure(
                        "identity",
                        compiled,
                        None,
                        f"typedef {alias.name} is not the same type object as {expected_type.__name__}",
                    )
                )

        root_short = getattr(short_cs, case.root, None)
        root_expanded = getattr(expanded_cs, case.root, None)
        if root_short is None or root_expanded is None:
            failures.append(Failure("parse", compiled, None, "root structure was not registered"))
            continue

        padding_ranges = _padding_ranges(root_expanded)

        for pattern in range(data_patterns):
            data = _data_pattern(case, seed, pattern, max(expected_size, 1))
            observations = []
            for side, root in (("short", root_short), ("expanded", root_expanded)):
                stream = TraceStream(data)
                try:
                    value = root(stream)
                except Exception as error:
                    failures.append(Failure("parse", compiled, pattern, f"{side}: {type(error).__name__}: {error}"))
                    observations.append(None)
                    continue

                observations.append(
                    (
                        _value_state(value),
                        canonical_read_trace(stream, padding_ranges),
                        stream.tell(),
                    )
                )

            if None in observations:
                continue

            short_value, short_trace, short_position = observations[0]
            expanded_value, expanded_trace, expanded_position = observations[1]
            if short_value != expanded_value:
                failures.append(Failure("members", compiled, pattern, _first_difference(short_value, expanded_value)))
            if short_trace != expanded_trace:
                failures.append(Failure("trace", compiled, pattern, _first_difference(short_trace, expanded_trace)))
            if short_position != expected_size:
                failures.append(
                    Failure(
                        "trace",
                        compiled,
                        pattern,
                        f"short consumed {short_position} bytes, expected {expected_size}",
                    )
                )
            if expanded_position != expected_size:
                failures.append(
                    Failure(
                        "trace",
                        compiled,
                        pattern,
                        f"expanded consumed {expanded_position} bytes, expected {expected_size}",
                    )
                )

    return Comparison(tuple(failures))


def _expected_parsed_type(case: Case, cs: cstruct, use: TypeUse) -> type:
    type_ = cs.resolve(use.name)
    for dim in reversed(use.dims):
        type_ = type_[dim]
    return type_


def _safe_identity(case: Case, cs: cstruct) -> tuple[Any, str | None]:
    try:
        return _parsed_identity(case, cs), None
    except Exception as error:
        return None, f"{type(error).__name__}: {error}"


def _expected_identity(case: Case) -> tuple[Any, ...]:
    layout = _layout_case(case)
    struct_names = {struct.name for struct in case.structs}
    result = []
    for struct in case.structs:
        struct_layout = layout[struct.name]
        fields = []
        sharing: dict[tuple[Any, ...], list[str]] = {}
        for field, field_layout in zip(struct.fields, struct_layout.fields, strict=True):
            resolved = case.resolve(field.type)
            signature = (
                "struct" if resolved.name in struct_names else "primitive",
                resolved.name,
                resolved.dims,
            )
            fields.append((field.name, signature, field_layout.offset, field_layout.size))
            sharing.setdefault(signature, []).append(field.name)

        result.append(
            (
                "struct",
                struct.name,
                struct_layout.size,
                tuple(fields),
                tuple(sorted(tuple(paths) for paths in sharing.values())),
            )
        )
    return tuple(result)


def _parsed_identity(case: Case, cs: cstruct) -> tuple[Any, ...]:
    result = []
    structs = {struct.name for struct in case.structs}
    for struct in case.structs:
        type_ = cs.resolve(struct.name)
        if not issubclass(type_, Structure):
            raise TypeError(f"{struct.name} is not a structure")

        fields = []
        sharing: dict[tuple[Any, ...], tuple[str, ...]] = {}
        for field in type_.__fields__:
            if field.name and field.name.startswith(PADDING_PREFIX):
                continue
            signature = _parsed_signature(field.type, structs)
            if field.type.__size__ is None:
                raise ValueError(f"field {field.name} is dynamic")
            fields.append((field.name, signature, field.offset, field.type.__size__))
            sharing[signature] = (*sharing.get(signature, ()), field.name)

        if type_.__size__ is None:
            raise ValueError(f"structure {struct.name} is dynamic")
        result.append(
            (
                "struct",
                type_.__name__,
                type_.__size__,
                tuple(fields),
                tuple(sorted(sharing.values())),
            )
        )
    return tuple(result)


def _parsed_signature(type_: type, structs: set[str]) -> tuple[Any, ...]:
    dims = []
    while issubclass(type_, BaseArray):
        count = type_.__num_entries__
        if not isinstance(count, int):
            raise TypeError("dynamic array dimension")
        dims.append(count)
        type_ = type_.__type__

    return ("struct" if type_.__name__ in structs else "primitive", type_.__name__, tuple(dims))


def _padding_ranges(type_: type, start: int = 0) -> tuple[tuple[int, int], ...]:
    """Return absolute byte ranges occupied by generated padding fields."""
    ranges: list[tuple[int, int]] = []

    def walk(current: type, base: int) -> None:
        if issubclass(current, Structure):
            for field in current.__fields__:
                field_start = base + (field.offset or 0)
                if field.name and field.name.startswith(PADDING_PREFIX):
                    ranges.append((field_start, field_start + (field.type.__size__ or 0)))
                else:
                    walk(field.type, field_start)
        elif issubclass(current, BaseArray):
            element = current.__type__
            count = current.__num_entries__
            if isinstance(count, int) and _contains_structure(element):
                for index in range(count):
                    walk(element, base + index * (element.__size__ or 0))

    walk(type_, start)
    return _merge_ranges(ranges)


def _contains_structure(type_: type) -> bool:
    while issubclass(type_, BaseArray):
        type_ = type_.__type__
    return issubclass(type_, Structure)


def _value_state(value: Any) -> Any:
    if isinstance(value, Structure):
        return (
            "struct",
            type(value).__name__,
            tuple(
                (name, _value_state(getattr(value, name)))
                for name in type(value).__members__
                if not name.startswith(PADDING_PREFIX)
            ),
        )
    if isinstance(value, list):
        return ("list", tuple(_value_state(item) for item in value))
    if isinstance(value, bytes):
        return ("bytes", bytes(value))
    if isinstance(value, str):
        return ("str", value)
    return (type(value).__name__, value)


def _first_difference(left: Any, right: Any) -> str:
    text_left = repr(left)
    text_right = repr(right)
    for index, (char_left, char_right) in enumerate(zip(text_left, text_right, strict=False)):
        if char_left != char_right:
            start = max(0, index - 60)
            return f"at {index}: {text_left[start : index + 80]!r} != {text_right[start : index + 80]!r}"
    return f"length {len(text_left)} != {len(text_right)}: {text_left[-120:]!r} != {text_right[-120:]!r}"


def _data_pattern(case: Case, seed: int, pattern: int, size: int) -> bytes:
    digest = hashlib.blake2b(repr(case).encode(), digest_size=8).digest()
    rng = random.Random(seed ^ int.from_bytes(digest, "little") ^ pattern)
    if pattern % 4 == 0:
        return rng.randbytes(size)
    if pattern % 4 == 1:
        return bytes(index & 0xFF for index in range(size))
    if pattern % 4 == 2:
        return bytes(size)
    return b"\xff" * size


def _normalize_case(case: Case) -> Case:
    """Drop definitions that are no longer reachable and rebuild used constants."""
    structs = {struct.name: struct for struct in case.structs}
    aliases = {alias.name: alias for alias in case.aliases}
    if case.root not in structs:
        raise ValueError(f"unknown root structure: {case.root}")

    reachable: set[str] = set()
    stack = [case.root]
    while stack:
        name = stack.pop()
        if name in reachable:
            continue
        reachable.add(name)
        if name in structs:
            stack.extend(field.type.name for field in structs[name].fields)
        elif name in aliases:
            stack.append(aliases[name].target.name)

    kept_structs = tuple(struct for struct in case.structs if struct.name in reachable)
    kept_aliases = tuple(alias for alias in case.aliases if alias.name in reachable)

    values = set()
    for struct in kept_structs:
        for field in struct.fields:
            values.update(dim for dim in field.type.dims if dim >= 2)
    for alias in kept_aliases:
        values.update(dim for dim in alias.target.dims if dim >= 2)

    existing = {constant.value: constant.name for constant in case.constants}
    constants = tuple(Constant(existing.get(value, f"LEN{value}"), value) for value in sorted(values))
    return replace(case, structs=kept_structs, aliases=kept_aliases, constants=constants)


def shrink_case(
    case: Case,
    predicate: Callable[[Case], bool],
    *,
    max_candidates: int = 4_000,
) -> Case:
    """Shrink a failing case to the smallest one-step-minimal counterexample.

    ``predicate`` must return ``True`` while the inconsistency is present.
    Candidates are explored in deterministic complexity order, so the returned
    declaration is the smallest failing one reachable by single reductions.
    """
    if not predicate(case):
        raise ValueError("the starting case does not fail")

    heap: list[tuple[tuple[int, ...], int, Case]] = []
    queued: set[Case] = {case}
    serial = 0

    def push(candidate: Case) -> None:
        nonlocal serial
        if candidate in queued or candidate.complexity() >= case.complexity():
            return
        queued.add(candidate)
        serial += 1
        heapq.heappush(heap, (candidate.complexity(), serial, candidate))

    for candidate in _reductions(case):
        push(candidate)

    explored = 0
    best = case
    while heap and explored < max_candidates:
        _, _, candidate = heapq.heappop(heap)
        explored += 1
        if candidate.complexity() < best.complexity() and predicate(candidate):
            best = candidate
        for reduced in _reductions(candidate):
            push(reduced)

    return best


def _reductions(case: Case) -> Iterator[Case]:
    seen: set[Case] = set()
    struct_names = {struct.name for struct in case.structs}

    def emit(candidate: Case) -> Iterator[Case]:
        try:
            normalized = _normalize_case(candidate)
            validate_case(normalized)
        except (TypeError, ValueError):
            return
        if normalized != case and normalized not in seen and normalized.complexity() < case.complexity():
            seen.add(normalized)
            yield normalized

    for struct_index, struct in enumerate(case.structs):
        if len(struct.fields) <= 1:
            continue
        for field_index in range(len(struct.fields)):
            fields = struct.fields[:field_index] + struct.fields[field_index + 1 :]
            structs = (*case.structs[:struct_index], replace(struct, fields=fields), *case.structs[struct_index + 1 :])
            yield from emit(replace(case, structs=structs))

    for struct_index, struct in enumerate(case.structs):
        for field_index, field in enumerate(struct.fields):
            if not field.type.dims:
                continue
            for dim_index, dim in enumerate(field.type.dims):
                dims = list(field.type.dims)
                if dim == 1:
                    dims.pop(dim_index)
                else:
                    dims[dim_index] = dim - 1
                new_field = replace(field, type=TypeUse(field.type.name, tuple(dims)))
                fields = (*struct.fields[:field_index], new_field, *struct.fields[field_index + 1 :])
                structs = (
                    *case.structs[:struct_index],
                    replace(struct, fields=fields),
                    *case.structs[struct_index + 1 :],
                )
                yield from emit(replace(case, structs=structs))

    for alias_index, alias in enumerate(case.aliases):
        if alias.target.dims:
            for dim_index, dim in enumerate(alias.target.dims):
                dims = list(alias.target.dims)
                if dim == 1:
                    dims.pop(dim_index)
                else:
                    dims[dim_index] = dim - 1
                target = TypeUse(alias.target.name, tuple(dims))
                aliases = (*case.aliases[:alias_index], replace(alias, target=target), *case.aliases[alias_index + 1 :])
                yield from emit(replace(case, aliases=aliases))

        aliases_by_name = {item.name: item for item in case.aliases}
        if alias.target.name in aliases_by_name:
            target_alias = aliases_by_name[alias.target.name]
            target = TypeUse(target_alias.target.name, alias.target.dims + target_alias.target.dims)
            aliases = (*case.aliases[:alias_index], replace(alias, target=target), *case.aliases[alias_index + 1 :])
            yield from emit(replace(case, aliases=aliases))

    for struct_index, struct in enumerate(case.structs):
        for field_index, field in enumerate(struct.fields):
            resolved = case.resolve(field.type)

            if resolved.name in SMALLER_PRIMITIVE:
                new_field = replace(field, type=TypeUse(SMALLER_PRIMITIVE[resolved.name], resolved.dims))
                fields = (*struct.fields[:field_index], new_field, *struct.fields[field_index + 1 :])
                structs = (
                    *case.structs[:struct_index],
                    replace(struct, fields=fields),
                    *case.structs[struct_index + 1 :],
                )
                yield from emit(replace(case, structs=structs))

            if resolved.name in struct_names:
                new_field = replace(field, type=TypeUse("uint8", resolved.dims))
                fields = (*struct.fields[:field_index], new_field, *struct.fields[field_index + 1 :])
                structs = (
                    *case.structs[:struct_index],
                    replace(struct, fields=fields),
                    *case.structs[struct_index + 1 :],
                )
                yield from emit(replace(case, structs=structs))

            if field.type != resolved:
                new_field = replace(field, type=resolved)
                fields = (*struct.fields[:field_index], new_field, *struct.fields[field_index + 1 :])
                structs = (
                    *case.structs[:struct_index],
                    replace(struct, fields=fields),
                    *case.structs[struct_index + 1 :],
                )
                yield from emit(replace(case, structs=structs))


def find_counterexample(
    case: Case,
    *,
    seed: int = 0xC0FFEE,
    compiled_modes: Sequence[bool] = (True, False),
    data_patterns: int = 4,
    expand: Callable[[Case], str] = render_expanded,
    expanded_align: bool = False,
) -> Case | None:
    """Return a shrunken counterexample, or ``None`` if the case is equivalent."""
    comparison = compare_case(
        case,
        seed=seed,
        compiled_modes=compiled_modes,
        data_patterns=data_patterns,
        expand=expand,
        expanded_align=expanded_align,
    )
    if comparison.ok:
        return None

    return shrink_case(
        case,
        lambda candidate: (
            not compare_case(
                candidate,
                seed=seed,
                compiled_modes=compiled_modes,
                data_patterns=data_patterns,
                expand=expand,
                expanded_align=expanded_align,
            ).ok
        ),
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Run the deterministic property test from the command line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=0xC0FFEE, help="deterministic generation seed")
    parser.add_argument("--cases", type=int, default=64, help="number of declarations to generate")
    parser.add_argument("--compiled", choices=("both", "compiled", "interpreted"), default="both")
    parser.add_argument("--max-fields", type=int, default=4)
    parser.add_argument("--max-array-rank", type=int, default=3)
    parser.add_argument("--max-array-size", type=int, default=3)
    args = parser.parse_args(argv)

    compiled_modes = {
        "both": (True, False),
        "compiled": (True,),
        "interpreted": (False,),
    }[args.compiled]

    for index, case in enumerate(
        generate_cases(
            args.seed,
            args.cases,
            max_fields=args.max_fields,
            max_array_rank=args.max_array_rank,
            max_array_size=args.max_array_size,
        )
    ):
        comparison = compare_case(case, compiled_modes=compiled_modes)
        if comparison.ok:
            continue

        minimal = find_counterexample(case, compiled_modes=compiled_modes)
        assert minimal is not None
        minimal_comparison = compare_case(minimal, compiled_modes=compiled_modes)
        print(f"case {index} failed with seed {args.seed}")
        print("\n--- shortest declaration ---")
        print(render_short(minimal))
        print("\n--- mismatches ---")
        print(minimal_comparison.describe())
        return 1

    print(f"{args.cases} declaration(s) passed (seed={args.seed}, compiled={args.compiled})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

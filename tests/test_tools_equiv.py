from __future__ import annotations

from dissect.cstruct import cstruct
from dissect.cstruct.tools import equiv
from dissect.cstruct.tools.equiv import Alias, Case, Constant, Field, Struct, TypeUse


def nested_array_case() -> Case:
    """A short declaration with typedefs, constants, alignment and nested arrays."""
    return Case(
        structs=(
            Struct(
                "Image",
                (
                    Field("tag", TypeUse("int")),
                    Field("grid", TypeUse("row", (2,))),
                    Field("tail", TypeUse("uint16")),
                ),
            ),
        ),
        aliases=(
            Alias("chunk", TypeUse("uint8", (3,))),
            Alias("row", TypeUse("chunk", (2,))),
        ),
        constants=(Constant("ROWS", 2), Constant("COLS", 3)),
        root="Image",
        align=True,
    )


def shadowed_alias_case() -> Case:
    """A typedef chain whose target is the builtin-shadowing ``int`` alias."""
    return Case(
        structs=(Struct("Shadow", (Field("value", TypeUse("shadow", (2,))),)),),
        aliases=(Alias("shadow", TypeUse("int")),),
        constants=(),
        root="Shadow",
    )


def test_generated_declarations_are_equivalent() -> None:
    """The fixed-seed generator only produces legal, bounded, equivalent pairs."""
    cases = list(equiv.generate_cases(0x5EED, 96))
    assert len(cases) == 96

    for case in cases:
        result = equiv.compare_case(case)
        assert result.ok, f"{equiv.render_short(case)}\n\n{result.describe()}"


def test_generation_is_deterministic() -> None:
    """The same seed renders exactly the same short declarations."""
    first = [equiv.render_short(case) for case in equiv.generate_cases(1234, 32)]
    second = [equiv.render_short(case) for case in equiv.generate_cases(1234, 32)]
    assert first == second


def test_generated_cases_are_legal_and_bounded() -> None:
    """Generation stays inside the configured field, rank and dimension bounds."""
    for case in equiv.generate_cases(99, 64, max_fields=3, max_array_rank=2, max_array_size=2):
        equiv.validate_case(case)
        assert len(case.structs[-1].fields) <= 3
        for struct in case.structs:
            for field in struct.fields:
                resolved = case.resolve(field.type)
                assert len(resolved.dims) <= 2
                assert all(dim <= 2 for dim in resolved.dims)

        short = equiv.render_short(case)
        assert "union" not in short
        assert ":" not in short


def test_nested_array_acceptance_sample() -> None:
    """Nested arrays survive typedef expansion, constant rewriting and explicit padding."""
    case = nested_array_case()
    short = equiv.render_short(case)
    expanded = equiv.render_expanded(case)

    assert "typedef uint8 chunk[COLS];" in short
    assert "typedef chunk row[ROWS];" in short
    assert "row grid[ROWS];" in short
    assert "uint8 grid[(1 + 1)][(1 + 1)][(1 + 2)];" in expanded
    assert "__equiv_pad_Image_0[(1 + 1)];" in expanded

    result = equiv.compare_case(case)
    assert result.ok, result.describe()


def test_alias_shadowing_acceptance_sample() -> None:
    """A typedef can shadow the Python builtin name while resolving to the cstruct alias."""
    case = shadowed_alias_case()
    short = equiv.render_short(case)
    expanded = equiv.render_expanded(case)

    assert "typedef int shadow;" in short
    assert "shadow value[2];" in short
    assert "typedef" not in expanded
    assert "int32 value[(1 + 1)];" in expanded

    parsed = cstruct().load(short)
    assert parsed.resolve("shadow") is parsed.int
    assert parsed.resolve("int") is parsed.int32
    assert parsed.Shadow.__members__["value"].type is parsed.int32[2]

    result = equiv.compare_case(case)
    assert result.ok, result.describe()


def test_member_and_identity_mismatches_are_reported_together() -> None:
    """A type-changing rewrite reports both value and declaration differences."""
    case = Case(
        structs=(Struct("Record", (Field("a", TypeUse("uint8")), Field("b", TypeUse("uint16")))),),
        aliases=(),
        constants=(),
        root="Record",
    )

    def wrong_expansion(value: Case) -> str:
        return equiv.render_expanded(value).replace("uint16 b", "int16 b")

    result = equiv.compare_case(case, expand=wrong_expansion, compiled_modes=(True,), data_patterns=4)
    axes = {failure.axis for failure in result.failures}
    assert "members" in axes
    assert "identity" in axes


def test_read_trace_merges_contiguous_reads_and_skips_padding() -> None:
    """Read grouping is canonicalized without hiding re-reads or non-contiguous reads."""
    split = equiv.TraceStream(b"abcdef")
    assert split.read(1) == b"a"
    assert split.read(5) == b"bcdef"

    whole = equiv.TraceStream(b"abcdef")
    assert whole.read(6) == b"abcdef"
    assert equiv.canonical_read_trace(split) == equiv.canonical_read_trace(whole)

    reread = equiv.TraceStream(b"abcdef")
    assert reread.read(3) == b"abc"
    assert reread.seek(0) == 0
    assert reread.read(3) == b"abc"
    assert equiv.canonical_read_trace(reread) != equiv.canonical_read_trace(whole)

    padding = equiv.TraceStream(b"abcdef")
    assert padding.read(6) == b"abcdef"
    assert equiv.canonical_read_trace(padding, ((2, 4),)) == ((0, b"ab"), (4, b"ef"))


def test_shrinker_returns_a_one_step_minimal_declaration() -> None:
    """A deliberately broken expansion shrinks to the single field that exposes it."""
    case = Case(
        structs=(
            Struct(
                "Record",
                (
                    Field("a", TypeUse("uint8")),
                    Field("b", TypeUse("uint16")),
                    Field("c", TypeUse("uint32")),
                ),
            ),
        ),
        aliases=(),
        constants=(),
        root="Record",
    )

    def broken_expansion(value: Case) -> str:
        return equiv.render_expanded(value).replace("uint32", "uint16", 1)

    minimal = equiv.find_counterexample(
        case,
        expand=broken_expansion,
        compiled_modes=(True,),
        data_patterns=1,
    )
    assert minimal is not None
    assert [field.name for field in minimal.structs[0].fields] == ["c"]

    for reduced in equiv._reductions(minimal):
        result = equiv.compare_case(
            reduced,
            expand=broken_expansion,
            compiled_modes=(True,),
            data_patterns=1,
        )
        assert result.ok


def test_cli_acceptance() -> None:
    """The module entry point is runnable with an explicit seed."""
    assert equiv.main(["--seed", "7", "--cases", "12", "--compiled", "both"]) == 0

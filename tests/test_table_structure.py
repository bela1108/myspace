import pytest

import bleach
from bleach.sanitizer import Cleaner
from bleach.table_structure import (
    TableStructureError,
    audit_table,
    check_table_structure,
    parse_table,
    parse_tables,
    table_signature,
)


SPANNING_TABLE = (
    '<table><tr><th colspan="2">Sales</th></tr>'
    "<tr><td>1</td><td>2</td></tr></table>"
)


def test_table_is_plain_text_by_default():
    cleaned = bleach.clean(SPANNING_TABLE)
    assert "<table>" not in cleaned
    assert cleaned.startswith("&lt;table&gt;")
    assert '&lt;th colspan="2"&gt;Sales&lt;/th&gt;' in cleaned


def test_approved_table_is_preserved():
    cleaned = bleach.clean(SPANNING_TABLE, table_structure=SPANNING_TABLE)
    assert cleaned == (
        '<table><tbody><tr><th colspan="2">Sales</th></tr>'
        "<tr><td>1</td><td>2</td></tr></tbody></table>"
    )


def test_same_text_different_cell_ownership_is_rejected():
    same_text = (
        "<table><tr><th>Sales</th><th>Sales</th></tr>"
        "<tr><td>1</td><td>2</td></tr></table>"
    )

    assert parse_table(SPANNING_TABLE).rows == parse_table(same_text).rows
    assert table_signature(SPANNING_TABLE) != table_signature(same_text)
    assert check_table_structure(SPANNING_TABLE, SPANNING_TABLE)
    assert not check_table_structure(same_text, SPANNING_TABLE)


def test_mismatching_table_falls_back_to_escaped_text():
    same_text = (
        "<table><tr><th>Sales</th><th>Sales</th></tr>"
        "<tr><td>1</td><td>2</td></tr></table>"
    )
    cleaned = bleach.clean(same_text, table_structure=SPANNING_TABLE)
    assert "<table>" not in cleaned
    assert cleaned.startswith("&lt;table&gt;")
    assert "Sales" in cleaned
    assert "&gt;1&lt;" in cleaned
    assert "&gt;2&lt;" in cleaned


def test_invalid_span_is_ambiguous_and_falls_back_even_when_stripping():
    dirty = '<table><tr><th colspan="many">Sales</th></tr></table>'
    with pytest.raises(TableStructureError):
        parse_table(dirty)

    result = audit_table(dirty, True)
    assert not result.ok

    cleaned = bleach.clean(dirty, table_structure=True, strip=True)
    assert cleaned.startswith("&lt;table&gt;")
    assert '&lt;th colspan="many"&gt;Sales&lt;/th&gt;' in cleaned


def test_rowspan_and_header_relations_are_in_the_grid():
    html = (
        '<table><thead><tr><th rowspan="2">Item</th>'
        '<th colspan="2">2024</th></tr><tr><th>Revenue</th><th>Cost</th></tr>'
        "</thead><tbody><tr><th>Widget</th><td>10</td><td>4</td></tr>"
        "</tbody></table>"
    )
    table = parse_table(html)
    assert table.rows == (
        ("Item", "2024", "2024"),
        ("Item", "Revenue", "Cost"),
        ("Widget", "10", "4"),
    )
    cells = {(cell.row, cell.column): cell for cell in table.cells}
    assert cells[(2, 1)].headers == ((0, 1), (1, 1), (2, 0))
    assert cells[(2, 2)].headers == ((0, 1), (1, 2), (2, 0))


def test_explicit_headers_attribute_uses_cell_ids():
    html = (
        '<table><tr><th id="name">Name</th><th id="amount">Amount</th></tr>'
        '<tr><td headers="amount">10</td><td headers="name">Widget</td></tr>'
        "</table>"
    )
    table = parse_table(html)
    cells = {cell.text: cell for cell in table.cells}
    assert cells["10"].headers == ((0, 1),)
    assert cells["Widget"].headers == ((0, 0),)


def test_explicit_header_ownership_is_compared():
    html = (
        '<table><tr><th id="a">A</th><th id="b">B</th></tr>'
        '<tr><td headers="b">1</td><td headers="a">2</td></tr></table>'
    )
    swapped = (
        '<table><tr><th id="a">A</th><th id="b">B</th></tr>'
        '<tr><td headers="a">1</td><td headers="b">2</td></tr></table>'
    )
    assert check_table_structure(html, html)
    assert not check_table_structure(swapped, html)


def test_plain_article_does_not_need_a_table_record():
    assert bleach.clean("<p>hello</p>", tags={"p"}, table_structure=True) == (
        "<p>hello</p>"
    )
    assert not audit_table("<p>hello</p>", SPANNING_TABLE).ok


@pytest.mark.parametrize(
    "record",
    [
        SPANNING_TABLE,
        parse_table(SPANNING_TABLE),
        parse_table(SPANNING_TABLE).to_record(),
        table_signature(SPANNING_TABLE),
    ],
)
def test_record_formats(record):
    assert check_table_structure(SPANNING_TABLE, record)


def test_row_record_is_normalized():
    html = "<table><tr><td>1</td><td>2</td></tr></table>"
    assert check_table_structure(html, {"rows": [[1, 2]]})
    assert not check_table_structure(html, {"rows": [[1], [2]]})


def test_multiple_tables_are_checked_in_order():
    approved = SPANNING_TABLE + "<table><tr><td>x</td></tr></table>"
    swapped = "<table><tr><td>x</td></tr></table>" + SPANNING_TABLE
    assert check_table_structure(approved, approved)
    assert not check_table_structure(swapped, approved)
    assert len(parse_tables(approved)) == 2


def test_cleaner_exposes_audit_result():
    cleaner = Cleaner(table_structure=SPANNING_TABLE)
    assert cleaner.clean(SPANNING_TABLE).startswith("<table>")
    assert cleaner.last_table_audit.ok

    cleaner.clean(SPANNING_TABLE.replace('colspan="2"', ""))
    assert not cleaner.last_table_audit.ok


def test_table_check_aliases_do_not_change_default_behavior():
    assert bleach.clean(SPANNING_TABLE, table_structure=False) == bleach.clean(
        SPANNING_TABLE
    )
    assert bleach.clean(SPANNING_TABLE, table_audit=SPANNING_TABLE).startswith(
        "<table>"
    )

Column Disclosure Contracts
===========================

An export should start from the columns SQLite will really return, not from the
column names in an application form.  :meth:`aiosqlite.Cursor.column_contract`
uses ``cursor.description`` for the result positions and the executed SQL for
provenance.  The query alias is only a display name.

Approved fields are declared on a connection.  They are never global, so two
connections can have different export permissions::

    import aiosqlite

    async with aiosqlite.connect("finance.db") as db:
        db.declare_columns(
            fields={
                "customer": "Customer name",
                "region": "Region",
                "balance": "Balance",
            }
        )

        cursor = await db.execute(
            """
            select customer as "Customer",
                   region as "Customer",
                   upper(customer) as "Normalized",
                   balance * 1.13 as "BalanceWithTax",
                   printf('%s', note) as "Memo",
                   note as "Internal"
            from accounts
            """
        )
        rows = await cursor.fetchall()
        contract = cursor.column_contract()

The duplicate ``Customer`` aliases remain separate positions.  A direct
reference to ``customer`` or ``region`` is confirmed.  Expressions derived
only from approved fields, such as ``upper(customer)``, are confirmed with
their provenance recorded in ``sources``.  A direct reference to ``note`` is
marked unapproved and is never exported.

``printf('%s', note)`` cannot be proven to use only approved fields.  It is
left unresolved.  The caller must dispose of it explicitly, either with a
policy callback or on the contract::

    contract.reject("Memo")

    # This raises UnresolvedColumnsError until every unresolved column has a
    # caller decision.
    with open("export.csv", "w", newline="") as output:
        contract.write_csv(output, rows)

The CSV contains only confirmed positions: ``Customer name``, ``Region``,
``Normalized``, and ``BalanceWithTax``.  ``Internal`` is unapproved and
``Memo`` was explicitly rejected.  Names that occur more than once cannot be
resolved by name; use the result index or the :class:`aiosqlite.ExportColumn`
returned by the contract.

``fetchone()``, ``fetchmany()``, ``fetchall()``, and async iteration keep their
existing behavior.  Tuples and custom ``row_factory`` values are unchanged;
the contract only reads them when asked to project or export confirmed values.
If a custom row object is not positional and not a mapping, pass a
``row_getter`` or a policy with ``row_getter=``.

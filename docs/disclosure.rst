Disclosure Accounting
=====================

Jinja can enforce a caller-defined limit on the number of *sensitive sources*
that appear in a rendered result.  This is useful for notification previews and
other segmented output where ordinary surrounding text should still be shown,
but only a small number of sensitive fields may be disclosed.

The feature is opt-in.  An environment without a ``disclosure`` policy behaves
exactly as before, including templates compiled before the policy existed.

Basic usage
-----------

Mark a value with :class:`jinja2.Sensitive`, and configure the environment with a
:class:`jinja2.DisclosureMeter`::

    from jinja2 import DisclosureMeter, Environment, Sensitive

    meter = DisclosureMeter(
        limit=2,
        after_limit="truncate",
        boundary="[disclosure limit]",
    )
    env = Environment(disclosure=meter)
    template = env.from_string(
        "Customer {{ customer.name }} / SSN {{ customer.ssn }} / "
        "phone {{ customer.phone }}"
    )
    template.render(
        customer={
            "name": "Ada",
            "ssn": Sensitive("123-45-6789", source="customer.ssn"),
            "phone": Sensitive("555-0100", source="customer.phone"),
        }
    )

The same source displayed twice consumes one slot.  Different source tokens are
counted separately.  A macro can emit several buffered fragments for one source;
they are all accounted to that source, while a later loop item gets its own slot.

Caller-declared fields
----------------------

Instead of wrapping every value, a caller can declare field names::

    meter = DisclosureMeter(
        limit=1,
        sensitive_fields={"ssn", "phone"},
        after_limit="continue",
        boundary="[more fields withheld]",
    )

The expression path (``user.ssn``, ``user.ssn|upper``) and its identifier tokens
are checked, so nested fields and filtered expressions are covered.  A
``classify(value, source_path)`` callback can provide custom classification.

Limit behavior
--------------

``after_limit`` controls what happens when a new sensitive source is denied:

``"continue"`` (default)
    Emit the configured boundary once, omit denied sensitive fragments, and keep
    rendering ordinary text and already-approved repeated sources.

``"truncate"``
    Emit the delivered prefix, then the boundary, and stop.  ``render`` returns
    that prefix and ``generate`` yields the same prefix chunks.

``"raise"``
    Raise :class:`jinja2.DisclosureLimitExceeded`.  The error contains the limit
    and source path, never the sensitive value.

``render``, ``render_async``, ``generate`` and ``generate_async`` all use the
same accounting implementation, but each call starts with a fresh session.

Low-level API
-------------

.. autoclass:: jinja2.DisclosureMeter
    :members:

.. autoclass:: jinja2.Sensitive
    :members:

.. autoclass:: jinja2.DisclosureLimitExceeded

Field sources and provenance
============================

Some interfaces accept a short client form and then normalize it internally:
``pre_load`` hooks add audit codes, ``load_default`` supplies defaults, or a
``Constant`` field replaces whatever the client sent.  For compliance flows,
"what is the value?" is only half of the question; the loader also needs to
know **where the value came from** before it may be persisted.

Marshmallow models this as an optional field source (provenance) layer.

The three sources
-----------------

.. code-block:: python

    from marshmallow import Source

    Source.INPUT     # value was submitted in the request payload
    Source.CONSTANT  # value was supplied internally (hook, default, Constant)
    Source.DERIVED   # value was computed from other loaded fields


Tracking is opt-in
------------------

Set ``Meta.track_sources`` or pass ``return_sources=True`` to ``load``.  The
result is a :class:`~marshmallow.provenance.SourcedDict`: a real ``dict`` with
an extra ``sources`` mapping, so existing code can keep treating it as a
mapping.

.. code-block:: python

    from marshmallow import Schema, Source, fields, pre_load


    class ComplianceSchema(Schema):
        class Meta:
            track_sources = True

        applicant = fields.Str(required=True)
        approval_code = fields.Str(allowed_sources=Source.CONSTANT)

        @pre_load
        def fill_internal_fields(self, data, **kwargs):
            data = dict(data)
            data.setdefault("approval_code", "AP-42")
            return data


    loaded = ComplianceSchema().load({"applicant": "Alice"})
    loaded["approval_code"]  # 'AP-42'
    loaded.source_of("approval_code").source  # Source.CONSTANT

``source_of`` returns a :class:`~marshmallow.provenance.FieldSource`, which also
records the declared field name, the external ``data_key``, the final internal
key, and the original key when a hook renamed the value.

Declarative source policies
---------------------------

Pass ``allowed_sources`` to a field, or declare a schema-wide mapping.  No
custom ``Validator`` subclass is needed, and the policy is enforced even when
the caller does not request provenance in the result.

.. code-block:: python

    class ComplianceSchema(Schema):
        class Meta:
            source_policy = {"approval_code": (Source.CONSTANT,)}

        applicant = fields.Str(required=True)
        approval_code = fields.Str()


Two equal values, different origins
-----------------------------------

The two requests below produce the same final ``approval_code`` value, but only
the second one may be persisted:

.. code-block:: python

    client_request = {"applicant": "Alice", "approval_code": "AP-42"}
    normalized_request = {"applicant": "Alice"}  # hook fills in "AP-42"

    ComplianceSchema().validate(client_request)
    # {'approval_code': ["Field may not be loaded from 'input' source. ..."]}

    loaded = ComplianceSchema().load(normalized_request)
    # {'applicant': 'Alice', 'approval_code': 'AP-42'}
    # loaded.source_of("approval_code").source is Source.CONSTANT

The rejection message names the actual source and the allowed sources, so the
same value is accepted when a normalization hook (an internal constant) supplies
it rather than the client.

Tagging hook-produced values
----------------------------

Values newly added by ``pre_load`` default to ``Source.CONSTANT`` and values
added by ``post_load`` default to ``Source.DERIVED``.  When a hook computes a
value and needs to say so explicitly, wrap it in
:class:`~marshmallow.provenance.SourcedValue`:

.. code-block:: python

    from marshmallow import SourcedValue

    data["risk_level"] = SourcedValue("low", Source.DERIVED)

A field can also declare its own intrinsic source with
``fields.Str(source=Source.DERIVED)``.  ``fields.Constant`` is always recorded
as ``Source.CONSTANT``.

Nested schemas and renames
--------------------------

Nested results are themselves ``SourcedDict`` objects, so provenance is
available at every level.  Key renames performed by any number of
``pre_load``/``post_load`` hooks are followed by comparing the submitted keys
with the keys handed to deserialization; a renamed input value keeps
``Source.INPUT`` and records the original key in ``FieldSource.origin``.

.. code-block:: python

    class ComplianceSchema(Schema):
        class Meta:
            track_sources = True

        approval_code = fields.Str(
            allowed_sources=Source.INPUT,
            data_key="final_code",
            attribute="internal_code",
        )

        @pre_load
        def rename(self, data, **kwargs):
            data = dict(data)
            data["final_code"] = data.pop("client_code")
            return data


    loaded = ComplianceSchema().load({"client_code": "AP-42"})
    provenance = loaded.source_of("internal_code")
    # Source.INPUT, data_key='final_code', origin='client_code'

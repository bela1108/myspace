Library usage
#############

Use the :py:class:`~pcapng.scanner.FileScanner` class to iterate over blocks
in a pcap-ng archive file, like this:

.. code-block:: python

    from pcapng import FileScanner

    with open('/tmp/mycapture.pcap') as fp:
        scanner = FileScanner(fp)
        for block in scanner:
            pass  # do something with the block...

Block types can be checked against blocks in :py:mod:`pcapng.blocks`.


Private blocks from multiple organizations
----------------------------------------

When a capture (or several captures) contains private blocks emitted by
different organizations, :py:mod:`pcapng.private` provides a *read-only*
parser that links independently registered private-code specifications to
the records that follow them and keeps a source index of every
explanatory registration block.

Specifications are keyed by ``(organization, numeric code)``.  An
organization is identified by its IANA Private Enterprise Number (PEN)
or a stable textual id.  Only organizations passed in the authorization
allowlist have their registration blocks decoded and applied; every other
private block (including unknown block types) stays available as the
original :py:class:`~pcapng.blocks.UnknownBlock` with its raw bytes
preserved.

Registrations are section scoped: a new Section Header Block resets the
active registry, so a specification registered in one section never
annotates records in a later section unless it is registered again there.
If two organizations use the same numeric code, a record is only
annotated by the specification registered by its own organization; the
other organization's description is never borrowed.

Index a file (or a file-like stream) with :func:`~pcapng.private.index_file`
or :func:`~pcapng.private.index_stream`:

.. code-block:: python

    from pcapng.private import index_file

    result = index_file(
        "organizations.pcapng",
        authorized_orgs=[1001, "Alpha-Agency"],  # PENs and/or ids
    )

    for source in result.source_index:          # every registration source
        print(source.source_id, source.section, source.stream_index,
              source.org_label, hex(source.code), source.offset)

    for annotation in result.annotations:      # records explained by a spec
        print(annotation.organization.label, hex(annotation.code),
              annotation.description)
        print("  record block #%s <- registration %s"
              % (annotation.record.stream_index, annotation.source.source_id))

    for preserved in result.preserved:        # unknown / unauthorized raw blocks
        print(preserved.reason, preserved.block_type, preserved.data_hex)

The returned :class:`~pcapng.private.PrivateAnalysis` is JSON serializable
via ``result.to_dict()`` and can merge several sources with
:func:`~pcapng.private.index_sources`.  A standalone, independently
registered catalog can be supplied through ``initial_specs``; the
``examples/dump_private_index.py`` script builds a self-contained
multi-organization demo and prints the same report.

Name resolution provenance
##########################

The Name Resolution Block (NRB) stores address-to-name mappings, but the
pcapng specification gives the block no timestamp of its own. Because blocks
can be appended to a capture file at any time, a name sitting in an NRB only
proves that *somebody* made the association at *some* point. It does not, on
its own, prove that the name was known while the packets were being captured.

:py:mod:`pcapng.nameres` keeps each source of name information separate so
that later edits cannot be silently promoted to capture-time ownership:

- :class:`~pcapng.nameres.NameSource` records one address/name assertion, its
  source coordinates (section and NRB ordinal, or a testimony reference), and
  the :class:`~pcapng.nameres.ValidityWindow` documented for it.
- A :class:`~pcapng.nameres.ValidityWindow` with unknown bounds (the default)
  represents an edit with no recorded time. Such a name is retained but can
  never cover any specific moment, so it is never back-dated into the capture
  window.
- A source flagged ``recorded_after_capture`` stays usable for retrieval but
  is excluded from every capture-time conclusion, even if someone annotated
  it with a broad time window.
- :class:`~pcapng.nameres.NameResolutionIndex` preserves disagreements: when
  two sources give different names for one address, both names and their full
  provenance remain available. Independent, contemporaneous testimony is
  admissible on its own and is not cancelled by a conflicting later NRB.

Example: an NRB is pasted into the file during later review (edit time
unknown), while an investigator note recorded during the acquisition names the
same address differently.

.. code-block:: python

    import datetime as dt
    from pcapng import FileScanner
    from pcapng.blocks import NameResolution
    from pcapng.nameres import NameResolutionIndex, ValidityWindow

    capture_moment = dt.datetime(2026, 11, 1, 9, 30)
    index = NameResolutionIndex()

    with open("incident.pcapng", "rb") as fp:
        for block in FileScanner(fp):
            if isinstance(block, NameResolution) and block_appended_later:
                # No edit timestamp is available for this block.
                index.add_nrb(block, recorded_after_capture=True)

    index.add_testimony(
        "203.0.113.7",
        "field-name.example",
        "investigator-note-2026-11-01",
        window=ValidityWindow(
            dt.datetime(2026, 11, 1, 9),
            dt.datetime(2026, 11, 1, 10),
        ),
    )

    # Everything the evidence calls the address, including the pasted name.
    index.names_for("203.0.113.7")

    # Only names documented as known while packets were captured.
    index.names_known_at("203.0.113.7", capture_moment)

    # Conservative answer: independent sources valid at capture time.
    index.independent_names_known_at("203.0.113.7", capture_moment)

    # Names kept for search/retrieval, not for proving ownership.
    index.retrieval_names("203.0.113.7")

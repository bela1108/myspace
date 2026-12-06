import datetime as dt
import io

import pytest

import pcapng.blocks as blocks
from pcapng import FileScanner, FileWriter
from pcapng.nameres import (
    SOURCE_NRB,
    SOURCE_TESTIMONY,
    NameResolutionIndex,
    NameSource,
    ValidityWindow,
)


CAPTURE_START = dt.datetime(2026, 11, 1, 9, 0, 0)
CAPTURE_END = dt.datetime(2026, 11, 1, 10, 0, 0)
CAPTURE_MOMENT = dt.datetime(2026, 11, 1, 9, 30, 0)
EDIT_MOMENT = dt.datetime(2026, 11, 20, 14, 0, 0)
ADDRESS = "198.51.100.23"
EARLY_NAME = "early.example.net"
LATE_NAME = "later-pasted.example.org"


def _nrb(section, address, names, comment=None):
    options = {"opt_comment": comment} if comment else None
    return section.new_member(
        blocks.NameResolution,
        records=[
            {
                "type": 1,
                "address": address,
                "names": list(names),
            }
        ],
        options=options,
    )


def _capture_with_two_nrbs():
    """
    Build a pcapng byte stream with two NRBs for the same address:
    the first is part of the original capture, the second models an NRB
    appended during later analysis (the file format permits appending blocks).
    """
    shb = blocks.SectionHeader()
    shb.new_member(blocks.InterfaceDescription, link_type=1)
    stream = io.BytesIO()
    writer = FileWriter(stream, shb)

    original_nrb = _nrb(
        shb, ADDRESS, [EARLY_NAME], comment="resolved during acquisition"
    )
    writer.write_block(original_nrb)

    appended_nrb = _nrb(
        shb, ADDRESS, [LATE_NAME], comment="added during post-incident review"
    )
    writer.write_block(appended_nrb)

    stream.seek(0)
    parsed = [b for b in FileScanner(stream) if isinstance(b, blocks.NameResolution)]
    assert len(parsed) == 2
    return parsed


class TestValidityWindow:
    def test_empty_window_covers_no_moment(self):
        window = ValidityWindow()
        assert not window.covers(CAPTURE_MOMENT)
        assert not window.covers(None)

    def test_bounded_window(self):
        window = ValidityWindow(start=CAPTURE_START, end=CAPTURE_END)
        assert window.covers(CAPTURE_MOMENT)
        assert not window.covers(EDIT_MOMENT)
        # Bounds are inclusive.
        assert window.covers(CAPTURE_START)
        assert window.covers(CAPTURE_END)

    def test_open_ended_window(self):
        window = ValidityWindow(start=CAPTURE_START)
        assert window.covers(EDIT_MOMENT)
        assert not window.covers(dt.datetime(2026, 10, 31))

    def test_rejects_inverted_bounds(self):
        with pytest.raises(ValueError):
            ValidityWindow(start=CAPTURE_END, end=CAPTURE_START)

    def test_equality(self):
        assert ValidityWindow(CAPTURE_START, CAPTURE_END) == ValidityWindow(
            CAPTURE_START, CAPTURE_END
        )


class TestNameSource:
    def test_testimony_defaults_to_independent(self):
        source = NameSource(
            ADDRESS,
            EARLY_NAME,
            SOURCE_TESTIMONY,
            "witness-statement-7",
            window=ValidityWindow(CAPTURE_START, CAPTURE_END),
        )
        assert source.independent is True
        assert source.known_at(CAPTURE_MOMENT) is True

    def test_post_capture_source_never_known_at_capture(self):
        # Even if someone annotates a broad window on the appended block, the
        # recorded_after_capture flag forbids back-dating the name.
        source = NameSource(
            ADDRESS,
            LATE_NAME,
            SOURCE_NRB,
            "section 0, nrb block 2",
            window=ValidityWindow(CAPTURE_START, EDIT_MOMENT),
            recorded_after_capture=True,
            independent=False,
        )
        assert source.known_at(CAPTURE_MOMENT) is False
        assert source.known_at(EDIT_MOMENT) is False

    def test_undated_source_cannot_establish_any_moment(self):
        source = NameSource(
            ADDRESS, LATE_NAME, SOURCE_NRB, "section 0, nrb block 2"
        )
        assert source.window == ValidityWindow()
        assert source.known_at(CAPTURE_MOMENT) is False
        assert source.known_at(EDIT_MOMENT) is False

    def test_unknown_source_kind_rejected(self):
        with pytest.raises(ValueError):
            NameSource(ADDRESS, EARLY_NAME, "rumour", "nowhere")


class TestNameResolutionIndex:
    def _build_index(self):
        original_nrb, appended_nrb = _capture_with_two_nrbs()
        index = NameResolutionIndex()

        # The first NRB is part of the original capture and covers the
        # acquisition window.
        index.add_nrb(
            original_nrb,
            section_index=0,
            block_index=3,
            window=ValidityWindow(CAPTURE_START, CAPTURE_END),
        )

        # The second NRB was pasted in later; the edit has no precise
        # timestamp, which is represented by an empty window plus the
        # explicit post-capture flag.
        index.add_nrb(
            appended_nrb,
            section_index=0,
            block_index=4,
            recorded_after_capture=True,
            detail={"edit_time_known": False},
        )

        # An independent, contemporaneous statement names the address
        # differently from the later-pasted NRB.
        index.add_testimony(
            ADDRESS,
            EARLY_NAME,
            "investigator-note-2026-11-01",
            window=ValidityWindow(CAPTURE_START, CAPTURE_END),
        )
        return index

    def test_source_coordinates_are_preserved(self):
        index = self._build_index()
        refs = {s.source_ref for s in index.sources_for(ADDRESS)}
        assert refs == {
            "section 0, nrb block 3",
            "section 0, nrb block 4",
            "investigator-note-2026-11-01",
        }
        appended = [
            s
            for s in index.sources_for(ADDRESS)
            if s.source_ref == "section 0, nrb block 4"
        ][0]
        assert appended.recorded_after_capture is True
        assert appended.independent is False
        assert appended.detail["edit_time_known"] is False

    def test_conflicting_names_are_both_retained(self):
        index = self._build_index()
        # Both names remain searchable in the combined evidence.
        assert index.names_for(ADDRESS) == [EARLY_NAME, LATE_NAME]

        conflicts = index.conflicts_for(ADDRESS)
        assert set(conflicts) == {EARLY_NAME, LATE_NAME}
        assert all(
            source.name == LATE_NAME for source in conflicts[LATE_NAME]
        )
        assert {
            source.source_kind for source in conflicts[EARLY_NAME]
        } == {SOURCE_NRB, SOURCE_TESTIMONY}

    def test_later_name_is_retrieval_only_not_capture_ownership(self):
        index = self._build_index()

        # The pasted name stays available for retrieval ...
        assert LATE_NAME in index.retrieval_names(ADDRESS)

        # ... but can never be presented as a name known at capture time.
        known = index.names_known_at(ADDRESS, CAPTURE_MOMENT)
        assert LATE_NAME not in known
        assert EARLY_NAME in known

        independent = index.independent_names_known_at(ADDRESS, CAPTURE_MOMENT)
        assert independent == [EARLY_NAME]

    def test_early_testimony_is_independently_admissible(self):
        index = NameResolutionIndex()
        # Only the later, undated NRB exists in the file, plus independent
        # testimony. The testimony must establish the early name on its own.
        _, appended_nrb = _capture_with_two_nrbs()
        index.add_nrb(
            appended_nrb,
            section_index=0,
            block_index=4,
            recorded_after_capture=True,
        )
        index.add_testimony(
            ADDRESS,
            EARLY_NAME,
            "investigator-note-2026-11-01",
            window=ValidityWindow(CAPTURE_START, CAPTURE_END),
        )

        assert index.independent_names_known_at(ADDRESS, CAPTURE_MOMENT) == [
            EARLY_NAME
        ]
        assert index.names_known_at(ADDRESS, CAPTURE_MOMENT) == [EARLY_NAME]
        assert index.retrieval_names(ADDRESS) == [LATE_NAME]

    def test_undated_edit_without_flag_stays_unprovable(self):
        # If we only know the block was edited but have neither timestamp nor
        # an explicit post-capture confirmation, the name is retained but the
        # empty window keeps it out of every capture-time conclusion.
        _, appended_nrb = _capture_with_two_nrbs()
        index = NameResolutionIndex()
        index.add_nrb(appended_nrb, section_index=0)

        assert index.names_for(ADDRESS) == [LATE_NAME]
        assert index.names_known_at(ADDRESS, CAPTURE_MOMENT) == []
        assert index.independent_names_known_at(ADDRESS, CAPTURE_MOMENT) == []
        assert index.retrieval_names(ADDRESS) == [LATE_NAME]

    def test_auto_generated_nrb_coordinates(self):
        original_nrb, appended_nrb = _capture_with_two_nrbs()
        index = NameResolutionIndex()
        index.add_nrb(original_nrb)
        index.add_nrb(appended_nrb, recorded_after_capture=True)

        refs = [s.source_ref for s in index.sources_for(ADDRESS)]
        assert refs == [
            "section 0, nrb block 1",
            "section 0, nrb block 2",
        ]

    def test_add_rejects_wrong_type(self):
        index = NameResolutionIndex()
        with pytest.raises(TypeError):
            index.add({"address": ADDRESS, "name": EARLY_NAME})

    def test_add_nrb_rejects_wrong_block_type(self):
        index = NameResolutionIndex()
        with pytest.raises(TypeError):
            index.add_nrb("not a block")

    def test_container_interface(self):
        index = self._build_index()
        assert ADDRESS in index
        assert "203.0.113.99" not in index
        assert len(index) == 1
        assert list(index) == [ADDRESS]
        assert index.sources_for("203.0.113.99") == []

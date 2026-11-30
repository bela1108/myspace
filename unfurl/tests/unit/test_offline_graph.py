import unittest

from unfurl.offline_graph import (
    LicensedEvidence,
    OfflineHypothesisGraph,
    build_offline_hypothesis_graph,
    query_offline_graph,
)


def build_virtual_url_graph():
    graph = OfflineHypothesisGraph(address_field="https://example.test/resolve?addr=4f22017a003b")
    graph.declare_hypothesis(
        "device-interpretation",
        description="The addr query field is a stable device identifier.",
        mutex_group="addr-field-meaning")
    graph.declare_hypothesis(
        "session-interpretation",
        description="The addr query field is a per-session identifier.",
        mutex_group="addr-field-meaning")

    graph.declare_evidence(
        "device-license-card",
        source="local-manual/device-card.json",
        license_id="investigation-device-reference",
        allowed_scopes={"field:https://example.test/resolve?addr=4f22017a003b", "label:device-label"})
    graph.declare_evidence(
        "session-license-card",
        source="local-manual/session-card.json",
        license_id="investigation-session-reference",
        allowed_scopes={"field:https://example.test/resolve?addr=4f22017a003b", "label:session-label"})

    graph.add_observation(
        observation_id="syntax-presence",
        label="addr-field-present",
        hypotheses={"device-interpretation", "session-interpretation"})
    graph.add_observation(
        observation_id="device-label",
        label="device-label",
        hypotheses={"device-interpretation"},
        evidence_ids={"device-license-card"})
    graph.add_observation(
        observation_id="session-label",
        label="session-label",
        hypotheses={"session-interpretation"},
        evidence_ids={"session-license-card"})
    return graph


class TestOfflineHypothesisGraph(unittest.TestCase):

    def test_small_virtual_url_graph_has_common_and_dependent_labels(self):
        graph = build_virtual_url_graph()
        licenses = {"investigation-device-reference", "investigation-session-reference"}
        result = query_offline_graph(graph, licenses=licenses)

        self.assertEqual(["addr-field-present"], result["common_labels"])
        self.assertEqual({
            "device-interpretation": ["device-label"],
            "session-interpretation": ["session-label"],
        }, result["hypothesis_dependent_labels"])
        self.assertEqual({
            "syntax-presence": ["device-interpretation", "session-interpretation"],
            "device-label": ["device-interpretation"],
            "session-label": ["session-interpretation"],
        }, result["observations"])

    def test_each_downstream_view_contains_one_interpretation(self):
        graph = build_virtual_url_graph()
        licenses = {"investigation-device-reference", "investigation-session-reference"}

        device_view = graph.view("device-interpretation", licenses=licenses)
        session_view = graph.view("session-interpretation", licenses=licenses)

        self.assertEqual(["addr-field-present", "device-label"], device_view["labels"])
        self.assertEqual(["addr-field-present", "session-label"], session_view["labels"])
        self.assertTrue(all(edge["hypothesis"] == "device-interpretation"
                            for edge in device_view["edges"]))
        self.assertTrue(all(edge["hypothesis"] == "session-interpretation"
                            for edge in session_view["edges"]))
        self.assertNotIn("session-label", device_view["labels"])
        self.assertNotIn("device-label", session_view["labels"])

    def test_unlicensed_external_corroboration_fails_closed(self):
        graph = build_virtual_url_graph()

        self.assertEqual([], graph.interpretations_for_observation("device-label", licenses=set()))
        self.assertEqual([], graph.interpretations_for_observation(
            "device-label", licenses={"investigation-session-reference"}))
        self.assertEqual(
            ["device-interpretation"],
            graph.interpretations_for_observation(
                "device-label", licenses={"investigation-device-reference"}))

    def test_evidence_requires_declared_license_and_scope(self):
        with self.assertRaises(ValueError):
            LicensedEvidence(
                evidence_id="no-license",
                source="local-manual/card.json",
                license_id="",
                allowed_scopes={"global"})

        graph = build_virtual_url_graph()
        graph.declare_evidence(
            "wrong-scope-card",
            source="local-manual/wrong-scope.json",
            license_id="other-license",
            allowed_scopes={"label:unrelated-label"})
        graph.add_observation(
            observation_id="out-of-scope-device-label",
            label="other-device-label",
            hypotheses={"device-interpretation"},
            evidence_ids={"wrong-scope-card"})

        self.assertEqual([], graph.interpretations_for_observation(
            "out-of-scope-device-label", licenses={"other-license"}))

    def test_mutex_group_is_declared_before_observations_use_it(self):
        graph = build_virtual_url_graph()

        self.assertTrue(graph.are_mutex("device-interpretation", "session-interpretation"))
        with self.assertRaises(ValueError):
            graph.add_observation(
                observation_id="unknown-hypothesis",
                label="bad-label",
                hypotheses={"not-declared"})

    def test_explicit_conflicts_are_reciprocal(self):
        graph = OfflineHypothesisGraph(address_field="addr")
        graph.declare_hypothesis("primary", conflicts={"alternate"})
        graph.declare_hypothesis("alternate")

        self.assertTrue(graph.are_mutex("primary", "alternate"))
        self.assertTrue(graph.are_mutex("alternate", "primary"))

    def test_dictionary_builder_accepts_a_declarative_virtual_graph(self):
        graph = build_offline_hypothesis_graph(
            address_field="https://example.test/resolve?addr=4f22017a003b",
            mutex_group="addr-field-meaning",
            hypotheses=[
                {"hypothesis_id": "device-interpretation"},
                {"hypothesis_id": "session-interpretation"},
            ],
            evidence=[
                {
                    "evidence_id": "device-license-card",
                    "source": "local-manual/device-card.json",
                    "license_id": "investigation-device-reference",
                    "allowed_scopes": {"global"},
                },
            ],
            observations=[
                {
                    "observation_id": "syntax-presence",
                    "label": "addr-field-present",
                    "hypotheses": {"device-interpretation", "session-interpretation"},
                },
                {
                    "observation_id": "device-label",
                    "label": "device-label",
                    "hypotheses": {"device-interpretation"},
                    "evidence_ids": {"device-license-card"},
                },
            ])

        self.assertEqual(["addr-field-present"], graph.common_labels(
            licenses={"investigation-device-reference"}))
        self.assertEqual(["addr-field-present", "device-label"], graph.labels_for_hypothesis(
            "device-interpretation", licenses={"investigation-device-reference"}))
        self.assertEqual(["addr-field-present"], graph.labels_for_hypothesis(
            "session-interpretation", licenses={"investigation-device-reference"}))


if __name__ == "__main__":
    unittest.main()

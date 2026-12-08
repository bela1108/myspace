import unittest

from datasketch import EvidenceDeduper, EvidenceRecord, ObservationState as S, jaccard


def make_deduper():
    deduper = EvidenceDeduper()
    deduper.add_many([
        EvidenceRecord('a', {1, 2, 3}),
        EvidenceRecord('b', {1, 2, 3}),  # exact signature duplicate of a
        EvidenceRecord('c', {3, 4, 5}),
        EvidenceRecord('d', {9, 8, 7}),
        EvidenceRecord('oe1', frozenset(), S.OBSERVED_EMPTY),
        EvidenceRecord('oe2', frozenset(), S.OBSERVED_EMPTY),
        EvidenceRecord('nc1', None, S.NOT_COLLECTED),
        EvidenceRecord('nc2', None, S.NOT_COLLECTED),
        EvidenceRecord('fe1', frozenset(), S.FILTERED_EMPTY),
        EvidenceRecord('fe2', frozenset(), S.FILTERED_EMPTY),
    ])
    return deduper


class TestObservationState(unittest.TestCase):
    def test_three_no_term_states_are_distinct(self):
        self.assertNotEqual(S.OBSERVED_EMPTY, S.NOT_COLLECTED)
        self.assertNotEqual(S.OBSERVED_EMPTY, S.FILTERED_EMPTY)
        self.assertNotEqual(S.NOT_COLLECTED, S.FILTERED_EMPTY)
        self.assertEqual(len(S), 4)

    def test_only_observed_is_query_eligible(self):
        self.assertTrue(S.OBSERVED.query_eligible)
        for state in (S.OBSERVED_EMPTY, S.NOT_COLLECTED, S.FILTERED_EMPTY):
            self.assertFalse(state.query_eligible)


class TestEvidenceRecord(unittest.TestCase):
    def test_state_inference(self):
        self.assertEqual(EvidenceRecord('x', {1}).state, S.OBSERVED)
        self.assertEqual(EvidenceRecord('x', None).state, S.NOT_COLLECTED)

    def test_empty_requires_explicit_state(self):
        with self.assertRaises(ValueError):
            EvidenceRecord('x', frozenset())

    def test_validation_rules(self):
        with self.assertRaises(ValueError):
            EvidenceRecord('x', None, S.OBSERVED)
        with self.assertRaises(ValueError):
            EvidenceRecord('x', {1}, S.OBSERVED_EMPTY)
        with self.assertRaises(ValueError):
            EvidenceRecord('x', {1}, S.FILTERED_EMPTY)
        with self.assertRaises(ValueError):
            EvidenceRecord('x', {1}, S.NOT_COLLECTED)
        with self.assertRaises(ValueError):
            EvidenceRecord('x', None, S.OBSERVED_EMPTY)
        with self.assertRaises(TypeError):
            EvidenceRecord('x', {1}, 'observed')

    def test_terms_frozen(self):
        record = EvidenceRecord('x', [1, 2, 2, 3])
        self.assertEqual(record.terms, frozenset({1, 2, 3}))
        self.assertIsInstance(record.terms, frozenset)


class TestJaccard(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(jaccard(frozenset({1, 2}), frozenset({2, 3})), 1 / 3)
        self.assertEqual(jaccard(frozenset({1}), frozenset({1})), 1.0)
        self.assertEqual(jaccard(frozenset({1}), frozenset({2})), 0.0)

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            jaccard(frozenset(), frozenset({1}))


class TestDedupGroups(unittest.TestCase):
    def setUp(self):
        self.deduper = make_deduper()

    def test_observed_exact_duplicates_fold(self):
        self.assertEqual(self.deduper.dedup_group('a'), ['a', 'b'])
        self.assertEqual(self.deduper.dedup_group('c'), ['c'])

    def test_no_term_states_never_merge_with_each_other(self):
        # Two observed empties fold (real, identical evidence of emptiness).
        self.assertEqual(self.deduper.dedup_group('oe1'), ['oe1', 'oe2'])
        # Missing and filtered stay in their own state-segregated groups.
        self.assertEqual(self.deduper.dedup_group('nc1'), ['nc1', 'nc2'])
        self.assertEqual(self.deduper.dedup_group('fe1'), ['fe1', 'fe2'])
        self.assertNotIn('fe1', self.deduper.dedup_group('nc1'))
        self.assertNotIn('nc1', self.deduper.dedup_group('oe1'))

    def test_empty_like_records_never_fold_onto_observed(self):
        observed_ids = {rid for group in self.deduper.groups(S.OBSERVED) for rid in group}
        for rid in ('oe1', 'nc1', 'fe1'):
            self.assertTrue(set(self.deduper.dedup_group(rid)).isdisjoint(observed_ids))

    def test_unobserved_terms_never_imply_identical_evidence(self):
        # All three no-term records expose no usable terms. They must not be
        # judged 100% identical and folded into one evidence group: the empty
        # set is real evidence, the other two are a missing collection and a
        # filter outcome respectively.
        groups = {
            'oe1': set(self.deduper.dedup_group('oe1')),
            'nc1': set(self.deduper.dedup_group('nc1')),
            'fe1': set(self.deduper.dedup_group('fe1')),
        }
        self.assertTrue(groups['oe1'].isdisjoint(groups['nc1']))
        self.assertTrue(groups['oe1'].isdisjoint(groups['fe1']))
        self.assertTrue(groups['nc1'].isdisjoint(groups['fe1']))

    def test_state_counts(self):
        counts = self.deduper.state_counts()
        self.assertEqual(counts[S.OBSERVED], 4)
        self.assertEqual(counts[S.OBSERVED_EMPTY], 2)
        self.assertEqual(counts[S.NOT_COLLECTED], 2)
        self.assertEqual(counts[S.FILTERED_EMPTY], 2)

    def test_duplicate_id_rejected(self):
        with self.assertRaises(ValueError):
            self.deduper.add(EvidenceRecord('a', {1}))


class TestNearestNeighbour(unittest.TestCase):
    def setUp(self):
        self.deduper = make_deduper()

    def test_filtered_states_excluded(self):
        ids = [rid for rid, _ in self.deduper.query({1, 2, 3})]
        for excluded in ('oe1', 'nc1', 'fe1'):
            self.assertNotIn(excluded, ids)
        self.assertEqual(set(ids), {'a', 'b', 'c', 'd'})

    def test_score_order_descending_and_stable_ties(self):
        result = self.deduper.query({1, 2, 3, 4})
        scores = [score for _, score in result]
        self.assertEqual(scores, sorted(scores, reverse=True))
        # a and b share a signature: insertion order wins the tie.
        top_two = [rid for rid, _ in result[:2]]
        self.assertEqual(top_two, ['a', 'b'])

    def test_matches_exact_reference(self):
        query = {2, 3, 4}
        self.assertEqual(
            self.deduper.query(query),
            self.deduper.exact_reference(query),
        )
        for k in (1, 2, 3):
            self.assertEqual(
                self.deduper.query(query, k=k),
                self.deduper.exact_reference(query, k=k),
            )
        for threshold in (0.0, 0.25, 0.5, 0.9):
            self.assertEqual(
                self.deduper.query(query, threshold=threshold),
                self.deduper.exact_reference(query, threshold=threshold),
            )

    def test_threshold_filters_by_score_not_state(self):
        result = self.deduper.query({1, 2, 3}, threshold=0.9)
        self.assertEqual([rid for rid, _ in result], ['a', 'b'])

    def test_empty_query_rejected(self):
        with self.assertRaises(ValueError):
            self.deduper.query(set())


class TestStorage(unittest.TestCase):
    def test_no_term_states_store_no_terms(self):
        report = make_deduper().storage_report()
        self.assertGreater(report['full_signature_terms'], 0)
        for state in (S.OBSERVED_EMPTY, S.NOT_COLLECTED, S.FILTERED_EMPTY):
            self.assertEqual(report['stored_terms_by_state'][state], 0)
        self.assertLess(
            report['no_term_to_full_term_ratio'],
            0.20,
        )


if __name__ == '__main__':
    unittest.main()

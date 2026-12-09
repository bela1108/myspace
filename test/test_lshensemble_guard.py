import unittest

from datasketch.lshensemble import (
    Observation,
    PENDING,
    SizeProof,
    VERIFIED,
    MinHashLSHEnsemble,
    canonical_size,
)
from datasketch.minhash import MinHash


def minhash(values, num_perm=32):
    m = MinHash(num_perm=num_perm)
    m.update_batch([value.encode("utf8") if isinstance(value, str) else value for value in values])
    return m


def observations(values, duplicate=(), blank=(), provenance=()):
    stream = list(values)
    stream.extend(duplicate)
    stream.extend(blank)
    stream.extend(provenance)
    return stream


class TestCanonicalObservations(unittest.TestCase):
    def test_duplicates_blanks_and_batches_do_not_change_size(self):
        first = observations(
            [b"a", b"b", b"c"],
            duplicate=[b"a", b"b"],
            blank=[b"", b"   \n", b"\t"],
            provenance=[Observation(b"a", source="s1", batch=1, position=9)],
        )
        second = observations(
            [b"c", b"b", b"a"],
            duplicate=[b"c", b"a", b"c"],
            blank=[b""],
            provenance=[Observation(b"b", source="s1", batch=99, position=1)],
        )
        self.assertEqual(canonical_size(first), 3)
        self.assertEqual(canonical_size(second), 3)


class TestGuardedEnsemble(unittest.TestCase):
    def build(self, threshold=0.8):
        return MinHashLSHEnsemble(threshold=threshold, num_perm=32, num_part=2, m=2)

    def test_duplicate_inflated_size_does_not_change_guarded_result(self):
        content = [b"a", b"b", b"c", b"d"]
        baseline = self.build()
        baseline.index([("same", minhash(content), len(content)), ("other", minhash([b"z"]), 1)])
        inflated = self.build()
        inflated.index(
            [
                ("same", minhash(content), len(content) * 17),
                ("other", minhash([b"z"]), 1),
            ]
        )
        q = minhash([b"a", b"b", b"c", b"d"])
        self.assertEqual(list(baseline.query_verified(q, len(content))), ["same"])
        self.assertEqual(list(inflated.query_verified(q, len(content))), ["same"])
        self.assertEqual(inflated.record_size("same"), len(content) * 17)

    def test_pending_record_is_kept_and_becomes_verified_after_update(self):
        lsh = self.build()
        lsh.index(
            [
                {"key": "pending", "minhash": minhash([b"a", b"b"]), "size": 2},
                {"key": "normal", "observations": [b"a", b"b", b"c"]},
            ]
        )
        self.assertEqual(lsh.pending_keys, {"pending"})
        self.assertEqual(lsh.record_status("pending"), PENDING)
        q = minhash([b"a", b"b"])
        self.assertEqual(list(lsh.query_verified(q, 2, recover=True)), ["normal"])

        lsh.update("pending", observations=observations([b"a", b"b"], duplicate=[b"a"], blank=[b""]))
        self.assertEqual(lsh.record_status("pending"), VERIFIED)
        self.assertEqual(lsh.record_size("pending"), 2)
        self.assertEqual(set(lsh.query_verified(q, 2, recover=True)), {"pending", "normal"})

    def test_update_moves_record_between_partitions_and_recovers_it(self):
        lsh = MinHashLSHEnsemble(threshold=0.8, num_perm=32, num_part=4, m=2)
        lsh.index(
            [
                {"key": "moving", "observations": [b"a", b"b"]},
                {"key": "large", "observations": [b"x%d" % i for i in range(64)]},
            ]
        )
        lsh.update("moving", observations=[b"a", b"b"] + [b"n%d" % i for i in range(256)])
        q = minhash([b"a", b"b"])
        self.assertEqual(list(lsh.query_verified(q, 2, recover=True)), ["moving"])

    def test_explicit_proof_and_confirm_complete_pending_records(self):
        lsh = self.build()
        lsh.index(
            [
                ("proved", minhash([b"a", b"b"]), 2, SizeProof(2, source="catalog")),
                {"key": "pending", "minhash": minhash([b"a", b"b"]), "size": 2},
            ]
        )
        self.assertEqual(lsh.record_status("proved"), VERIFIED)
        self.assertEqual(lsh.record_status("pending"), PENDING)
        lsh.confirm("pending", 2)
        q = minhash([b"a", b"b"])
        self.assertEqual(set(lsh.query_verified(q, 2)), {"proved", "pending"})

    def test_query_pending_does_not_mix_verified_candidates(self):
        lsh = self.build()
        lsh.index(
            [
                {"key": "verified", "observations": [b"a", b"b"]},
                {"key": "pending", "minhash": minhash([b"a", b"b"]), "size": 2},
            ]
        )
        q = minhash([b"a", b"b"])
        self.assertEqual(list(lsh.query_pending(q, 2)), ["pending"])


if __name__ == "__main__":
    unittest.main()

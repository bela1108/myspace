#!/usr/bin/env python3
"""Tests for the offline event timeline solver."""

import unittest

from dfdatetime import posix_time
from dfdatetime import semantic_time
from dfdatetime import timeline_solver


class TimelineSolverTest(unittest.TestCase):
    """Tests for the offline event timeline solver."""

    # pylint: disable=protected-access

    def _CreateSolverWithOverlappingEvents(self):
        """Creates a solver with two overlapping events and a later event.

        Returns:
          TimelineSolver: solver with the events "alpha", "beta" and "gamma",
              where the date ranges of "alpha" and "beta" overlap and the
              date range of "gamma" is later than both.
        """
        solver = timeline_solver.TimelineSolver()
        solver.add_event(
            "alpha", start=posix_time.PosixTime(timestamp=100),
            end=posix_time.PosixTime(timestamp=200))
        solver.add_event(
            "beta", start=posix_time.PosixTime(timestamp=150),
            end=posix_time.PosixTime(timestamp=250))
        solver.add_event(
            "gamma", start=posix_time.PosixTime(timestamp=300),
            end=posix_time.PosixTime(timestamp=400))
        return solver

    def testAddEvent(self):
        """Tests the add_event function."""
        solver = timeline_solver.TimelineSolver()
        event = solver.add_event("alpha")
        self.assertEqual(event.name, "alpha")

        with self.assertRaises(ValueError):
            solver.add_event("alpha")

    def testAddTestimony(self):
        """Tests the add_testimony function."""
        solver = timeline_solver.TimelineSolver()
        solver.add_event("alpha")
        solver.add_event("beta")
        solver.add_testimony("alpha", "beta", source="reviewer-group-1")

        with self.assertRaises(ValueError):
            solver.add_testimony("alpha", "unknown")

        with self.assertRaises(ValueError):
            solver.add_testimony("unknown", "beta")

        with self.assertRaises(ValueError):
            solver.add_testimony("alpha", "alpha")

    def testSolveConsistentObservations(self):
        """Tests solving consistent observations."""
        solver = self._CreateSolverWithOverlappingEvents()
        solver.add_testimony("alpha", "gamma", source="reviewer-group-1")
        solver.add_testimony("beta", "gamma", source="reviewer-group-2")

        result = solver.solve()

        self.assertTrue(result.is_consistent)
        self.assertEqual(result.contradictions, ())

        # The overlapping events "alpha" and "beta" keep multiple allowed
        # choices for the same position.
        self.assertEqual(len(result.layers), 2)
        self.assertEqual(result.layers[0], frozenset(["alpha", "beta"]))
        self.assertEqual(result.layers[1], frozenset(["gamma"]))

        self.assertEqual(result.allowed_positions["alpha"], (0, 1))
        self.assertEqual(result.allowed_positions["beta"], (0, 1))
        self.assertEqual(result.allowed_positions["gamma"], (2, 2))

    def testSolveContradictingTestimony(self):
        """Tests solving a testimony that contradicts the date ranges."""
        solver = self._CreateSolverWithOverlappingEvents()
        solver.add_testimony("alpha", "beta", source="reviewer-group-1")
        solver.add_testimony("beta", "gamma", source="reviewer-group-2")
        # Hand-written testimony that contradicts the date ranges, since
        # "alpha" ends at 200 and "gamma" starts at 300.
        solver.add_testimony("gamma", "alpha", source="reviewer-group-2")

        result = solver.solve()

        self.assertFalse(result.is_consistent)
        self.assertIsNone(result.layers)
        self.assertIsNone(result.allowed_positions)

        self.assertEqual(len(result.contradictions), 1)

        contradiction = result.contradictions[0]
        self.assertEqual(set(contradiction.events), {"alpha", "gamma"})

        # The observation set is sufficient to demonstrate the contradiction.
        origins = [fact.origin for fact in contradiction.facts]
        self.assertIn(timeline_solver.OrderingFact.ORIGIN_TESTIMONY, origins)
        self.assertIn(timeline_solver.OrderingFact.ORIGIN_DATE_RANGE, origins)

        self.assertEqual(len(contradiction.testimonies), 1)
        self.assertEqual(contradiction.testimonies[0].before, "gamma")
        self.assertEqual(contradiction.testimonies[0].after, "alpha")
        self.assertEqual(
            contradiction.testimonies[0].source, "reviewer-group-2")

    def testSolveAfterRemovingContradictingTestimony(self):
        """Tests solving after the contradicting testimony is removed."""
        solver = self._CreateSolverWithOverlappingEvents()
        solver.add_testimony("alpha", "beta", source="reviewer-group-1")
        solver.add_testimony("gamma", "alpha", source="reviewer-group-2")

        result = solver.solve()
        self.assertFalse(result.is_consistent)

        self.assertTrue(solver.remove_testimony("gamma", "alpha"))
        self.assertFalse(solver.remove_testimony("gamma", "alpha"))

        result = solver.solve()
        self.assertTrue(result.is_consistent)

        # The testimony "alpha" before "beta" is kept, but "beta" and "gamma"
        # overlap in neither range nor testimony, so no multiple choices are
        # lost for events without ordering observations.
        self.assertEqual(len(result.layers), 3)
        self.assertEqual(result.allowed_positions["alpha"], (0, 0))
        self.assertEqual(result.allowed_positions["beta"], (1, 1))
        self.assertEqual(result.allowed_positions["gamma"], (2, 2))

    def testSolveKeepsChoicesForOverlappingEvents(self):
        """Tests that sorting keeps multiple choices for overlapping events."""
        solver = self._CreateSolverWithOverlappingEvents()
        solver.add_testimony("gamma", "alpha", source="reviewer-group-2")

        solver.remove_testimony("gamma", "alpha")

        result = solver.solve()
        self.assertTrue(result.is_consistent)

        # Without the hand-written testimony the overlapping events "alpha"
        # and "beta" share a layer of allowed choices.
        self.assertEqual(result.layers[0], frozenset(["alpha", "beta"]))
        self.assertEqual(result.allowed_positions["alpha"], (0, 1))
        self.assertEqual(result.allowed_positions["beta"], (0, 1))

    def testSolveTestimonyCycle(self):
        """Tests solving contradicting testimonies without date ranges."""
        solver = timeline_solver.TimelineSolver()
        solver.add_event("alpha")
        solver.add_event("beta")
        solver.add_event("gamma")
        solver.add_testimony("alpha", "beta", source="reviewer-group-1")
        solver.add_testimony("beta", "gamma", source="reviewer-group-1")
        solver.add_testimony("gamma", "alpha", source="reviewer-group-2")

        result = solver.solve()

        self.assertFalse(result.is_consistent)
        self.assertEqual(len(result.contradictions), 1)

        contradiction = result.contradictions[0]
        self.assertEqual(len(contradiction.facts), 3)
        self.assertEqual(len(contradiction.testimonies), 3)
        self.assertEqual(
            set(contradiction.events), {"alpha", "beta", "gamma"})

    def testSolveSemanticNullValues(self):
        """Tests solving events with semantic null values."""
        solver = self._CreateSolverWithOverlappingEvents()
        solver.add_event(
            "delta", start=semantic_time.SemanticTime("Not set"),
            end=semantic_time.SemanticTime("Not set"))
        solver.add_testimony("beta", "delta", source="reviewer-group-1")

        result = solver.solve()

        self.assertTrue(result.is_consistent)

        # A semantic null value, such as "Not set", does not contribute
        # ordering observations, so "delta" is only constrained by the
        # testimony that it follows "beta".
        self.assertEqual(result.allowed_positions["delta"], (1, 3))
        self.assertEqual(result.allowed_positions["alpha"], (0, 2))
        self.assertEqual(result.allowed_positions["beta"], (0, 1))
        self.assertEqual(result.allowed_positions["gamma"], (2, 3))


if __name__ == "__main__":
    unittest.main()

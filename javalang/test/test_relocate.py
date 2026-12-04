import unittest

from ..relocate import relocate, relocate_all


BEFORE = """
class Audit {
    void entry() {
        class Local {
            void run() {
                regulated("moved-call");
            }
        }
        new Local().run();
    }

    void other() {
        regulated("same-name-call");
    }
}
"""

AFTER = """
import java.util.List;

class Audit {
    void other() {
        regulated("same-name-call");
    }

    void entry() {
        class Local {
            void run() {
                regulated("moved-call");
            }
        }
        new Local().run();
    }
}
"""


class RelocateTest(unittest.TestCase):
    def test_relocate_uses_method_local_class_and_call_relation(self):
        finding = relocate((6, 17), BEFORE, AFTER)

        self.assertEqual(finding.status, 'located')
        self.assertEqual(finding.target['position']['line'], 12)
        self.assertEqual(finding.target['method_chain'], ('entry', 'run'))
        self.assertEqual(finding.target['local_classes'], ('Local',))
        self.assertEqual(finding.target['arguments'], (('literal', '"moved-call"'),))

    def test_same_name_call_does_not_inherit_old_finding(self):
        moved = relocate((6, 17), BEFORE, AFTER)
        same_name = relocate((13, 9), BEFORE, AFTER)

        self.assertEqual(moved.status, 'located')
        self.assertEqual(same_name.status, 'located')
        self.assertEqual(moved.target['position']['line'], 12)
        self.assertEqual(same_name.target['position']['line'], 6)
        self.assertNotEqual(moved.target['arguments'], same_name.target['arguments'])

    def test_findings_are_separate_for_each_marked_call(self):
        findings = relocate_all([(6, 17), (13, 9)], BEFORE, AFTER)

        self.assertEqual(len(findings), 2)
        self.assertEqual([finding.status for finding in findings],
                         ['located', 'located'])
        self.assertEqual([finding.target['position']['line'] for finding in findings],
                         [12, 6])

    def test_ambiguous_calls_remain_candidates(self):
        before = """
class Audit {
    void first() {
        regulated("same");
    }
}
"""
        after = """
class Audit {
    void first() {
        class Added {
            void run() {
                regulated("same");
                regulated("same");
            }
        }
    }
}
"""

        finding = relocate((4, 9), before, after)

        self.assertEqual(finding.status, 'ambiguous')
        self.assertEqual(len(finding.candidates), 2)
        self.assertEqual(finding.candidates[0].relation_matches,
                         finding.candidates[1].relation_matches)
        self.assertIn('arguments', finding.candidates[0].reasons)
        self.assertEqual([candidate.position['line'] for candidate in finding.candidates],
                         [6, 7])

    def test_move_and_original_with_same_name_become_candidates(self):
        before = """
class Audit {
    void first() {
        regulated("same");
    }
}
"""
        after = """
class Audit {
    void first() {
        class Added {
            void run() {
                regulated("same");
            }
        }
        regulated("same");
    }
}
"""

        finding = relocate((4, 9), before, after)

        self.assertEqual(finding.status, 'ambiguous')
        self.assertEqual(len(finding.candidates), 2)
        self.assertEqual(
            [set(candidate.reasons) for candidate in finding.candidates],
            [
                {'member', 'qualifier', 'arguments', 'method_chain', 'type_context'},
                {'member', 'qualifier', 'arguments', 'method_chain_prefix'},
            ])

    def test_member_name_without_relation_is_not_a_location(self):
        before = """
class Audit {
    void first() {
        regulated("one");
    }
}
"""
        after = """
class Audit {
    void second() {
        regulated("two");
    }
}
"""

        finding = relocate((4, 9), before, after)

        self.assertEqual(finding.status, 'ambiguous')
        self.assertEqual(len(finding.candidates), 1)
        self.assertEqual(finding.candidates[0].reasons,
                         ('member', 'qualifier', 'type_context'))

    def test_anonymous_local_class_is_part_of_call_relation(self):
        before = """
class Audit {
    void entry() {
        new Runnable() {
            void run() {
                regulated("anonymous");
            }
        };
    }
}
"""
        after = """
import java.util.List;

class Audit {
    void entry() {
        new Runnable() {
            void run() {
                regulated("anonymous");
            }
        };
    }
}
"""

        finding = relocate((6, 17), before, after)

        self.assertEqual(finding.status, 'located')
        self.assertEqual(finding.target['local_classes'],
                         ('<anonymous:Runnable>',))
        self.assertEqual(finding.target['method_chain'], ('entry', 'run'))


if __name__ == '__main__':
    unittest.main()

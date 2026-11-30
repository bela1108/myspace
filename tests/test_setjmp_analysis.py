import unittest

from pycparser import c_ast
from pycparser.setjmp_analysis import analyze_c_source, analyze_ast


SETJMP_SOURCE = r"""
typedef int jmp_buf[1];

void check(void) {
    jmp_buf env;
    const char *deny_reason = 0;
    int untouched_reason = 0;
    volatile int tx_state = 0;
    static int durable_state = 0;

    if (setjmp(env) != 0) {
        audit(deny_reason, untouched_reason);
        apply(tx_state, durable_state);
        return;
    }

    deny_reason = "blocked";
    tx_state = 2;
    durable_state = 3;
    longjmp(env, 1);
}
"""


PARAMETER_SOURCE = r"""
typedef int jmp_buf[1];

void check(jmp_buf env, int deny_reason) {
    if (setjmp(env) != 0) {
        audit(deny_reason);
        return;
    }
    deny_reason = 1;
    longjmp(env, 1);
}
"""


NEW_AUTOMATIC_SOURCE = r"""
typedef int jmp_buf[1];

void check(jmp_buf env) {
    if (setjmp(env) != 0) {
        audit(deny_reason);
        return;
    }
    const char *deny_reason = "blocked";
    longjmp(env, 1);
}
"""


ALIAS_SOURCE = r"""
typedef int jmp_buf[1];

void check(jmp_buf env) {
    int deny_reason = 0;
    if (setjmp(env) != 0) {
        audit(deny_reason);
        return;
    }
    int *alias = &deny_reason;
    *alias = 1;
    longjmp(env, 1);
}
"""


UNKNOWN_TRANSFER_SOURCE = r"""
typedef int jmp_buf[1];
typedef void (*jump_fn)(jmp_buf, int);

void goto_transfer(jmp_buf env) {
retry:
    if (setjmp(env) != 0) return;
    goto retry;
}

void indirect_transfer(jmp_buf env) {
    jump_fn jump = longjmp;
    if (setjmp(env) != 0) return;
    jump(env, 1);
}

void aliased_automatic(jmp_buf env) {
    int deny_reason = 0;
    if (setjmp(env) != 0) {
        audit(deny_reason);
        return;
    }
    rewrite(&deny_reason);
    longjmp(env, 1);
}
"""


class TestSetjmpAnalysis(unittest.TestCase):
    def test_modified_automatic_conclusion_is_stale_after_jump(self):
        result = analyze_c_source(SETJMP_SOURCE)

        self.assertEqual(result.untrusted_variables, ("deny_reason",))
        stale = result.stale_variables[0]
        self.assertEqual(stale.variable.name, "deny_reason")
        self.assertEqual(stale.state, "stale")
        self.assertTrue(stale.variable.automatic)
        self.assertFalse(stale.variable.volatile)
        self.assertEqual(len(stale.modifications), 1)
        self.assertEqual(stale.modifications[0].coord.line, 17)

        stable = {item.variable.name: item for item in result.stable_variables}
        self.assertEqual(set(stable), {"tx_state", "durable_state"})
        self.assertTrue(stable["tx_state"].variable.volatile)
        self.assertTrue(stable["durable_state"].variable.static)
        self.assertEqual(
            stable["tx_state"].reason, "volatile-qualified automatic storage"
        )
        self.assertEqual(stable["durable_state"].reason, "static storage duration")

        all_names = {
            item.variable.name
            for item in result.stale_variables + result.stable_variables
        }
        self.assertNotIn("untouched_reason", all_names)
        self.assertEqual(result.unknown_transfers, ())

    def test_unsupported_control_transfers_are_unknown(self):
        result = analyze_c_source(UNKNOWN_TRANSFER_SOURCE)

        unknown = {(item.function, item.reason) for item in result.unknown_transfers}
        self.assertIn(
            (
                "goto_transfer",
                "unsupported goto transfer to label 'retry'",
            ),
            unknown,
        )
        self.assertIn(
            (
                "indirect_transfer",
                "indirect function call may perform a non-local return",
            ),
            unknown,
        )
        self.assertIn(
            (
                "aliased_automatic",
                "call may modify automatic variable 'deny_reason' through its address",
            ),
            unknown,
        )
        self.assertEqual(result.stale_variables, ())

    def test_modified_automatic_parameter_is_stale(self):
        result = analyze_c_source(PARAMETER_SOURCE)

        self.assertEqual(result.untrusted_variables, ("deny_reason",))
        variable = result.stale_variables[0].variable
        self.assertTrue(variable.automatic)
        self.assertFalse(variable.stable)

    def test_automatic_declared_after_checkpoint_is_unknown(self):
        result = analyze_c_source(NEW_AUTOMATIC_SOURCE)

        self.assertEqual(result.stale_variables, ())
        self.assertEqual(
            result.unknown_transfers[0].reason,
            "automatic variable 'deny_reason' is declared after the checkpoint "
            "and has no value after a jump back",
        )

    def test_pointer_alias_modification_is_unknown(self):
        result = analyze_c_source(ALIAS_SOURCE)

        self.assertEqual(result.stale_variables, ())
        reasons = {item.reason for item in result.unknown_transfers}
        self.assertIn(
            "automatic variable 'deny_reason' may be modified through a pointer alias",
            reasons,
        )

    def test_analysis_does_not_mutate_ast(self):
        parser_ast = (
            __import__("pycparser.c_parser", fromlist=["CParser"])
            .CParser()
            .parse(SETJMP_SOURCE)
        )
        before = repr(parser_ast)
        analyze_ast(parser_ast)
        after = repr(parser_ast)

        self.assertEqual(before, after)
        self.assertIsInstance(parser_ast, c_ast.FileAST)


if __name__ == "__main__":
    unittest.main()

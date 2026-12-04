import unittest

from ..diagnostic_audit import (
    CONFIRMED,
    EXTERNAL,
    LOCAL_CONSTANT,
    PENDING_REVIEW,
    TEMPLATE_FACTORY,
    audit_java_source,
)


class DiagnosticAuditTest(unittest.TestCase):
    def test_separates_confirmed_local_constants_and_template_factory(self):
        result = audit_java_source(
            """
            class Audit {
                void run(String external) {
                    final String local = "local";
                    String template = AuditTemplate.approved("factory-code");
                    Diagnostics.publish("event-code", local, template);
                }
            }
            """
        )

        self.assertEqual(1, len(result[CONFIRMED]))
        self.assertEqual([], result[PENDING_REVIEW])

        arguments = result[CONFIRMED][0]["arguments"]
        self.assertEqual(
            [LOCAL_CONSTANT, LOCAL_CONSTANT, TEMPLATE_FACTORY],
            [argument["origin"] for argument in arguments],
        )
        self.assertEqual((6, 41), self.position_tuple(arguments[0]["position"]))
        self.assertEqual((6, 62), self.position_tuple(arguments[2]["position"]))
        self.assertEqual(
            (4, 27),
            self.position_tuple(arguments[1]["declared_at"]),
        )
        rendered_result = repr(result)
        self.assertNotIn("local\"", rendered_result)
        self.assertNotIn("event-code", rendered_result)
        self.assertNotIn("factory-code", rendered_result)

    def test_nested_same_name_variables_are_attributed_separately(self):
        result = audit_java_source(
            """
            class Audit {
                void run(String external) {
                    final String value = "local";
                    Diagnostics.publish("event", value);
                    {
                        String value = external;
                        Diagnostics.publish("event", value);
                    }
                    Diagnostics.publish("event", value);
                }
            }
            """
        )

        self.assertEqual(2, len(result[CONFIRMED]))
        self.assertEqual(1, len(result[PENDING_REVIEW]))

        confirmed_values = [
            finding["arguments"][1]["declared_at"]
            for finding in result[CONFIRMED]
        ]
        self.assertEqual(
            [(4, 27), (4, 27)],
            [self.position_tuple(position) for position in confirmed_values],
        )

        pending_argument = result[PENDING_REVIEW][0]["arguments"][1]
        self.assertEqual(EXTERNAL, pending_argument["origin"])
        self.assertEqual("method_parameter", pending_argument["reason"])
        self.assertEqual(
            (7, 25),
            self.position_tuple(pending_argument["declared_at"]),
        )

    def test_external_value_reaches_template_factory_and_diagnostic(self):
        result = audit_java_source(
            """
            class Audit {
                void run(String external) {
                    String template = AuditTemplate.approved(external);
                    Diagnostics.publish("event", template, external);
                }
            }
            """
        )

        self.assertEqual([], result[CONFIRMED])
        self.assertEqual(1, len(result[PENDING_REVIEW]))

        arguments = result[PENDING_REVIEW][0]["arguments"]
        self.assertEqual([EXTERNAL, EXTERNAL], [item["origin"] for item in arguments[1:]])
        self.assertEqual(
            "template_factory_external_argument",
            arguments[1]["reason"],
        )
        self.assertEqual("method_parameter", arguments[2]["reason"])

    def test_reassigned_local_is_conservatively_external(self):
        result = audit_java_source(
            """
            class Audit {
                void run(String external) {
                    String value = "local";
                    value = external;
                    Diagnostics.publish("event", value);
                }
            }
            """
        )

        self.assertEqual([], result[CONFIRMED])
        argument = result[PENDING_REVIEW][0]["arguments"][1]
        self.assertEqual(EXTERNAL, argument["origin"])
        self.assertEqual("reassigned", argument["reason"])

    def test_custom_diagnostic_and_template_matchers(self):
        result = audit_java_source(
            """
            class Audit {
                void run() {
                    final String value = "local";
                    Logger.emit("event", Templates.make(value));
                }
            }
            """,
            diagnostic_methods=("Logger.emit",),
            template_factories=("Templates.make",),
        )

        self.assertEqual(1, len(result[CONFIRMED]))
        self.assertEqual([], result[PENDING_REVIEW])

    def test_lambda_and_loop_parameters_are_external_across_nested_scopes(self):
        result = audit_java_source(
            """
            class Audit {
                void run(java.util.List<String> values) {
                    final String local = "local";
                    for (String value : values) {
                        Diagnostics.publish("event", value);
                        Runnable runnable = () -> {
                            String local = value;
                            Diagnostics.publish("event", local);
                        };
                    }
                    Diagnostics.publish("event", local);
                }
            }
            """
        )

        self.assertEqual(1, len(result[CONFIRMED]))
        self.assertEqual(2, len(result[PENDING_REVIEW]))
        pending_reasons = [
            finding["arguments"][1]["reason"]
            for finding in result[PENDING_REVIEW]
        ]
        self.assertEqual(
            ["enhanced_for_variable", "enhanced_for_variable"],
            pending_reasons,
        )

    def test_diagnostic_call_inside_selector_uses_token_position(self):
        result = audit_java_source(
            """
            class Audit {
                void run(String external) {
                    getDiagnostics().publish("event", external);
                }
            }
            """,
            diagnostic_methods=(("", "publish"),),
        )

        self.assertEqual([], result[CONFIRMED])
        self.assertEqual(1, len(result[PENDING_REVIEW]))
        finding = result[PENDING_REVIEW][0]
        self.assertEqual("publish", finding["method"])
        self.assertEqual(
            (4, 37),
            self.position_tuple(finding["position"]),
        )

    def test_for_loop_update_makes_loop_variable_external_with_token_position(self):
        result = audit_java_source(
            """
            class Audit {
                void run() {
                    for (int i = 0; i < 1; i = i + 1) {
                        publish("event", i);
                    }
                }
            }
            """,
            diagnostic_methods=(("", "publish"),),
        )

        self.assertEqual([], result[CONFIRMED])
        argument = result[PENDING_REVIEW][0]["arguments"][1]
        self.assertEqual(EXTERNAL, argument["origin"])
        self.assertEqual("reassigned", argument["reason"])
        self.assertEqual((4, 30), self.position_tuple(argument["declared_at"]))

    def test_array_values_are_conservatively_external(self):
        result = audit_java_source(
            """
            class Audit {
                void run() {
                    final int[] values = new int[] { 1, 2 };
                    Diagnostics.publish("event", values);
                }
            }
            """
        )

        self.assertEqual([], result[CONFIRMED])
        argument = result[PENDING_REVIEW][0]["arguments"][1]
        self.assertEqual(EXTERNAL, argument["origin"])
        self.assertEqual("array_creation", argument["reason"])

    @staticmethod
    def position_tuple(position):
        return position["line"], position["column"]


if __name__ == "__main__":
    unittest.main()

"""Locally synthesized sample for the B114 compliance_return_evidence check.

Only functions explicitly listed in the registered_functions config
option are analyzed. classify is registered as an evidence call, so
values produced by it carry confirmed compliance evidence. Results of
unknown external calls are reported as undetermined, never inferred.
"""


def classify(value):
    """Synthesized evidence producer (registered via evidence_calls)."""
    return ("PUBLIC", value)


def fetch_external(value):
    """Unknown external call stand-in; must not be inferred."""
    return value


def unregistered_helper(kind):
    # Not listed in registered_functions: never analyzed.
    return (kind, "plain")


def build_response(kind):
    data = "row-1"
    if kind == "raw":
        return (
            data,
            200,
        )  # early exit: plain-only return, elements 0 and 1
    if kind == "export":
        data = classify(data)  # evidence only on this path
        return (data, 200)  # element 1 is plain
    return (data, classify(data))  # element 0 is plain


def shadowed_response(kind):
    evidence = classify("row-2")
    evidence = "redacted"  # same-name overwrite drops the evidence
    if kind == "raw":
        return (evidence, 200)  # overwritten: plain-only return
    return (classify("row-2"), 200)  # element 1 is plain


def plain_response(kind):
    data = "row-4"
    if kind == "raw":
        return (data, 200)  # no evidence on any path of this function
    return (data, 404)


def unknown_response():
    tag = fetch_external("row-3")  # unknown external call, not inferred
    return (tag,)


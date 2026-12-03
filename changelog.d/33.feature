Add the signedjson.public_view module for offline generation and
verification of marked public verification views.  A purpose list reveals
original facts in full, reduces sensitive fields to SHA-256 summary
commitments or omits them, and filters internal signature blocks such as an
internal archive signer.  Views are standard signedjson objects re-signed by
the publisher; verify_public_view reports the precise scope of independently
verifiable facts versus summary-only parts, with optional full checks
against the original source.  A python -m signedjson.public_view CLI is
included, covered by two-signer/two-purpose-list tests.

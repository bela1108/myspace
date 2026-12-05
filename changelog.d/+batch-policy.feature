Add a `signedjson.batch` package for nightly batch processing: pre-review
tickets bind a verifiable signing-policy fingerprint and the document's
canonical representation, new policy versions only affect later batches,
signer revocations take immediate effect (blocking reviewed sensitive
documents), rejection reasons are retained across retries, and legacy
records migrate deterministically.

Add ``signedjson.merge`` with an explicit, auditable signature merge check for
multi-archive-station handoff: organisation identity mapping for renamed
departments, duplicate testimony detection for the same organisation, key and
document version, ``same_key_id_different_identity`` reporting for coincidental
shared key names from distinct organisations, and document version mismatch
results. ``merge_signatures`` returns the check report together with lossless
and canonicalised merged ``signatures`` blocks; ``sign_json`` keeps its
original call semantics. Covered by deterministic local demo-key tests in
``tests/test_merge.py``.

"""Print the replay scope matrix for local signature evidence.

This is an explicit check rather than a discovered unit test.  It shows how a
verifier adapter should classify historical records without treating a key type
and scheme as sufficient evidence for replay.
"""

import json
from pathlib import Path

from securesystemslib.signer import (
    VerificationAdapter,
    VerificationCapabilities,
)

DATA_DIR = Path(__file__).parent / "data"
PEMS_DIR = DATA_DIR / "pems"


def main() -> None:
    vectors = json.loads((DATA_DIR / "key_verify_signature.json").read_text())
    adapter = VerificationAdapter(VerificationCapabilities.detect())

    fixture_matrix = adapter.matrix(vectors, base_dir=PEMS_DIR)
    print("Local signature fixtures")
    print("=========================")
    print(fixture_matrix.to_markdown())
    print()
    print("Record counts:", fixture_matrix.counts())
    print()

    legacy_records = [
        {"keytype": "rsa", "scheme": "rsassa-pss-sha256"},
        {"keytype": "rsa", "scheme": "rsassa-pss-sha224"},
        {"keytype": "rsa", "scheme": "rsa-pss-sha1"},
        {
            "keytype": "ecdsa-sha2-nistp256",
            "scheme": "ecdsa-sha2-nistp256",
            "note": "legacy key type retained from the old verifier",
        },
    ]
    legacy_matrix = adapter.matrix(legacy_records)
    print("Historical records with only algorithm family and context")
    print("==========================================================")
    print(legacy_matrix.to_markdown())
    print()
    print("Record counts:", legacy_matrix.counts())

    if any(item.replayable for item in adapter.assess_many(legacy_records)):
        raise SystemExit("algorithm family and context were treated as replayable")


if __name__ == "__main__":
    main()

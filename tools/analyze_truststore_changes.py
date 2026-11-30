#!/usr/bin/env python
from __future__ import print_function

import argparse
import datetime as dt
import hashlib
import subprocess
import tempfile

import jks


UTC = dt.timezone.utc


def sha256_der(cert):
    return hashlib.sha256(cert).hexdigest()


def sha256_spki(cert, openssl):
    with tempfile.NamedTemporaryFile() as cert_file, tempfile.NamedTemporaryFile() as pub_file:
        cert_file.write(cert)
        cert_file.flush()
        subprocess.run(
            [
                openssl,
                "x509",
                "-inform",
                "DER",
                "-in",
                cert_file.name,
                "-noout",
                "-pubkey",
                "-outform",
                "DER",
            ],
            check=True,
            stdout=pub_file,
        )
        pub_file.flush()
        with open(pub_file.name, "rb") as public_key_file:
            return hashlib.sha256(public_key_file.read()).hexdigest()


def utc_text(timestamp_ms):
    return dt.datetime.fromtimestamp(timestamp_ms / 1000.0, UTC).isoformat()


def load_snapshot(path, password, clock_skew_ms, openssl):
    keystore = jks.KeyStore.load(path, password)
    snapshot = {}
    for alias, entry in sorted(keystore.certs.items()):
        der_fingerprint = sha256_der(entry.cert)
        snapshot[alias] = {
            "der": der_fingerprint,
            "spki": sha256_spki(entry.cert, openssl),
            "entry_time": entry.timestamp,
            "window": (
                entry.timestamp - clock_skew_ms,
                entry.timestamp + clock_skew_ms,
            ),
        }
    return snapshot


def compare(old, new):
    old_objects = {item["der"] for item in old.values()}
    new_objects = {item["der"] for item in new.values()}
    alias_changes = {
        alias: (old[alias]["der"], new[alias]["der"])
        for alias in sorted(set(old) & set(new))
        if old[alias]["der"] != new[alias]["der"]
    }
    return {
        "added": sorted(new_objects - old_objects),
        "removed": sorted(old_objects - new_objects),
        "retained": sorted(old_objects & new_objects),
        "alias_changes": alias_changes,
    }


def aliases_for_der(snapshot, der_fingerprint):
    return sorted(alias for alias, item in snapshot.items() if item["der"] == der_fingerprint)


def by_der(snapshot):
    return {item["der"]: item for item in snapshot.values()}


def print_snapshot(label, snapshot):
    print("\n[%s]" % label)
    for alias, item in sorted(snapshot.items()):
        print(
            "%s der=%s spki=%s entry=%s corrected=[%s, %s]"
            % (
                alias,
                item["der"],
                item["spki"],
                utc_text(item["entry_time"]),
                utc_text(item["window"][0]),
                utc_text(item["window"][1]),
            )
        )


def print_transition(label, old, new):
    delta = compare(old, new)
    old_by_der = by_der(old)
    new_by_der = by_der(new)
    print("\n[%s]" % label)
    print("added DER: %s" % (", ".join(delta["added"]) or "none"))
    print("removed DER: %s" % (", ".join(delta["removed"]) or "none"))
    print("retained DER: %s" % (", ".join(delta["retained"]) or "none"))
    if not delta["added"] and not delta["removed"] and delta["alias_changes"]:
        print("finding: same-object alias permutation; no certificate replacement")
    elif delta["added"] and delta["removed"]:
        print("finding: object-level replacement is proven by DER add/remove")
        for added in delta["added"]:
            same_spki_removed = [
                removed
                for removed in delta["removed"]
                if old_by_der[removed]["spki"] == new_by_der[added]["spki"]
            ]
            if same_spki_removed:
                for removed in same_spki_removed:
                    old_aliases = aliases_for_der(old, removed)
                    new_aliases = aliases_for_der(new, added)
                    for old_alias in old_aliases:
                        for new_alias in new_aliases:
                            print(
                                "candidate: %s:%s -> %s:%s"
                                % (old_alias, removed, new_alias, added)
                            )
                print(
                    "alias-level ambiguity: added %s and removed %s share an SPKI fingerprint; retain all matching alias paths as candidates"
                    % (added, ", ".join(same_spki_removed))
                )
    else:
        print("finding: no object-level replacement proven")


def main():
    parser = argparse.ArgumentParser(description="Compare public trusted-cert entries across three JKS truststores.")
    parser.add_argument("first")
    parser.add_argument("second")
    parser.add_argument("third")
    parser.add_argument("--password", default=None)
    parser.add_argument("--clock-skew-ms", type=int, default=60000)
    parser.add_argument("--openssl", default="openssl")
    args = parser.parse_args()

    snapshots = [
        load_snapshot(path, args.password, args.clock_skew_ms, args.openssl)
        for path in (args.first, args.second, args.third)
    ]
    for index, snapshot in enumerate(snapshots, 1):
        print_snapshot("S%d" % index, snapshot)
    print_transition("S1 -> S2", snapshots[0], snapshots[1])
    print_transition("S2 -> S3", snapshots[1], snapshots[2])


if __name__ == "__main__":
    main()

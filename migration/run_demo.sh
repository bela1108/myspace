#!/bin/sh
# End-to-end demo of the migration compatibility check.
#
# Part 1 runs the signed manifest where every guarantee has a live fixture.
# Part 2 swaps in a manifest whose diagnostic codes are all still present in
# the registry, but whose DUO103-G3 guarantee has lost its fixture file: the
# receipt must name the missing fixture and the successor rule that can no
# longer be demonstrated, and the process must exit non-zero.

set -u

# Resolve the script directory without relying on cd (some sandboxes block it
# for /bin/sh). $0 is absolute when invoked with a path; fall back to PWD.
case "$0" in
    /*) HERE="$(dirname "$0")" ;;
    *)  HERE="$PWD/$(dirname "$0")" ;;
esac
PYTHON="${PYTHON:-python}"

echo "################################################################"
echo "# PART 1: healthy migration, all guarantees demonstrated"
echo "################################################################"
"$PYTHON" "$HERE/check_compat.py" --manifest "$HERE/manifest.json"
part1=$?
echo

echo "################################################################"
echo "# PART 2: all codes still registered, but DUO103-G3 fixture vanished"
echo "################################################################"
"$PYTHON" "$HERE/check_compat.py" --manifest "$HERE/demo_broken_manifest.json"
part2=$?
echo

echo "part1 exit=$part1 (expected 0), part2 exit=$part2 (expected 1)"
test "$part1" -eq 0 -a "$part2" -eq 1

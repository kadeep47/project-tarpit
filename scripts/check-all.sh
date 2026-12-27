#!/usr/bin/env bash
# Runs every test and check for this repo, all of them even if one fails. Commit first.
# Usage: bash scripts/check-all.sh [base]   (base defaults to origin/dev)
bad=0
py=.venv/bin/python
out="$(mktemp -d)"
# The test files don't share anything, so they run side by side. The load test measures speed, so it runs alone.
$py -m unittest tests.test_units >"$out/units" 2>&1 & units=$!
$py -m unittest tests.test_proxy >"$out/proxy" 2>&1 & proxy=$!
wait $units || { cat "$out/units" >&2; bad=1; }
wait $proxy || { cat "$out/proxy" >&2; bad=1; }
grep -h '^Ran ' "$out/units" "$out/proxy"
run() { echo "== $*"; "$@" || { echo "FAILED: $*" >&2; bad=1; }; }
run $py tests/load.py
run bash scripts/check-branch-name.sh
run bash scripts/check-large-files.sh
run bash scripts/check-tracking.sh "${1:-origin/dev}"
[ "$bad" = 0 ] && echo "All checks passed."
exit "$bad"

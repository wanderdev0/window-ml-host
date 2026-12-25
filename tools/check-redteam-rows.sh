#!/bin/sh
# check-redteam-rows.sh — every counted row of tests/redteam_test_provider.rs ran and none skipped: a run whose sandbox
# holds no credential passes each test with nothing checked, and only the printed rows tell the two apart.
#
#   tools/check-redteam-rows.sh <log of the run, stdout and stderr>
set -eu
log=$1
bad=0
for n in 1 2 3 4 5 6 7; do
  # Not anchored: the test runner may print its own words on the same line first.
  rows=$(grep -o "redteam_test_provider row T$n: .*" "$log" || true)
  if [ -z "$rows" ]; then
    echo "row T$n is missing" >&2
    bad=1
  elif echo "$rows" | grep -Eq '(^| )skipped=1( |$)'; then
    echo "row T$n skipped: $rows" >&2
    bad=1
  fi
done
[ "$bad" = 0 ] || exit 1
echo "all seven rows ran, none skipped"

#!/bin/sh
# check-test-provider-refused.sh — the two guards that keep `test-provider` out of a release do refuse one: the release
# check names the feature build in <target dir>, and an optimized build with the feature does not compile.
#
#   tools/check-test-provider-refused.sh <target dir holding a debug build with test-provider>
set -eu
dir=$1

if out=$(node tools/check-release-binary.mjs "$dir/debug/wmlhost" 2>&1); then
  echo "check-release-binary.mjs passed a test-provider build: $out" >&2
  exit 1
fi
for want in "hold target.test" "hold wmltarget" 'hello.credentials is \["github","wmltarget"\]'; do
  echo "$out" | grep -q "$want" || { echo "the refusal does not say '$want': $out" >&2; exit 1; }
done

if out=$(cargo check --release --locked --features test-provider --target-dir "$dir" 2>&1); then
  echo "an optimized build with test-provider compiled" >&2
  exit 1
fi
echo "$out" | grep -q "an optimized build must not hold it" || { echo "it failed for another reason: $out" >&2; exit 1; }
echo "both guards refuse a test-provider build"

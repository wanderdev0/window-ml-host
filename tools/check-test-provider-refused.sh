#!/bin/sh
# check-test-provider-refused.sh — the guards that keep `test-provider` out of a release do refuse one: the release
# check names the feature build in <target dir>, an optimized build with the feature does not compile, the release check
# names one that does compile because debug assertions are on, and no command in the repository turns every feature on.
#
#   tools/check-test-provider-refused.sh <target dir holding a debug build with test-provider>
set -eu
dir=$1

# The release check must refuse the binary $1, for each of its reasons.
refused() {
  if out=$(node tools/check-release-binary.mjs "$1" 2>&1); then
    echo "check-release-binary.mjs passed a test-provider build, $1: $out" >&2
    exit 1
  fi
  for want in "hold target.test" "hold wmltarget" 'hello.credentials is \["github","wmltarget"\]'; do
    echo "$out" | grep -q "$want" || { echo "the refusal of $1 does not say '$want': $out" >&2; exit 1; }
  done
}

refused "$dir/debug/wmlhost"

if out=$(cargo check --release --locked --features test-provider --target-dir "$dir" 2>&1); then
  echo "an optimized build with test-provider compiled" >&2
  exit 1
fi
echo "$out" | grep -q "an optimized build must not hold it" || { echo "it failed for another reason: $out" >&2; exit 1; }
# Optimized, with debug assertions on: the compile guard passes it, so the release check is what refuses it.
CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=true \
  cargo build --release --locked --features test-provider --target-dir "$dir" --bin wmlhost
refused "$dir/release/wmlhost"

# Every tracked file but Cargo.toml, whose comment names the flag, and this one.
if git grep -n -e '--all-features' -- ':!Cargo.toml' ':!tools/check-test-provider-refused.sh'; then
  echo "a command above turns every feature on, test-provider included" >&2
  exit 1
fi
echo "every guard refuses a test-provider build"

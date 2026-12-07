#!/usr/bin/env bash
# Validates simulator traces (spec doc 06 §4): seed-* against SingleNodeCommit,
# byzantine-* against ClientNode, offline-* against OfflineSubmission, and
# delegation-* against Delegation.
#
#   KONTOR_SIM_TRACE_DIR=<dir> cargo test --release -p kontor-kv
#   tla/check-traces.sh <tla2tools.jar> <dir>
#
# A trace passes when TLC prints TRACE MATCHED (some behavior of the spec
# matched every event) and finds no error. Anything else fails the trace.
# A failing trace is rerun with one worker to report how many events
# matched, because TLC keeps that register per worker.
set -euo pipefail
jar=$1
dir=$2
here=$(cd "$(dirname "$0")" && pwd)
fail=0
count=0
tlc() {
  local module=SingleNodeCommitTrace
  [[ $1 == */byzantine-* ]] && module=ClientNodeTrace
  [[ $1 == */offline-* ]] && module=OfflineSubmissionTrace
  [[ $1 == */delegation-* ]] && module=DelegationTrace
  rm -rf "$1/states"
  java -XX:+UseParallelGC -DTLA-Library="$1" -cp "$jar" tlc2.TLC -noGenerateSpecTE \
    -deadlock -workers "$2" -metadir "$1/states" \
    -config "$here/$module.cfg" "$here/$module.tla" 2>&1 || true
}
for t in "$dir"/{seed,byzantine,offline,delegation}-*/SimTrace.tla; do
  [ -e "$t" ] || continue
  seed_dir=$(dirname "$t")
  count=$((count + 1))
  out=$(tlc "$seed_dir" auto)
  if grep -q 'TRACE MATCHED' <<<"$out" && grep -q 'No error has been found' <<<"$out"; then
    echo "pass $(basename "$seed_dir")"
  else
    echo "FAIL $(basename "$seed_dir")"
    grep -E 'Error|violated' <<<"$out" | tail -5 || true
    grep -E 'events matched' <<<"$(tlc "$seed_dir" 1)" || true
    fail=1
  fi
done
if [ "$count" -eq 0 ]; then
  echo "no traces in $dir"
  exit 1
fi
exit $fail

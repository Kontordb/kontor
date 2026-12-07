#!/usr/bin/env bash
# Model-checks every configuration with TLC and compares the outcome with
# the expected one: the implemented rules pass, and each rejected rule
# fails the invariant it exists to protect (so the checks are not vacuous).
#
#   tla/check-models.sh <tla2tools.jar>
set -euo pipefail
jar=$1
here=$(cd "$(dirname "$0")" && pwd)
meta=$(mktemp -d)
trap 'rm -rf "$meta"' EXIT
fail=0

# module | config | expected: "pass" or the invariant that must fail
models=(
  "MCSingleNodeCommit|MCSingleNodeCommit|pass"
  "MCSingleNodeCommit|MCSingleNodeCommit_reuse|NoGarble"
  "PageVersioning|MCPageVersioning|pass"
  "PageVersioning|MCPageVersioning_live|RetainedReadable"
  "PageVersioning|MCPageVersioning_repair|PurgedStayGone"
  "MCRebuild|MCRebuild|pass"
  "ClientNode|MCClientNode|pass"
  "ClientNode|MCClientNode_author|Authentic"
  "ClientNode|MCClientNode_replay|Once"
  "ClientNode|MCClientNode_proof|Agreement"
  "ClientNode|MCClientNode_unasked|AgreementUnasked"
  "OfflineSubmission|MCOfflineSubmission|pass"
  "OfflineSubmission|MCOfflineSubmission_dedup|Once"
  "OfflineSubmission|MCOfflineSubmission_validate|Serializable"
  "OfflineSubmission|MCOfflineSubmission_checklog|RefusedTrue"
  "OfflineSubmission|MCOfflineSubmission_discard|RefusedTrue"
  "Delegation|MCDelegation|pass"
  "Delegation|MCDelegation_clock|ReadScope"
  "Delegation|MCDelegation_rotate|NoReadAfterEnd"
)

for entry in "${models[@]}"; do
  IFS='|' read -r module config expect <<<"$entry"
  out=$(cd "$here" && java -XX:+UseParallelGC -cp "$jar" tlc2.TLC -noGenerateSpecTE -deadlock \
    -workers auto -metadir "$meta/$config" -config "$config.cfg" "$module.tla" 2>&1 || true)
  if [ "$expect" = pass ]; then
    if grep -q 'No error has been found' <<<"$out"; then
      echo "pass $config: $(grep -E 'distinct states found' <<<"$out" | tail -1)"
    else
      echo "FAIL $config: expected no error"
      grep -E 'Error|violated' <<<"$out" | head -5
      fail=1
    fi
  else
    if grep -q "Invariant $expect is violated" <<<"$out"; then
      echo "pass $config: $expect fails, as expected"
    else
      echo "FAIL $config: expected $expect to fail"
      grep -E 'Error|violated|No error' <<<"$out" | head -5
      fail=1
    fi
  fi
done
exit $fail

#!/bin/sh
# Live attestation, container half: run twice by attest-live.ps1, in two containers with no
# network, after fetch has filled /work with m.json, art/, manifest-digest.txt and report.txt.
#
#   sign  holds only the attester key: signs, and leaves the sidecar in /out.
#   log   holds only the log operator key and a copy of the log (/tmp/log): checks the sidecar
#         against the policy, adds it, and checks it again from the log.
#
# /work, /bin-crib and the key are read-only. Order matters because a log entry can never be
# taken out: nothing is added until the sidecar has been checked.
set -eu
: "${ORIGIN:?}" "${ATTESTER_PUB:?}" "${LOG_PUB:?}"

W=/work
C=/bin-crib/crib
S=/out/sidecar.crib.json
# crib log add locks a file beside the log folder, so the log sits in the writable /tmp.
L=/tmp/log

sign() {
  if ! grep -q '^upstream  all ' "$W/report.txt" 2>/dev/null; then
    echo "attest-live: run the fetch first (the upstream check has not passed)" >&2
    exit 2
  fi
  DIGEST=$(tr -d '\n' < "$W/manifest-digest.txt")
  if ! grep -qxF "openface  canonical digest $DIGEST" "$W/report.txt"; then
    echo "attest-live: the fetch report is about another manifest; run again with -Fetch" >&2
    exit 2
  fi
  UPSTREAM=$(grep '^upstream  all ' "$W/report.txt" | sed 's/^upstream  //')

  echo "== sign with the attester key"
  "$C" sign --key /keys/attester.key --manifest "$W/m.json" --dir "$W/art" --manifest-digest "$DIGEST" \
    --check "upstream.matched=pass:$UPSTREAM" --name-hint RunTimeAdmin --out "$S" > /tmp/sign.txt
  cat /tmp/sign.txt
  signer=$(sed -n 's/^signed [0-9]* files as //p' /tmp/sign.txt)
  if [ "$signer" != "$ATTESTER_PUB" ]; then
    echo "attest-live: signed by $signer, not the published attester key $ATTESTER_PUB; nothing was logged" >&2
    exit 3
  fi
}

add_to_log() {
  latest=$(ls "$L/checkpoints" | sort -n | tail -1)
  if [ "$(head -1 "$L/checkpoints/$latest")" != "$ORIGIN" ]; then
    echo "attest-live: $L is not the log $ORIGIN; nothing was logged" >&2
    exit 2
  fi

  cat > /tmp/policy.txt <<POLICY
$ATTESTER_PUB RunTimeAdmin
threshold 1
require-check hashes.recomputed
require-check upstream.matched
POLICY

  echo "== check the sidecar before it goes in the log"
  "$C" verify --policy /tmp/policy.txt --manifest "$W/m.json" --dir "$W/art" "$S"

  echo "== add it to the log"
  "$C" log add --dir "$L" --key /keys/log-operator.key "$S"

  echo "== verify again, finding the sidecar in the log"
  echo "log $ORIGIN $LOG_PUB" >> /tmp/policy.txt
  "$C" verify --policy /tmp/policy.txt --manifest "$W/m.json" --dir "$W/art" --log "$L"

  echo "== fetch report"
  cat "$W/report.txt"
}

case "${1:-}" in
  sign) sign ;;
  log) add_to_log ;;
  *) echo "usage: attest-in-container.sh sign|log" >&2; exit 2 ;;
esac

#!/bin/sh
# Live attestation, container half. Runs inside the golang container started by
# attest-live.ps1, after fetch has filled /work (the crib-attest volume) with m.json, art/,
# manifest-digest.txt and report.txt. The real keys are mounted read-only at /keys and the
# published log at /log. Each key's passphrase is asked for on the terminal.
#
# Order matters because a log entry can never be taken out: the sidecar is signed and checked
# against the policy first, and only then added to the log.
set -eu
: "${ORIGIN:?}" "${ATTESTER_PUB:?}" "${LOG_PUB:?}"

W=/work
if ! grep -q '^upstream  all ' "$W/report.txt" 2>/dev/null; then
  echo "attest-live: run the fetch first (the upstream check has not passed)" >&2
  exit 2
fi
latest=$(ls /log/checkpoints | sort -n | tail -1)
if [ "$(head -1 "/log/checkpoints/$latest")" != "$ORIGIN" ]; then
  echo "attest-live: /log is not the log $ORIGIN; nothing was signed" >&2
  exit 2
fi

cd /src
go build -o /tmp/crib ./cmd/crib
C=/tmp/crib
R=/tmp/run
mkdir -p "$R"
DIGEST=$(tr -d '\n' < "$W/manifest-digest.txt")
UPSTREAM=$(grep '^upstream  all ' "$W/report.txt" | sed 's/^upstream  //')

echo "== sign with the attester key"
"$C" sign --key /keys/attester.key --manifest "$W/m.json" --dir "$W/art" --manifest-digest "$DIGEST" \
  --check "upstream.matched=pass:$UPSTREAM" --name-hint RunTimeAdmin --out "$R/sidecar.crib.json" \
  | tee "$R/sign.txt"
signer=$(sed -n 's/^signed [0-9]* files as //p' "$R/sign.txt")
if [ "$signer" != "$ATTESTER_PUB" ]; then
  echo "attest-live: signed by $signer, not the published attester key $ATTESTER_PUB; nothing was logged" >&2
  exit 3
fi

cat > "$R/policy.txt" <<POLICY
$ATTESTER_PUB RunTimeAdmin
threshold 1
require-check hashes.recomputed
require-check upstream.matched
POLICY

echo "== check the sidecar before it goes in the log"
"$C" verify --policy "$R/policy.txt" --manifest "$W/m.json" --dir "$W/art" "$R/sidecar.crib.json"

echo "== add it to the log"
"$C" log add --dir /log --key /keys/log-operator.key "$R/sidecar.crib.json"

echo "== verify again, finding the sidecar in the log"
echo "log $ORIGIN $LOG_PUB" >> "$R/policy.txt"
"$C" verify --policy "$R/policy.txt" --manifest "$W/m.json" --dir "$W/art" --log /log

cp "$R/sidecar.crib.json" "$W/live-$(date -u +%Y%m%dT%H%M%SZ).crib.json"
echo "== fetch report"
cat "$W/report.txt"

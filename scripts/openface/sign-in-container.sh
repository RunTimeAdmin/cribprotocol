#!/bin/sh
# Plan step 5, signing half. Runs inside the golang container started by step5.ps1, after
# fetch has filled /work (the crib-step5 volume) with m.json, art/, manifest-digest.txt and
# report.txt. Keys are made in the container's /tmp and vanish when it exits; sidecars, the
# log and the verify output stay in /work/run-<time> on the volume.
set -eu

W=/work
if ! grep -q '^upstream  all ' "$W/report.txt" 2>/dev/null; then
  echo "step5: run the fetch first (the upstream check has not passed)" >&2
  exit 2
fi

cd /src
go build -o /tmp/crib ./cmd/crib
C=/tmp/crib
K=/tmp/keys
R="$W/run-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$K" "$R"

DIGEST=$(tr -d '\n' < "$W/manifest-digest.txt")
UPSTREAM=$(grep '^upstream  all ' "$W/report.txt" | sed 's/^upstream  //')

for n in alice bob log-operator witness; do "$C" keygen --out "$K/$n.key" > "$K/$n.out"; done
pub() { sed -n 's/^public key: //p' "$K/$1.out"; }

echo "== sign"
"$C" sign --key "$K/alice.key" --manifest "$W/m.json" --dir "$W/art" --manifest-digest "$DIGEST" \
  --check "upstream.matched=pass:$UPSTREAM" --name-hint alice --out "$R/alice.crib.json"
"$C" sign --key "$K/bob.key" --manifest "$W/m.json" --dir "$W/art" --manifest-digest "$DIGEST" \
  --name-hint bob --out "$R/bob.crib.json"

echo "== log and witness"
ORIGIN=cribprotocol.com/log/step5
LOGPUB=$("$C" log init --dir "$R/log" --origin "$ORIGIN" --key "$K/log-operator.key" | sed -n 's/^log key: //p')
"$C" log add --dir "$R/log" --key "$K/log-operator.key" "$R/alice.crib.json" "$R/bob.crib.json"
"$C" witness cosign --dir "$R/log" --origin "$ORIGIN" --log-key "$LOGPUB" --name witness-b \
  --key "$K/witness.key" --state "$K/witness-state.json"

cat > "$R/trust.txt" <<EOF
$(pub alice) alice
$(pub bob) bob
threshold 2
require-check hashes.recomputed
log $ORIGIN $LOGPUB
witness witness-b $(pub witness)
EOF

echo "== verify"
set +e
"$C" verify --policy "$R/trust.txt" --manifest "$W/m.json" --dir "$W/art" --log "$R/log" \
  "$R/alice.crib.json" "$R/bob.crib.json" | tee "$R/verify.txt"
code=$?
set -e

echo "== fetch report"
cat "$W/report.txt"
echo "== results kept on the crib-step5 volume in ${R#/work/}"
exit $code

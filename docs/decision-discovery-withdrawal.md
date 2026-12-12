# Design record: discovery and withdrawal

Status: decided 2026-12-12: **A** (sidecars in the witness log) now, C (attesters' own sites) possibly later; **W1** with the key-wide form; and **`require-log`** in the policy. Built in phase 2; the rules are in `docs/SPEC.md` sections 7 and 8.

Written 2026-12-12 during phase 2.

v0.1 says how to check a sidecar you already have. It does not say where a consumer finds sidecars for an archive, or how an attester takes one back. Both are hard to change once sidecars are out in the world, so they are worth deciding before the spec leaves draft.

## Discovery: where sidecars live

**A. In the witness log (recommended).** The log repo also stores each logged sidecar as `sidecars/<payload sha256>.crib.json`, plus an index from archive (infohash_v2, or repo and revision) to entries. A verifier already fetches the log, so one `git pull` gets the sidecars and their timestamps together.
- For: one fetch; every discoverable sidecar is also timestamped; works offline after the pull.
- Against: the log operator can refuse to publish a sidecar (anyone can run another log); the repo grows with every sidecar (small: a sidecar is a few KB plus 100 bytes per file).

**B. Next to the archive, on OpenFace.** OpenFace serves sidecars at a path beside each manifest and accepts uploads.
- For: where users already look.
- Against: needs OpenFace to agree and build it; OpenFace becomes able to hide attestations about its own archives, which is the party Crib is meant to check.

**C. On the attester's own site.** Each attester publishes at `https://<their domain>/.well-known/crib/<infohash_v2>.json`. The policy line for a key gains an optional URL.
- For: no central party; the domain is a weak identity signal for the name hint.
- Against: one fetch per attester per archive; sites go away; a verifier only finds attesters it already knows.

A and C combine well later: C for attesters who want control, A as the place verifiers look first.

## Withdrawal: taking a sidecar back

An attester may learn a check was wrong (a scanner missed something), or lose their key.

**W1. Signed withdrawal statement, logged (recommended).** A second predicate type, `https://cribprotocol.com/withdrawal/v0.1`, signed by the same key, naming the payload SHA-256 it withdraws and a reason. It goes in the log like a sidecar. A verifier reading the log does not count a withdrawn sidecar and shows why.
- A key-wide form covers lost keys: "withdraw everything this key signed, from time T". Anyone holding the key can send it. That is fine, since a thief can only hurt the key's own standing.
- Against: a verifier that never reads the log never sees the withdrawal.

**W2. Expiry in the sidecar.** An optional `not_after` field; the verifier stops counting a sidecar after it.
- For: no infrastructure.
- Against: forces attesters to re-sign on a schedule; does not help with a known-bad check before expiry.

**W3. Nothing in v0.1.** Attesters ask the consumer to remove their key from the policy.
- Against: only works for consumers the attester can reach.

## Outcome

A for discovery, with C kept open for later; W1 with the key-wide form; and `require-log` in the policy. A security review then showed that an old copy of the log could still hide a withdrawal, so `require-log` now needs `log-fresh` (SPEC section 7.3).

# Crib Protocol: design

**Status:** design rationale, written 2026-12-11 before the prototype. The rules that were built are in [SPEC.md](SPEC.md); where the two differ, the spec is current.
**URL:** https://cribprotocol.com

**Where the build went another way:**

- The log publishes every sidecar and withdrawal it lists, in `sidecars/` and `withdrawals/`, not only their hashes. Verifiers can find sidecars there (SPEC 7.1, 7.4).
- `crib verify` does not recompute `manifest_digest`. It compares the subjects with the manifest's file list (SPEC 4).
- A key-wide withdrawal (`all_by_key`) withdraws everything that key signed, before or after it (SPEC 8). Rotating a key names the successor in advance (SPEC 8.1).
- Witness refreshes go to `fresh/` and count only for freshness. The time bound is the earliest trusted cosignature, and cosignatures more than 5 minutes ahead of the reader's clock are ignored (SPEC 7.2, 7.3).
- Discovery, the withdrawal format and key custody are decided and built: see [decision-discovery-withdrawal.md](decision-discovery-withdrawal.md), SPEC 7.4 and 8, and encrypted key files or ssh-agent for custody.
- The CLI differs from the weekend sketch. `crib help` lists it.

## Objective

Let anyone sign a small, separate statement that says "I checked this archived artifact, here is exactly what I checked, and here is when", so that others can verify it offline and decide for themselves whose word counts.

## Background

OpenFace (openface.co, repo openface-ai/openface, MIT, Go, created 2026-12-10) archives open models and datasets as hybrid BitTorrent v1+v2 torrents with HTTP WebSeeds and an `HF_ENDPOINT` proxy. I read its witness code at commit `fd43c9f` (2026-12-12 00:36 +0400). What it does today:

- **It already has Ed25519 witnesses.** `pkg/manifest` signs `sha256(json.Marshal(manifest))` with `attestations`, `summary` and `tier` blanked first, and appends `{witness_id, public_key_hex, signature_hex, signed_at}` inside the manifest itself.
- **The signature says nothing about what was checked.** A witness signature means "this key signed this manifest". It does not say whether the witness recomputed hashes, compared against upstream, read the licence, or loaded the weights.
- **`signed_at` and `witness_id` are not signed.** Both sit in the attestation entry, and the entry list is cleared before the digest is taken. Anyone holding the manifest can change the timestamp without breaking the signature. *Update:* v0.3.5 (`ac996d4`, advisory GHSA-fcjf-85w2-g7qf) adds `signature_v2_hex`, which signs both; v1 attestations without it still leave them unsigned.
- **The trusted set is OpenFace's own two keys.** `DefaultTrustedWitnessKeys` pins two keys, both OpenFace-run (an EPYC primary and a Helsinki node). Self-hosted gateways get no pinning unless the operator sets one. *Update:* by v0.5.0 (`9f08b54`), every catalog URL checks against the pinned keys by default, and an unsigned self-hosted catalog needs `--allow-unverified` or the operator's own key list. `openface trust add` lets each user trust more Ed25519 keys, kept in `~/.openface/witnesses.json` and merged with the pinned two. An entry holds only a key, a free-text label and the date added. It records nothing about what the key checks, and it never expires. One valid signature from any trusted key passes, with no threshold, so an added key counts as much as a pinned one. `--trusted-witnesses` or `OPENFACE_TRUSTED_WITNESSES` replaces the whole set, added keys included.
- **The signed bytes depend on Go's `json.Marshal`.** There is no written canonical form, so a non-Go verifier has to copy Go's output byte for byte. The v1 signature is over a bare digest with no domain separation; v0.3.5's v2 signature adds an `openface-witness-v2` prefix.
- **The "security" field is an extension check.** `.bin`, `.pt`, `.pkl` and similar mark a manifest `caution_pickle`; nothing opens the files.

So the concept note's gap holds, and it is sharper than "nobody signs": OpenFace signs, but its signatures cannot answer *who checked what, and when*, and only OpenFace can add one. Since v0.5.0 any user can trust more keys, but a trusted key still says nothing about what it checked, and one key is enough on its own. Crib fills that from outside, with no change to OpenFace.

The project is two days old and moving fast (an "HN polish" commit landed on day one). Any of the above can change. Re-read `pkg/manifest` before each milestone.

## Goals

- A consumer can verify an attestation offline, with one binary, no account and no network call.
- Any number of independent attesters can vouch for the same artifact. No attester is privileged by the format or the tools.
- An attestation states its checks in a form two readers can compare, not just free text.
- The time an attestation existed is backed by more than one party, not by the attester's own clock.
- Works on OpenFace today without OpenFace's cooperation, and on any content-addressed artifact later.
- Uses existing, reviewed formats where they fit, so the new surface is small enough to audit.

## Non-goals

- No token, no blockchain, no payment rail (x402 and similar are out).
- No central signer, registry, or approval step.
- No trust scores or rankings. Crib reports who checked what; ranking is someone else's decision.
- No changes to OpenFace storage, torrents, mirrors or manifests.
- No new cryptography. Ed25519 only, no algorithm negotiation in v0.
- Key recovery. (Custody was deferred here; it has since been built.)

## Scenarios

1. **Attester.** Alice downloads `Qwen/Qwen2.5-0.5B@<commit>` through OpenFace, runs `crib check` (recomputes every file's SHA-256, compares each against Hugging Face's LFS hash for that commit, runs a pickle scanner), reads the licence herself, and runs `crib sign`. She gets `alice.crib.json` and publishes it in her own git repo. `crib log submit` puts its hash in a public log.
2. **Second attester.** Bob, who does not know Alice, does the same and also loads the weights and runs a short prompt. His sidecar carries one more check. Neither file references the other.
3. **Consumer.** Carol keeps a `trust.txt` with Alice's and Bob's keys and `threshold 2`. `crib verify --dir ./weights --manifest m.json alice.crib.json bob.crib.json` recomputes hashes, checks both signatures, prints each attester's checks and the earliest witnessed time, and exits 0 only if two trusted attesters cover every file.
4. **Tamper.** A hostile mirror swaps `model.safetensors`. OpenFace's own check catches it if the manifest is intact. If the mirror also serves a re-signed manifest from a key Carol never trusted, `crib verify` still fails: neither Alice nor Bob attested those hashes.
5. **Correction.** Bob finds his scan tool was broken. He signs a withdrawal that names his earlier attestation's hash and logs it. Verifiers that read the log stop counting his first sidecar. Offline verifiers without the log do not see it (stated limit).

## Glossary

- **Sidecar:** one signed file, one attester, one artifact. Travels next to the artifact; never edits it.
- **Statement:** the signed content inside a sidecar (in-toto Statement v1).
- **Envelope:** the signature wrapper (DSSE).
- **Check:** one typed entry in the statement saying what the attester did and what happened.
- **Log:** an append-only Merkle tree of sidecar hashes.
- **Checkpoint:** a signed statement of the log's size and root hash at a moment.
- **Witness:** an independent party that cosigns a checkpoint after confirming the log only grew.
- **Trust policy:** the consumer's local list of keys they count, plus a threshold.

## Interfaces

### Sidecar format

A DSSE envelope with Ed25519, carrying an in-toto Statement v1 with a Crib predicate.

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 statement>",
  "signatures": [{ "keyid": "ed25519:<hex public key>", "sig": "<base64>" }]
}
```

The signature covers DSSE's pre-authentication encoding of `payloadType` and `payload`, which gives domain separation for free. Decoded payload:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    { "name": "model.safetensors", "digest": { "sha256": "9f2c..." } },
    { "name": "config.json",       "digest": { "sha256": "41aa..." } }
  ],
  "predicateType": "https://cribprotocol.com/attestation/v0.1",
  "predicate": {
    "attester":    { "key": "ed25519:<hex public key>", "name_hint": "alice (unverified)" },
    "attested_at": "2026-12-12T15:04:05Z",
    "archive": {
      "kind": "openface",
      "repo_id": "Qwen/Qwen2.5-0.5B",
      "revision": "<40-hex commit>",
      "infohash_v2": "<64-hex>",
      "manifest_digest": "<64-hex, OpenFace CanonicalDigest>"
    },
    "checks": [
      { "type": "hashes.recomputed", "result": "pass", "tool": "crib 0.1.0" },
      { "type": "upstream.matched",  "result": "pass", "detail": "HF LFS sha256 at revision, 4 of 4 files" },
      { "type": "pickle.scanned",    "result": "pass", "tool": "<scanner> <version>" },
      { "type": "license.read",      "result": "pass", "detail": "apache-2.0, LICENSE present" }
    ],
    "note": "optional free text"
  }
}
```

Rules that matter:

- **Subjects are files.** One entry per file with its SHA-256. That is what in-toto tools expect, and it works for anything, torrent or not. For OpenFace the list comes from `manifest.files[]`.
- **`archive` is context, not the binding.** The binding is the subject digests. `infohash_v2` and `manifest_digest` let OpenFace users look the archive up. (Built: v0.1 does not recompute `manifest_digest`; that needs OpenFace's own canonicalisation.)
- **The signing key must equal `predicate.attester.key`.** `keyid` in the envelope is a hint and is never trusted on its own.
- **`attested_at` is signed.** It is still only the attester's claim. The log provides the independent "no later than".
- **`result` is `pass`, `fail` or `skipped`.** An honest `fail` ("I checked, it has pickle files") is a useful attestation.

### Check vocabulary, v0

A small fixed set, plus `note` for anything else. Unknown types are shown, never counted toward a policy.

| type | meaning |
|---|---|
| `hashes.recomputed` | Recomputed SHA-256 of every subject file from bytes on disk |
| `pack.reproduced` | Re-packed with OpenFace canonical packing and got the same `infohash_v2` |
| `upstream.matched` | Compared every file hash with the upstream source at the pinned revision |
| `license.read` | A person read the licence; `detail` names it |
| `pickle.scanned` | Ran a named scanner over pickle-format files |
| `code.reviewed` | A person read the repo's `.py` files |
| `weights.loaded` | Loaded the weights with a named library and ran a smoke test |

### CLI (weekend scope; the built CLI differs, see `crib help`)

```
crib keygen  --out alice.key                          # Ed25519, prints public key
crib sign    --key alice.key --manifest m.json [--dir ./weights] --check <type>=<result>[:detail] ... --out alice.crib.json
crib verify  --policy trust.txt [--dir ./weights] [--manifest m.json] [--log <url|path>] sidecar...
crib log     append|checkpoint|prove  (operator side)
crib witness cosign --log <path> --key w.key           (witness side)
```

`crib verify` exit codes: `0` policy met, `1` policy not met, `2` bad input. Output always lists every attester it saw, trusted or not, with each check.

### Trust policy file

Plain text, one key per line with an optional label, plus `threshold N` and optional `require-check <type>`. No trust on first use: unknown keys are reported, not added.

### Log

- **Built (step 4):** a folder meant to be a git repo. `entries.txt` holds one entry per line: the SHA-256 of a sidecar's DSSE payload. It uses the signed payload, not the file, because JSON spacing lets one claim be saved as many files. `checkpoints/<size>` holds the operator's signed checkpoint for the first `<size>` entries, plus any witness cosignatures.
- **Formats:** checkpoints are C2SP `tlog-checkpoint` bodies in C2SP `signed-note` notes (Ed25519). Witness lines are C2SP `tlog-cosignature` v1 (Ed25519, timestamped). The tree is RFC 6962. Tests check the RFC 6962 vectors and open real checkpoints with Go's `sumdb/note` and transparency-dev's cosignature verifier.
- **Witness:** pins the operator key and origin, and keeps a state file of the last size and root it cosigned. Each run it re-reads the whole entry list, refuses a log that shrank or whose earlier entries changed, then cosigns the latest checkpoint.
- **Verify:** `crib verify --log` checks every checkpoint against the policy's log key and the entries. For each sidecar it prints the entry number and the earliest cosignature from a witness listed in the policy, which bounds when the sidecar existed.
- **Later:** C2SP `tlog-tiles` and consistency proofs (the `tlog-witness` protocol) instead of re-reading every entry, once the log outgrows a git repo.
- The log was to store hashes only, with sidecars published by their attesters. Built instead: the log publishes each sidecar and withdrawal it lists (SPEC 7.1, 7.4).

## Dependencies

- **Language: Go.** OpenFace is Go, so `crib` can call `CanonicalDigest()` directly and a verify hook could go upstream as a small PR. The C2SP transparency-log tooling is Go. Go builds one static binary per platform.
- **Libraries:** standard-library Ed25519 and SHA-256; DSSE PAE is about ten lines and gets written by hand against the spec's test vectors rather than pulled in as a dependency.
- **Third parties:** none at runtime. Hugging Face is read only by `upstream.matched` on the attester's side, never by the verifier.

## Security

**Threats considered**
- Forged attestation: needs the attester's private key. Ed25519 over DSSE PAE.
- Swapped artifact under a real attestation: subject digests no longer match.
- Attestation replayed onto another artifact: same.
- Backdated attestation: `attested_at` is attester-controlled. The log's witnessed checkpoints give the independent bound.
- Log operator rewrites history: witnesses hold the last cosigned checkpoint and refuse a non-extension.
- Attester key stolen: the attester logs a key withdrawal. Built: it withdraws everything the key signed, before or after, so the attester re-signs with a new key (SPEC 8, 8.1). Offline verifiers without the log cannot see this.
- Sybil attesters: not solved by the format, by design. The consumer's policy picks keys. This is the same lesson as ERC-8004 reputation, where raw counts ran far ahead of live, honest agents.

**Attack surface: `crib verify` parses untrusted input** (sidecars, manifests, log data, file trees)
- Subject names are paths. Reject absolute paths, `..`, drive letters, backslashes and NUL. Resolve under `--dir` and refuse anything that escapes it, symlinks included.
- Strip control and bidi characters before printing `note`, `detail`, `name_hint` and paths, so a sidecar cannot rewrite the terminal.
- Reject JSON with duplicate keys and cap input size, so two parsers cannot read different claims from the same signed bytes.
- Fixed algorithm: Ed25519 only. Anything else is an input error, never a fallback.
- The verifier never loads weights, unpickles, or runs code. `weights.loaded` is the attester's claim, not something the verifier repeats.

**Trust boundaries:** everything arriving over the network (sidecars, manifests, log) is untrusted until a pinned key in the local policy verifies it.

## Privacy

Attester keys and logged hashes are public forever. An attester can stay pseudonymous; `name_hint` is optional. Nothing about consumers is logged, because verification never calls out.

## Legal

Crib never stores or redistributes weights. `license.read` records a person's reading, not legal advice, and gated models (Llama, Gemma) keep their own terms whatever Crib says.

## Open issues

### Binding a key to a recognizable name without a registry
- Options: (a) attester publishes their key at `https://<their-domain>/.well-known/crib-keys.txt`; (b) reuse an Ed25519 SSH key already shown at `github.com/<user>.keys` or a Hugging Face profile; (c) cross-proofs in the Keyoxide style. All are hints the consumer can check, none is a Crib registry.
- Next step: prototype (a) and (b) in `crib verify --show-hints`, decide after.

### Discovery: where does Carol find the sidecars?
- Not covered in the concept note. Options: attesters' own git repos plus a mirrorable index file (same pattern as OpenFace's JSONL catalog); or the log entry carries a URL hint alongside the hash.
- Decided in phase 2: sidecars are published in the witness log, and a verifier finds them there (SPEC 7.4, [decision-discovery-withdrawal.md](decision-discovery-withdrawal.md)).

### Revocation format
- Withdrawal = a signed statement with predicate type `.../withdrawal/v0.1` naming the sidecar hash and a reason, logged like any other.
- Built: its own payload type, naming sidecars or the whole key, plus `require-log` in the policy (SPEC 8).

### Who runs witnesses
- The prototype runs a witness on a second machine. Later, an existing public witness network that cosigns C2SP checkpoints could count for Crib. Its current operators and onboarding need checking before relying on it.
- Checked 2026-12-15: [witness-network.org](https://witness-network.org/) has a testing and a staging list, no production list yet, and takes requests by email. Its witnesses cosign in the format Crib already reads. Built: `crib log send` asks them (SPEC 7.2). No crib log is on a list yet.

### Check vocabulary
- The seven v0 types are a guess. Expect changes after the first real attestations.

## Resolved (2026-12-11)

- Multi-party from day one; no attester is privileged.
- No token, no chain, no central signer.
- Crib stands alone, with no dependency on any other project.
- Key custody waits for its own session.
- Language: Go, so `crib` can reuse OpenFace's own manifest code and the C2SP log tooling.

## Alternatives considered

- **Just use OpenFace's witness attestations.** They carry no checks, left the time unsigned before v0.3.5's v2 signature, live inside the manifest, and only OpenFace's two keys are pinned by default. Since v0.5.0 users can trust more keys, but any one of them passes alone and none says what it checked. Crib can sit alongside them. The upstream fix for the unsigned `signed_at` shipped in v0.3.5 (GHSA-fcjf-85w2-g7qf).
- **Sigstore keyless (Fulcio + Rekor).** Mature and widely used, and its log now has outside witnesses, but identity comes from an OIDC certificate authority, which is the gatekeeper Crib avoids. Crib's use of in-toto and DSSE keeps the door open: an attester who wants Rekor can also upload there.
- **OpenSSF Model Signing.** Aimed at the producer signing a model directory at release. Crib is for third parties checking after the fact. They complement each other; reuse its subject conventions where they line up (current spec status to be re-checked before phase 2).
- **Custom JSON with JCS canonicalization.** Easier to read raw, but brings canonicalization bugs and no existing tooling. DSSE signs the bytes as sent, so there is nothing to canonicalize.
- **Plain minisign or SSH signature over a text file.** Simplest, but no structure for checks or subjects. SSH keys may still be useful as an identity hint (open issue above).
- **Anchoring hashes on a public chain.** Global ordering, but ruled out by the non-goals.

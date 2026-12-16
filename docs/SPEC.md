# Crib Protocol v0.1

Status: draft, 2026-12-12. Written from the working prototype (`crib` 0.1.0-dev) and revised after two independent security reviews. Where this text and the code disagree, the test vectors in `testdata/vectors` decide, and the other two get fixed.

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. What a sidecar says

A sidecar is one attester's signed statement about a set of files: "these files, with these SHA-256 hashes, passed these checks when I looked". It is a file next to the archive, usually named `<something>.crib.json`. Anyone can write one. A verifier decides whose sidecars count, using its own policy.

A sidecar binds to files by their SHA-256, never by name or location alone. The archive fields (repo, revision, infohash, manifest digest) help find the files and are signed, but they are context: a verifier checks the files against the subject hashes.

## 2. Envelope

A sidecar is a DSSE v1 envelope, serialised as JSON:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<standard base64 of the statement bytes>",
  "signatures": [{"keyid": "ed25519:<64 hex>", "sig": "<standard base64, 64 bytes>"}]
}
```

- `payloadType` MUST be `application/vnd.in-toto+json`.
- There MUST be exactly one signature.
- The signature is Ed25519 (RFC 8032) over the DSSE pre-authentication encoding: `"DSSEv1" SP len(type) SP type SP len(payload) SP payload`, where lengths are decimal byte counts and `payload` is the decoded bytes.
- The verification key is the `predicate.attester.key` inside the decoded statement. `keyid` is not signed, so it MUST NOT choose the key. If present, it MUST equal the attester key exactly.
- `payload` and `sig` MUST be canonical standard base64 (RFC 4648 section 4): padded, no line breaks or other characters outside the alphabet, and zero padding bits. A decoder that accepts anything else lets one signed claim be spelled many ways.
- The envelope object MUST have only the keys `payloadType`, `payload`, `signatures`, and each signature only `keyid` and `sig`.
- A verifier MAY refuse sidecars larger than 16 MiB.

## 3. Statement

The decoded payload is an in-toto Statement v1:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "weights/model.safetensors", "digest": {"sha256": "<64 lowercase hex>"}}],
  "predicateType": "https://cribprotocol.com/attestation/v0.1",
  "predicate": {
    "attester": {"key": "ed25519:<64 lowercase hex>", "name_hint": "alice"},
    "attested_at": "2026-12-12T15:04:05Z",
    "archive": {"kind": "openface", "repo_id": "org/model", "revision": "<40 hex>",
                "infohash_v2": "<64 lowercase hex>", "manifest_digest": "<64 lowercase hex>"},
    "checks": [{"type": "hashes.recomputed", "result": "pass", "tool": "crib 0.1.0", "detail": "..."}],
    "note": "free text"
  }
}
```

Rules:

- `_type` and `predicateType` MUST be exactly the values above.
- `subject` MUST have 1 to 100,000 entries, with names distinct even ignoring case (`Model.bin` and `model.bin` cannot both exist on Windows or macOS). Each `digest` MUST be exactly `{"sha256": <64 lowercase hex>}`.
- `attester.key` MUST be `ed25519:` followed by 64 lowercase hex digits (the 32-byte public key). The key MUST be the canonical encoding of a curve point and MUST NOT have small order: with a small-order key, fixed signatures verify for every message (vector `attester-key-small-order`), so anyone could sign as it. `name_hint` is optional, at most 200 bytes, and unverified: verifiers MUST label it so.
- `attested_at` MUST be RFC 3339 in UTC ending in `Z`. It is the attester's own clock and proves nothing about time; a witness log (section 7) does.
- `archive` is optional. If present, `kind` is required; `kind`, `repo_id` and `revision` are at most 200 bytes; `infohash_v2` and `manifest_digest`, if present, are 64 lowercase hex. For `kind: openface`, `manifest_digest` is OpenFace's `CanonicalDigest` of the manifest, computed by OpenFace's code.
- `checks`: at most 64, each `type` used once, `type` is 1 to 64 of `a-z 0-9 . _ -`, `result` is exactly `pass`, `fail` or `skipped`, `tool` at most 200 bytes, `detail` at most 2,000.
- `note` is optional, at most 4,000 bytes.

### 3.1 Strict JSON

Both the envelope and the statement MUST be parsed strictly, because a verifier and a signer that read the same bytes differently can be made to disagree about what was signed:

- Valid UTF-8 only. No duplicate keys in any object.
- Only the keys this section defines. A key that matches a defined key under Unicode case folding (for example `NOTE`, or `ſubject` with U+017F) is refused, not ignored.
- No data after the top-level value. Nesting at most 32 deep.

### 3.2 Subject names

A subject name is a relative path that must mean the same file on Windows, macOS and Linux and must not leave the folder it is resolved in. A name MUST be refused if it:

- is empty, longer than 1,024 bytes, or not valid UTF-8;
- contains a control character (Unicode category Cc, which includes U+0080 to U+009F), a Unicode format (Cf) character, U+2028, U+2029 or U+FFFD;
- contains any of `\ : * ? " < > |`;
- starts with `/`, or has an empty, `.` or `..` segment;
- has a segment ending in `.` or space, or a segment whose part before the first dot, ignoring trailing spaces, is a Windows device name in any case: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, or `COM` or `LPT` followed by one of `0`-`9` or the superscripts `¹ ² ³`.

Names are compared as bytes. v0.1 does not normalise Unicode, so NFC and NFD spellings are different names.

### 3.3 Check vocabulary

| type | meaning of `pass` |
|---|---|
| `hashes.recomputed` | recomputed SHA-256 of every subject from bytes on disk |
| `pack.reproduced` | re-packed with OpenFace's canonical packing and got the same `infohash_v2` |
| `upstream.matched` | compared every file hash with the upstream source at the pinned revision |
| `license.read` | a person read the licence |
| `pickle.scanned` | ran a named scanner over pickle-format files |
| `code.reviewed` | a person read the repo's code files |
| `weights.loaded` | loaded the weights with a named library and ran a smoke test |

Other well-formed types are allowed. Verifiers show them as unknown, and they never satisfy a policy requirement.

A signer MUST record `hashes.recomputed` only when its own code hashed the files; it MUST NOT accept that check from the person signing. Verifiers cannot tell the difference, so this is on the tool.

## 4. Verifying against files

A verifier checks each sidecar against a folder, a manifest, or both. With neither, nothing binds the signature to an artifact, and the verifier MUST refuse to evaluate. Checking against a manifest alone reads no bytes, so a swapped file would pass: a verifier MUST make that mode something the user asks for by name (`crib verify --manifest-only`), and MUST say in its output that the files were not checked.

- **Folder:** every subject must exist as a regular file at its name, with the subject's SHA-256. Every regular file in the folder must be a subject. The walk MUST refuse symlinks and other non-regular files, and folders named `.git`, rather than skipping them, so nothing can hide.
- **Manifest:** the subjects and the manifest's file list must be the same set of (name, SHA-256) pairs. If the sidecar sets `archive.repo_id`, `revision` or `infohash_v2`, each must equal the manifest's. v0.1 does not recompute `manifest_digest`; that needs OpenFace's own canonicalisation. A manifest's `repo_id` and `revision` are at most 200 bytes, as in a sidecar, since a verifier prints them.

Any mismatch makes that sidecar not count. It is still shown.

## 5. Policy

The policy is the verifier's own file. Lines, `#` comments and blank lines ignored:

```
ed25519:<64 hex> [label]        a trusted attester key
threshold N                     distinct trusted attesters needed (default 1, at most the number of keys)
require-check <type>            a known check every counted sidecar must report as pass
log <origin> ed25519:<64 hex>   the witness log to consult, and its key (at most one)
witness <name> ed25519:<64 hex> a witness whose cosignatures this verifier believes
log-fresh N <max-age>           the log's latest checkpoint must be cosigned by N of these
                                witnesses, each no older than max-age (a Go duration: 24h, 90m)
require-log                     count only sidecars in the log (needs a log-fresh line)
```

A sidecar **counts** when: it parses and its signature verifies (sections 2 and 3), its key is in the policy, it has no file mismatches (section 4), it reports `pass` for every `require-check`, it reports `fail` for no check at all, and, when the verifier reads a log, its attester has not withdrawn it (section 8). With `require-log`, it must also be in the log. With `log-fresh`, the verifier MUST refuse a log copy that is not fresh (section 7.3) and MUST refuse to verify without a log. An attester that reports a failure is not vouching for the files, whatever the policy asks for. A key counts at most once, however many sidecars it signed. The policy is **met** when the number of distinct counted keys is at least the threshold.

A verifier MUST refuse a policy that lists one witness key under two names, or a witness with the log's own key. A cosignature does not sign the witness's name, so anyone could copy one witness's cosignature under a second name, and one key would count as two witnesses toward `log-fresh`. The same key may appear as an attester and a witness; that is the policy author's choice. A verifier MUST also refuse a log origin or witness name that breaks the signed-note name rule (section 7.1), so a name with a `+`, a control character or an invisible character is an error, not a witness that never matches. For the same reason it MUST refuse a second `threshold` line, which would otherwise replace the first when two policy files are joined, and `witness` lines with no `log` line, which would never be used.

Withdrawals only reach a verifier that reads the log. A consumer who wants them to always apply sets `require-log`, so a sidecar handed over outside the log cannot count.

## 6. Output safety

Everything in a sidecar, manifest or log is attacker-controlled. Before printing any of it, a verifier MUST replace control characters (including ESC), Unicode format characters, U+2028, U+2029 and invalid UTF-8, so a sidecar cannot recolour, hide or reorder the verifier's output. Free text (name hints, notes, check details, file names) SHOULD also have whitespace runs collapsed and be cut short, so it cannot pad itself across the terminal width and make a fake line of the verifier's own output appear under it. `crib` cuts at 100 characters.

## 7. Witness log

The log proves that a sidecar existed no later than a time someone other than the attester vouched for.

### 7.1 Entries and checkpoints

- An entry is the SHA-256 of a sidecar's decoded payload: the signed bytes, not the file. Re-spacing the envelope JSON does not change the entry. Entries are unique and only appended; readers MUST refuse a log that repeats one.
- The tree is RFC 6962: leaf hash `SHA-256(0x00 || entry)`, interior node `SHA-256(0x01 || left || right)`, empty tree `SHA-256("")`.
- A checkpoint is a C2SP `tlog-checkpoint` body of exactly three lines: origin, tree size in canonical decimal, root in canonical standard base64. v0.1 allows no extension lines.
- The log operator signs it as a C2SP `signed-note` with Ed25519: signature line `"— " name " " base64(keyhash || sig)` (the prefix is U+2014 then a space, as signed-note requires), `keyhash = SHA-256(name || "\n" || 0x01 || pubkey)[:4]`, and the key name is the origin.
- A witness adds a C2SP `tlog-cosignature` v1 line: `keyhash = SHA-256(name || "\n" || 0x04 || pubkey)[:4]`, signed message `"cosignature/v1\ntime " T "\n" || checkpoint text`, blob `T as 8-byte big-endian || sig`.
- Origins and key names MUST be 1 to 256 bytes of valid UTF-8 with no spaces, `+`, control or format characters.
- A note MUST NOT contain a carriage return.
- Signature lines are not signed, so anyone relaying a note can add lines. When checking a key, a verifier SHOULD try only the first line whose name and key hash match it, so decoy lines cannot multiply its work. (A relay that inserts a decoy first can make a good checkpoint fail, but it could also just withhold the checkpoint.)

- Every entry's document is published in the log: `sidecars/<entry hex>.crib.json` or `withdrawals/<entry hex>.crib.json`, exactly one of the two. Its payload SHA-256 MUST equal the entry, and it MUST be a valid sidecar or withdrawal. So the log is where verifiers find sidecars, and an operator or attester cannot log a hash and keep the sidecar back.

**Limits.** Every reader reads every checkpoint and every published document on every run, and the log is append-only, so a log is capped:

- at most 65,536 entries;
- each published document at most 4 MiB (about 20,000 files' worth of subjects);
- all published documents together at most 256 MiB;
- each checkpoint and `fresh/` file at most 64 KiB, with at most 100 signature lines;
- all checkpoints together at most 128 MiB.

An operator MUST NOT append an entry that would take its log past a limit, and readers and witnesses MUST refuse a log that is past one. A log has at most one checkpoint per size, so a reader MUST refuse a log with more checkpoints than its entries plus one, before reading any of them. A log need not have a checkpoint for every size: one append of several documents writes one checkpoint. A log that reaches a limit is full: its operator starts a new log under a new origin, and the full log stays readable for the sidecars and withdrawals already in it.

v0.1 has no public submission: the operator decides what to append. An operator that accepts documents from others should limit how much each submitter may add, since everything appended is a permanent cost to every reader.

crib stores a log as a folder: `entries.txt` (one lowercase hex entry per line), `checkpoints/<size>` (one note per size), `fresh/<size>` (refresh cosignatures, see 7.2), `sidecars/` and `withdrawals/`. Readers MUST refuse a log whose `entries.txt`, `checkpoints`, `fresh` or `fresh/<size>` is a symbolic link, since a pulled repo could point them anywhere.

### 7.2 Witness rules

A witness pins one log's origin and key, and remembers the last size and root it cosigned, its cosignature on that checkpoint, and the time of its newest cosignature. Before cosigning a new checkpoint it MUST check:

1. the checkpoint is signed by the pinned key for the pinned origin;
2. the checkpoint's size and root match the entries, and every older checkpoint in the log passes a reader's checks (7.3) too: an older one signed over other entries is proof of a forked log;
3. the size is not smaller than the last size it cosigned;
4. the first (last size) entries still give the root it cosigned;
5. every entry has its published document, valid, with a matching payload hash;
6. its clock is not earlier than its newest cosignature, remembered or found in the log. A clock that went backwards would give entries a bound earlier than the truth. It MUST also refuse a clock before 2025-01-01T00:00:00Z. No crib log is that old, so the clock is wrong, and on a first run there is no earlier cosignature to show it. It SHOULD also stop when its clock is more than 48 hours past that cosignature: a clock far ahead signs a time that, once it arrives, makes an old copy of the log look fresh;
7. the checkpoint at the last size it cosigned is still in the log and still carries its cosignature. A reader cannot tell a deleted checkpoint or a stripped cosignature from one never written, so the witness is where removing that evidence shows.

A witness runs on a schedule, and cosigns the latest checkpoint each time, even when the log has not grown. A recent cosignature is how verifiers tell a current copy of the log from an old one. Each witness works in its own copy of the log, and runs one at a time: a cosignature is added by rewriting the checkpoint file, so two writers on one copy can lose a line. `crib witness cosign` holds a lock beside its state file while it cosigns and refuses to start while another run holds it.

A witness MUST NOT replace or remove its first cosignature on a checkpoint: that cosignature's time is the bound verifiers report (7.3), and replacing it would move the bound later every time the witness ran. When it cosigns a checkpoint it has already cosigned, it writes the new cosignature to `fresh/<size>` instead. That file is a signed note with exactly the checkpoint's text, the log's signature, and each witness's newest refresh cosignature (never one older than the witness's line already there, unless its operator confirmed that line's time was ahead, as `--clock-checked` does below; if its clock has not moved past its newest cosignature, it writes nothing and reports an error, so a stuck clock does not look like a refresh). It is a separate file so that a witness refreshing never rewrites the checkpoint.

It MUST NOT write a cosignature that would take a file past a limit in 7.1. Signature lines are unsigned, so a relay can fill a checkpoint with junk ones, and one line more would make the log unreadable.

If any check fails it MUST refuse and SHOULD tell people, because a log that shrank, rewrote history or hid a document is lying to someone.

Checks 6 and 7 can also stop a witness that did nothing wrong, so a witness needs a way on that its operator takes on purpose, one run at a time. `crib witness cosign` has two:

- `--clock-checked <time>`, naming exactly the cosignature time a clock refusal showed, is the operator's word that the clock is right now. After a clock that was ahead, the witness records the span from now to that time and from then on leaves its own cosignatures in that span out of check 6. Verifiers need nothing from it: they skip a cosignature more than 5 minutes ahead and one earlier than the same witness's on a smaller checkpoint (7.3), so cosigning again with the right clock can only make a bound later, never earlier. Because the flag must name that exact time, a copy left in a script cannot pass a later jump. The flag does not cancel the ahead cosignatures: when their time arrives, a copy of the log kept from that day counts as fresh. A witness whose clock was far ahead SHOULD therefore retire its key, and policies that name it should drop it before that time comes.
- `--resubmit` puts back the witness's cosignature for check 7 from the copy it remembers, if that copy verifies on the checkpoint. It covers a cosignature the log never took (a pull request closed unmerged) and a line under the witness's name and key that does not verify. It never replaces a cosignature that verifies.

**Network witnesses.** A public witness service that speaks [C2SP tlog-witness](https://c2sp.org/tlog-witness) can also cosign a crib log. It never reads the log and does not follow the rules above. The operator sends it the latest checkpoint with a consistency proof (RFC 6962, section 2.1.2) from the last size it cosigned, and it answers with a cosignature in the same format. Only Ed25519 cosignatures (key type 0x04) count in v0.1.

Its cosignature says that, at that time, this was the largest version of the log it had seen, and that it extends every version it cosigned before. A verifier can use it in a `witness` policy line like any other, and its time bounds (7.3) are as good. It says less than a crib witness's cosignature:

- It knows only the checkpoints it was sent, and anyone can send it one: the log's signature is all it asks for. Until it is sent a newer checkpoint, anyone holding an older copy, the operator included, can get that copy a new cosignature and so keep it fresh. A `log-fresh` count SHOULD NOT be one that network witnesses alone can meet.
- It does not check that entries' documents are published or valid (check 5), nor that the older checkpoints in the log match the entries (check 2). Verifiers check both themselves.
- It does not notice a deleted checkpoint or a stripped cosignature (check 7). A log SHOULD therefore have at least one crib witness too.
- Its clock and its key are in the hands of whoever runs it.

An operator who sends checkpoints:

- MUST send only checkpoints it has published, and MUST treat a checkpoint as final once anyone else can read it, an open pull request included, since they can send it too. A witness that cosigned a checkpoint refuses any log that does not extend it, so once a checkpoint was sent and then dropped, that witness never cosigns the log again.
- SHOULD send each new checkpoint as soon as it is published, as well as on a schedule, and try again soon with a witness that failed. The gap is how long an older copy can be kept fresh.
- MUST verify the cosignature with the witness's published key before writing it to the log, and MUST NOT write one timed more than 5 minutes from its own clock, or earlier than that witness's newest one in the log, leaving out any that are still more than 5 minutes ahead.
- MUST write it where a crib witness would: a witness's first cosignature on a checkpoint into `checkpoints/<size>`, later ones into `fresh/<size>`.

`crib log send` does the last two, and refuses a log with a document missing. It cannot see what is published, so the first two are up to the operator. It needs no private key. One program at a time may write to a copy of the log.

### 7.3 Reading the log

A verifier with a `log` policy line checks every checkpoint, in increasing size, in one pass over the entries: origin, log signature, and root against the matching prefix of the entries. It also checks every entry's published document as in 7.1. If anything fails, the whole log is refused. For each sidecar it then reports the entry index and the earliest cosignature time, from a witness in its policy, on any checkpoint that includes the entry. It ignores cosignatures timed more than 5 minutes after its own clock: a witness whose clock is that far ahead proves nothing. Going through checkpoints in increasing size, it also ignores a cosignature timed earlier than one the same witness made on a smaller checkpoint (and not itself ignored): that witness's clock went backwards, and the earlier time would be a bound earlier than the truth. That time is an upper bound on when the sidecar existed. With no such cosignature, it reports the sidecar as logged but not yet witnessed.

Time bounds come only from `checkpoints/`, never from `fresh/`. A verifier reads `fresh/<size>` for the latest checkpoint only, and refuses the log if that file exists but is not a note whose text is exactly the latest checkpoint's text. A witness's freshness time is the newest, of its cosignature on the latest checkpoint and its cosignature in `fresh/<size>`, that is no more than 5 minutes after the verifier's own clock. A time further ahead proves nothing, and it MUST NOT hide the other one: a witness that recovered from a clock that was ahead (7.2) leaves the ahead time on the checkpoint and its right times in `fresh/<size>`. Older `fresh/` files are ignored.

A verifier with `log-fresh N max-age` also counts the witnesses in its policy whose freshness time on the **latest** checkpoint is no older than max-age. Fewer than N, and it refuses the log as a stale copy. Without this, anyone who kept a copy of the log from before a withdrawal, or a log operator showing one verifier an old or forked view, could hide the withdrawal. The verifier also prints the latest checkpoint's size and its newest trusted cosignature, with or without `log-fresh`.

A verifier MAY also keep a state file, as a witness does: the size and root of the latest checkpoint it accepted from this log. On the next run it MUST refuse the log unless it still has at least that many entries and the first (size) entries still give that root, and it records the new latest checkpoint only after the log passes every other check. This catches a log operator showing it a different history between its own runs, without relying on witnesses. Like a witness's, its protection starts from its first run. `crib verify --log <folder> --state <file>` does this.

### 7.4 Finding sidecars

Given the log and a manifest, a verifier finds the sidecars to evaluate by reading every published sidecar whose `archive.repo_id` and `archive.revision` equal the manifest's and whose attester key is in its policy (`crib verify --log <folder> --manifest m.json --dir <folder>`, naming no sidecars). Anyone can log a sidecar naming any archive, so leaving out other keys keeps spam from burying the report; the verifier says how many it left out. The same caps apply as for sidecars passed by hand (1,000 sidecars, 256 MiB). Matching only chooses which sidecars to look at; each is then checked in full as in sections 4 and 5. Sidecars can still be passed by hand, from anywhere.

## 8. Withdrawals

An attester takes back sidecars with a withdrawal: a DSSE envelope like a sidecar, with payload type `application/vnd.cribprotocol.withdrawal+json`, so neither can be read as the other. The payload:

```json
{
  "_type": "https://cribprotocol.com/withdrawal/v0.1",
  "key": "ed25519:<64 lowercase hex>",
  "withdrawn_at": "2026-12-13T09:00:00Z",
  "sidecars": ["<payload sha256 of a withdrawn sidecar>"],
  "reason": "the licence check was wrong"
}
```

- `key` signs the envelope, under the same key rules as an attester key. `keyid`, if present, MUST equal it.
- Exactly one of `sidecars` (1 to 1,000 distinct payload SHA-256 values, 64 lowercase hex) or `"all_by_key": true`. The second withdraws every sidecar `key` ever signed, for a lost or retired key; anyone holding a stolen key can send it, which only costs that key its standing.
- `withdrawn_at` is RFC 3339 UTC ending in `Z`, the withdrawer's own clock. It is informational: a verifier MUST NOT use it to decide which sidecars a withdrawal covers. So an `all_by_key` withdrawal also covers sidecars signed after its `withdrawn_at`, and an attester can sign one when making a key and keep it offline (8.1). `reason` is optional, at most 2,000 bytes.
- The same strict JSON rules as section 3.1, with exactly these keys.

A withdrawal takes effect when it is in the log the verifier reads, and only for sidecars signed by its own `key`: nobody can withdraw someone else's sidecar. It cannot be undone; an attester who withdrew by mistake signs a new sidecar.

### 8.1 Rotating a key

v0.1 has no message linking an old key to a new one. A key is trusted only because a verifier's policy lists it, so rotating a key means changing policies:

1. The attester makes a new key and gives it to policy authors over the channel they used for the old one. A sidecar or the log is not that channel: anything signed by the old key proves nothing if that key is the reason for rotating.
2. The attester signs with the new key from then on, and re-signs any earlier sidecars that should keep counting.
3. Each policy author replaces the old key with the new one in a single edit. A policy that lists both lets one attester count twice toward `threshold`.
4. The attester logs an `all_by_key` withdrawal under the old key once policies have moved. From then on, nothing the old key signed counts for a verifier that reads the log, including sidecars signed later.

For a lost or stolen key, step 4 comes first. It needs only the old key, which the thief also has, but a thief can never undo it, so it shuts the key off for every verifier that reads the log. The rest follows as above. A key that is lost, not just stolen, can no longer sign, so an attester SHOULD sign an `all_by_key` withdrawal when making the key and keep it offline, ready to log. Whoever holds that file can only shut the key off, never sign with it.

A signed "this key hands over to that key" message is left out on purpose. It would be signed by the old key, so a thief could name their own key as the successor, at exactly the moment the old key is in doubt.

## 9. Test vectors

- `testdata/vectors/sidecars.json` indexes `testdata/vectors/sidecars/`: 47 sidecars, each exact bytes. For each, `valid` says whether a v0.1 verifier must accept it, and `signature_valid` says whether the signature alone is good (one signature, verifying over the decoded payload with the key named in it). Valid ones also give the attester key and `payload_sha256`. Many invalid vectors have good signatures, so a verifier that checks only signatures will accept them and fail the suite.
- `testdata/vectors/log.json` and `log-checkpoint`: a log of the distinct valid sidecars' payload hashes, its checkpoint signed by the log key and cosigned by one witness, with verifier keys in the signed-note `name+hash+key` form. It opens with Go's `golang.org/x/mod/sumdb/note` and transparency-dev's cosignature verifier.
- Test keys are `Ed25519 seed = SHA-256("crib test vector key " || name)`. They are public by construction.

- `testdata/vectors/withdrawals.json` indexes `testdata/vectors/withdrawals/`: 5 withdrawals in the same form. `good-named` withdraws the sidecar vector `good-full`.
- `testdata/vectors/notes.json` indexes `testdata/vectors/notes/`: 20 checkpoint notes over three fixed entries (7.1). For each, `log_valid` says whether it is a v0.1 checkpoint for the given origin, signed by the log key, whose root is the tree hash of the first `size` entries, and `cosigned_at` gives the time of a valid cosignature by the witness, if there is one.
- `testdata/vectors/policy.json` and `testdata/vectors/policy/`: 7 sidecars by six attesters over one manifest, and 38 policy files (section 5). For each policy, `policy_valid` says whether a verifier must accept it. For the 13 evaluation cases, `counted` names the attesters whose sidecars count against the manifest, with no folder and no log, and `met` says whether the policy is met.

- `testdata/vectors/logs.json` and `testdata/vectors/logs/`: 27 log folders as a reader finds them (7.1 to 7.3, 8). Seven are valid: for those, the index gives each entry's earliest trusted cosignature time as seen by a reader whose clock reads `now` (one case has cosignatures timed after it, in another a witness's clock went backwards, and in a third it was ahead and then put right), each trusted witness's freshness time on the latest checkpoint (with and without `fresh/`), the sidecars withdrawn by their own key, freshness counts at given times including the 5-minute skew, and which keys count for four policies, with and without `require-log`. The other 20 break one rule each and must be refused. An untrusted witness also cosigns, earliest, so a reader that trusts every cosignature reports the wrong time.

`scripts/xverify.py --vectors <index>` checks every answer in any of these indexes, and the log vector, with an implementation that shares no code with `crib`.

## 10. Known limits

- **Hedging is visible, not prevented.** An attester can sign both a `pass` and a `fail` version of a sidecar early. Since every logged entry's document is published (7.1), both versions are public with their times, and readers can see the attester did it.
- **Withdrawals need the log.** A verifier that does not read the log never sees them, unless its policy says `require-log`.
- **Freshness has a window.** With `log-fresh N max-age`, a copy taken before a withdrawal still passes until its newest cosignature is older than max-age, so a withdrawal reaches every verifier within max-age of its witnesses next running, not at once. A shorter max-age needs witnesses that run more often. N witnesses that all sign a stale or forked view together defeat it, as does a verifier whose own clock is wrong. Without `log-fresh`, there is no bound at all.
- **Witness first use.** A witness with no state file cosigns whatever log it is first shown. Its protection starts from that first cosignature.
- **Manifest digest not recomputed.** See section 4.
- **One log per policy.** A policy names one log, so when a log is full (7.1) and its operator starts a new one, verifiers have to change their policy, and `require-log` then counts only sidecars in the new log.

## 11. Not in v0.1

- Finding sidecars without a manifest, or on attesters' own sites (`/.well-known/crib/`), planned as a second source after the log.
- Logs larger than a git repo: C2SP `tlog-tiles` and consistency proofs in place of re-reading every entry.
- Public submission to a log, with per-submitter limits.
- Requiring witnessed sidecars in the policy.
- A successor key named in advance, so a rotation can be checked without waiting for every policy author (8.1).
- Keys other than Ed25519.

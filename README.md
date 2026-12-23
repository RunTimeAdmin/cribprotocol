<p align="center">
  <img src="docs/crib-tag.svg" width="240" alt="The Crib mascot: a smiling luggage tag with three ticked checks, tied to a crate of model files that carries witness stamps">
</p>

<h1 align="center">Crib Protocol</h1>

<p align="center">
  Signed notes on what was checked.<br>
  <a href="https://cribprotocol.com">Website</a> ·
  <a href="docs/SPEC.md">Spec</a> ·
  <a href="KEYS.md">Keys</a> ·
  <a href="https://github.com/RunTimeAdmin/crib-log">Test log</a>
</p>

<p align="center">
  <a href="https://github.com/RunTimeAdmin/cribprotocol/actions/workflows/ci.yml"><img src="https://github.com/RunTimeAdmin/cribprotocol/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
</p>

With Crib, anyone who inspects a model archive signs what they checked and how each check came out, and your policy decides whose word counts.

OpenSSF Model Signing tells you the files are the ones the publisher released. Sigstore tells you who signed. Crib answers a third question: what did other people check in these files, and how did each check come out? It uses the same DSSE envelope and in-toto Statement as model signing. The new part is a signed list of named checks (`hashes.recomputed`, `upstream.matched`, `license.read`, `pickle.scanned`, `weights.loaded` and two more), each marked pass, fail or skipped, a threshold of independent attesters, and a signed withdrawal for the attester who got it wrong.

The test log holds one real sidecar, on the OpenFace archive of `Qwen/Qwen2.5-0.5B`. Its attester recomputed all 10 file hashes and matched them to Hugging Face. It makes no claim about the licence. So the same sidecar meets one policy and fails another:

```
$ ./crib verify --policy policy.txt --manifest m.json --manifest-only --log crib-log
  check     hashes.recomputed  pass    crib 0.1.0-dev 10 of 10 files match the manifest
  check     upstream.matched   pass    all 10 files match huggingface.co at 060db6499f32 (1 by LFS sha256, 9 by git blob sha1)
  counted   yes
policy MET: 1 trusted attester(s) counted, 1 required

# the same run with "require-check license.read" in policy.txt
  MISSING   required check license.read (pass)
  counted   no
policy NOT MET: 0 trusted attester(s) counted, 1 required
```

> [!NOTE]
> **v0.1 draft.** The tools work end to end: a real model archive is signed with the project's own key and sits in a public test log, which you can [check yourself](#try-it). But the format may still change, the only log is a test log, cosigned so far only by test and staging witnesses from the [witness-network.org](https://witness-network.org/) list, and nothing has had an outside audit. Don't rely on it for anything that matters yet.

Sidecars go into an append-only Merkle log (C2SP checkpoints, RFC 6962) that witnesses can cosign, so the time a sidecar existed rests on more than the attester's clock. `crib verify` runs offline from one Go binary. The spec ships with 47 sidecar and 5 withdrawal test vectors, and a separate Python checker that shares no code with `crib` reaches the same answers on all of them.

```sh
git clone https://github.com/RunTimeAdmin/cribprotocol && cd cribprotocol
go build ./cmd/crib && go test ./...
```

[Try it](#try-it) runs the check above against OpenFace's live manifest.

## Why

A hash tells you two copies of a file are the same. It doesn't tell you whether anyone looked inside, compared it with where it came from, or read its licence. Mirrors and archives of open models widen that gap: you download from someone you may never have heard of, and the only promise is that the bytes match a list they also wrote.

Crib lets anyone who checks an archive sign what they checked, and lets you decide whose word counts.

## How it works

```mermaid
flowchart TB
    A["Attester checks an archive"] -- signs --> S["Sidecar: file hashes + checks"]
    S -- appended to --> L[("Append-only log")]
    W["Witnesses"] -- cosign --> L
    L -- "verified against your policy" --> V["You decide whose word counts"]
```

- **Sidecars.** A sidecar is a DSSE envelope (Ed25519) carrying an in-toto Statement: the SHA-256 of every file the attester checked, and the checks they ran, each reported as pass, fail or skipped.
- **Your policy decides.** You list the attester keys you trust and how many must agree. Nobody else ranks or approves attesters.
- **A witness log gives times.** Sidecars go into an append-only Merkle log (C2SP checkpoints, RFC 6962). Witnesses cosign it, which bounds when a sidecar existed and makes a rewrite of its history visible. A witness log is agreement among the people who run and watch it, not global consensus.
- **Withdrawals.** An attester can take back a sidecar, or everything a lost key signed, with a signed withdrawal in the log.

The rules are in [docs/SPEC.md](docs/SPEC.md). The reasons behind them are in [docs/DESIGN.md](docs/DESIGN.md) and [docs/decision-discovery-withdrawal.md](docs/decision-discovery-withdrawal.md).

## Try it

The test log holds one sidecar, on the OpenFace archive of `Qwen/Qwen2.5-0.5B` at revision `060db6499f32`. This checks it against OpenFace's manifest without downloading the model. It needs Go 1.27.5 or later, git, curl and jq:

```sh
cd "$(mktemp -d)"
git clone -q https://github.com/RunTimeAdmin/cribprotocol
(cd cribprotocol && go build -o ../crib ./cmd/crib)
git clone -q https://github.com/RunTimeAdmin/crib-log
curl -fsS https://openface.co/api/v1/repos/model/Qwen/Qwen2.5-0.5B | jq '.manifest' > m.json
cat > policy.txt <<'EOF'
ed25519:19a91c371793eb0221fbc7c3c49ad1ac76f2714e7c5d555f2f2dcc4e265c23e8 RunTimeAdmin
threshold 1
require-check upstream.matched
log cribprotocol.com/log/test-1 ed25519:f275631534b7859a3700112e2911816b81ddb97e0b0f7fd576c7f27d12e89349
EOF
./crib verify --policy policy.txt --manifest m.json --manifest-only --log crib-log
```

The policy trusts one attester key, requires the "matches Hugging Face upstream" check, and finds the sidecar in the log. It should end with `policy MET`: that key signed those checks for exactly the file hashes in the manifest. With `--manifest-only` it says nothing about files on your disk; give `--dir <folder>` instead to hash them too. Check both keys against [KEYS.md](KEYS.md) before you trust them.

To watch the log as a witness, see [WITNESS.md](https://github.com/RunTimeAdmin/crib-log/blob/main/WITNESS.md).

## Build and test

Go 1.27.5 or later.

```
go build ./cmd/crib
go test ./...
```

A build from a git checkout reports its commit in `crib version` and in every sidecar it signs, for example `0.1.0-dev+0814162c9c43`, with `.dirty` added when `git status` shows anything, untracked files included. A release build sets the version itself with `-ldflags "-X github.com/RunTimeAdmin/cribprotocol/attest.Version=<version>"`.

`testdata/vectors` holds 47 sidecar and 5 withdrawal test vectors, each with whether a verifier must accept it, a witness log, 20 checkpoint notes, 38 policies and 27 log folders. `scripts/xverify.py` checks the signature, log and policy answers with an implementation that shares no code with `crib`:

```
python -I scripts/xverify.py --vectors testdata/vectors/sidecars.json
python -I scripts/xverify.py --vectors testdata/vectors/withdrawals.json
python -I scripts/xverify.py --vectors testdata/vectors/log.json
python -I scripts/xverify.py --vectors testdata/vectors/notes.json
python -I scripts/xverify.py --vectors testdata/vectors/policy.json
python -I scripts/xverify.py --vectors testdata/vectors/logs.json
```

`scripts/e2e.ps1` runs the CLI end to end with real key files in a temporary folder.

## Using crib

```
crib keygen --out <file> [--encrypt]
crib key encrypt --in <plain key file> --out <file>
crib sign   --key <file> --out <file> [--manifest <m.json> [--manifest-digest <64 hex>]] [--dir <folder>]
            [--check type=result[:detail]]... [--name-hint <text>] [--note <text>]
crib verify --policy <file> --dir <folder> [--manifest <m.json>] [--log <folder> [--state <file>]] [<sidecar>...]
crib verify --policy <file> --manifest <m.json> --manifest-only [--log <folder>] [<sidecar>...]
crib withdraw --key <file> --out <file> [--reason <text>] (--all | <sidecar>...)

crib log init   --dir <log folder> --origin <name> --key <file>
crib log add    --dir <log folder> --key <file> <sidecar or withdrawal>...
crib log send   --dir <log folder> --origin <name> --log-key ed25519:<hex> --witnesses <file>
crib witness cosign --dir <log folder> --origin <name> --log-key ed25519:<hex>
                    --name <witness name> --key <file> --state <file>
                    [--clock-checked <time>] [--resubmit]
```

With `--log` and no sidecars named, `verify` finds the log's sidecars for the manifest's archive. `--manifest-only` checks sidecars against the manifest without reading any files.

Without `--log`, `verify` says it did not check withdrawals, since they live in the log. When one key signed the same files with a check as `pass` in one sidecar and `fail` in another, `verify` marks both `CONFLICT`. That is shown only: it doesn't change what counts (spec section 10, hedging).

A policy file, one directive per line:

```
ed25519:<64 hex> alice
ed25519:<64 hex> bob
threshold 2
require-check license.read
log cribprotocol.com/log/test ed25519:<64 hex>
witness witness-b ed25519:<64 hex>
log-fresh 1 24h
require-log
```

`verify` exits 0 when the policy is met, 1 when it is not, and 2 on bad input.

### Public witnesses

`crib log send` asks public witness services, the kind listed at [witness-network.org](https://witness-network.org/), to cosign the log's latest checkpoint. It writes the answers that verify into the log folder, ready to commit, and prints the policy line for each witness. It needs no private key. The witnesses file has one line per witness, with the verifier key and submission URL from its own page:

```
witness.example/w1+<8 hex>+<base64> https://witness.example/w1
```

Each witness's operator must add your log first. `log send` prints the log's verifier key to give them. Push a checkpoint before you send it: once a witness has cosigned one, the log can never go back. Anyone who can read a checkpoint can send it, so treat one as final from the moment it is public, even in an open pull request. Send each new checkpoint as soon as it is pushed, and once a day when the log has not grown. Do not let `log-fresh` pass on public witnesses alone: until they are sent a newer checkpoint, anyone can have them refresh an old copy. What such a witness proves, and what it does not, is in [SPEC 7.2](docs/SPEC.md#72-witness-rules).

### Keys

A key file is readable by its owner only. On Windows, crib sets an access list with the owner alone, since file modes do nothing there.

`keygen --encrypt` and `key encrypt` write the key as a passphrase-encrypted [age](https://age-encryption.org) file, which `age -d` can also decrypt. `key encrypt` leaves the plain file in place: check that the new one works, then delete the old one yourself. crib asks for the passphrase on the terminal. For a run with no terminal, such as a scheduled witness, put the passphrase in a file readable only by you and name it in `CRIB_PASSPHRASE_FILE`. crib refuses the file if other users can read it.

To keep the key out of any file crib reads, hold it in ssh-agent and pass `--key ssh-agent:ed25519:<public key hex>` wherever a key file goes. crib asks the agent to sign and never sees the private key. The agent must hold an Ed25519 key: crib finds it through `SSH_AUTH_SOCK`, or on Windows through the OpenSSH agent service. Every signature the agent returns is checked before crib uses it.

Use a key made for crib alone, not one you also log in to servers with. Anything that can reach the agent can ask it to sign, so a key shared with SSH can sign sidecars for any program running as you, and any server you forward the agent to. Add it with `ssh-add -c` where your agent supports confirmation, so each signature asks you first.

## Licence

Copyright 2026 Crib Protocol contributors.

- Code, scripts and test vectors: [Apache License 2.0](LICENSE).
- The specification and other documents in `docs/`: [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/) (CC BY 4.0). See [docs/LICENSE](docs/LICENSE).

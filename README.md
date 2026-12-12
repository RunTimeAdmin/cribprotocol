# Crib Protocol

Signed attestations for content-addressed archives. An attester signs a small sidecar that says which files they checked, what they checked, and when. Anyone can verify it offline and decide whose word to count.

Status: draft v0.1. The format may still change. Do not rely on it for anything that matters yet.

## What it does

- **Sidecars.** A sidecar is a DSSE envelope (Ed25519) carrying an in-toto Statement: the SHA-256 of every file the attester checked, and the checks they ran, each reported as pass, fail or skipped.
- **Your policy decides.** You list the attester keys you trust and how many must agree. Nobody else ranks or approves attesters.
- **A witness log gives times.** Sidecars go into an append-only Merkle log (C2SP checkpoints, RFC 6962). Witnesses cosign it, which bounds when a sidecar existed. A witness log is agreement among the people who run and watch it, not global consensus.
- **Withdrawals.** An attester can take back a sidecar, or everything a lost key signed, with a signed withdrawal in the log.

The rules are in [docs/SPEC.md](docs/SPEC.md). The reasons behind them are in [docs/DESIGN.md](docs/DESIGN.md) and [docs/decision-discovery-withdrawal.md](docs/decision-discovery-withdrawal.md).

## Build and test

Go 1.27.5 or later.

```
go build ./cmd/crib
go test ./...
```

`testdata/vectors` holds 47 sidecar and 5 withdrawal test vectors, each with whether a verifier must accept it, a witness log, 20 checkpoint notes, 38 policies and 23 log folders. `scripts/xverify.py` checks the signature, log and policy answers with an implementation that shares no code with `crib`:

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
crib sign   --key <file> --out <file> [--manifest <m.json>] [--dir <folder>]
            [--check type=result[:detail]]... [--name-hint <text>] [--note <text>]
crib verify --policy <file> --dir <folder> [--manifest <m.json>] [--log <folder> [--state <file>]] [<sidecar>...]
crib withdraw --key <file> --out <file> [--reason <text>] (--all | <sidecar>...)

crib log init   --dir <log folder> --origin <name> --key <file>
crib log add    --dir <log folder> --key <file> <sidecar or withdrawal>...
crib witness cosign --dir <log folder> --origin <name> --log-key ed25519:<hex>
                    --name <witness name> --key <file> --state <file>
```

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

### Keys

A key file is readable by its owner only. On Windows, crib sets an access list with the owner alone, since file modes do nothing there.

`keygen --encrypt` and `key encrypt` write the key as a passphrase-encrypted [age](https://age-encryption.org) file, which `age -d` can also decrypt. `key encrypt` leaves the plain file in place: check that the new one works, then delete the old one yourself. crib asks for the passphrase on the terminal. For a run with no terminal, such as a scheduled witness, put the passphrase in a file readable only by you and name it in `CRIB_PASSPHRASE_FILE`.

To keep the key out of any file crib reads, hold it in ssh-agent and pass `--key ssh-agent:ed25519:<public key hex>` wherever a key file goes. crib asks the agent to sign and never sees the private key. The agent must hold an Ed25519 key: crib finds it through `SSH_AUTH_SOCK`, or on Windows through the OpenSSH agent service. Every signature the agent returns is checked before crib uses it.

Use a key made for crib alone, not one you also log in to servers with. Anything that can reach the agent can ask it to sign, so a key shared with SSH can sign sidecars for any program running as you, and any server you forward the agent to. Add it with `ssh-add -c` where your agent supports confirmation, so each signature asks you first.

## Licence

Copyright 2026 Crib Protocol contributors.

- Code, scripts and test vectors: [Apache License 2.0](LICENSE).
- The specification and other documents in `docs/`: [Creative Commons Attribution 4.0](https://creativecommons.org/licenses/by/4.0/) (CC BY 4.0). See [docs/LICENSE](docs/LICENSE).

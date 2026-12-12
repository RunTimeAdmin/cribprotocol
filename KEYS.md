# Crib keys

The keys the Crib project uses itself. A Crib key is trusted only because a verifier's policy lists it (spec section 5), so this page is where to get them. The same list is in [KEYS.md](https://github.com/RunTimeAdmin/cribprotocol/blob/main/KEYS.md) in the repository and on [cribprotocol.com/keys.html](https://cribprotocol.com/keys.html); if the two ever disagree, trust neither until they match again.

| Role | Key | Since |
|---|---|---|
| Attester, RunTimeAdmin | `ed25519:19a91c371793eb0221fbc7c3c49ad1ac76f2714e7c5d555f2f2dcc4e265c23e8` | 2026-12-12 |
| Log operator, **test key** | `ed25519:f275631534b7859a3700112e2911816b81ddb97e0b0f7fd576c7f27d12e89349` | 2026-12-12 |

To count the project's sidecars, add this line to your policy:

```
ed25519:19a91c371793eb0221fbc7c3c49ad1ac76f2714e7c5d555f2f2dcc4e265c23e8 RunTimeAdmin
```

The log operator key above is a test key. It signs only the test log, `cribprotocol.com/log/test-1`, published at [github.com/RunTimeAdmin/crib-log](https://github.com/RunTimeAdmin/crib-log) while the tools are tried against a public repository. Do not rely on that log. The real log, `cribprotocol.com/log/1`, will start with a new log operator key, listed here when it does.

## How the keys are kept

- Each key does one job: the attester key never signs checkpoints, and the log key never signs sidecars.
- Both are encrypted at rest and used by hand. Neither sits on a server or in CI.
- A withdrawal of everything the attester key signed (`all_by_key`, spec section 8) was signed when the key was made and is stored apart from the key, off the machine that uses it. If the key is lost or stolen, that withdrawal goes into the log, and from then on nothing the key signed counts for a verifier that reads the log.

## If a key changes

A new key is announced here and in the repository at the same time, with the old one marked retired and the date. The old attester key is then withdrawn as in spec section 8.1. A new key listed here with no withdrawal of the old one in the log is suspect: ask before you trust it.

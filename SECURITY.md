# Security

Please don't open a public issue for a security problem. Use **Report a vulnerability** on this repository's Security tab, or write to david@runtimeadmin.com with "cribprotocol" in the subject. You'll get a reply within a week.

It helps to have the version or commit, the steps to reproduce it, what you saw, and what you think it lets someone do. If you found a live key or someone's personal data, say where it is and leave the value out.

## What to report

- A signature, statement or log proof that `crib` accepts and shouldn't, or a policy that passes without the checks it asks for.
- An archive, manifest or sidecar that makes `crib` run code, or read or write outside the folder it was given.
- A private key that `crib` prints, stores or sends anywhere.
- A mistake in [the spec](docs/SPEC.md) that would let two honest implementations disagree about whether something verifies.

Crib is a v0.1 draft and its log is a test log.

## Fixes

There are no releases. Fixes go into `main`. Please keep the details private until the fix is out. You'll be credited by the name you choose, or not at all if you'd prefer that.

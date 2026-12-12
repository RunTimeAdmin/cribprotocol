"""Independent check of a Crib sidecar signature, written without any crib code.

Rebuilds DSSE's pre-authentication encoding from the spec and verifies the Ed25519
signature with the `cryptography` package. If this and `crib verify` ever disagree about
a signature, one of them is wrong.

    python -I scripts/xverify.py <sidecar.crib.json>...
    python -I scripts/xverify.py --vectors testdata/vectors/sidecars.json
    python -I scripts/xverify.py --vectors testdata/vectors/withdrawals.json

Exit 0 when every signature verifies, 1 otherwise. Checks signatures only, not files or trust.
"""

import base64
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def signature_ok(data: bytes) -> tuple[bool, str]:
    """True when the envelope has exactly one signature and it verifies over the PAE of the
    decoded payload with the ed25519 key named in the payload. Deliberately lenient about
    everything else (JSON strictness, base64 padding bits), so it answers one question only."""
    try:
        dec = json.JSONDecoder()
        env, _ = dec.raw_decode(data.decode("utf-8"))
        payload = base64.b64decode(env["payload"], validate=True)
        statement, _ = dec.raw_decode(payload.decode("utf-8", "surrogateescape"))
        # Sidecars name the key at predicate.attester.key, withdrawals at key.
        key = statement["key"] if "key" in statement else statement["predicate"]["attester"]["key"]
        if not key.startswith("ed25519:"):
            return False, "not an ed25519 key"
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key[len("ed25519:"):]))
        if len(env["signatures"]) != 1:
            return False, "expected one signature"
        sig = base64.b64decode(env["signatures"][0]["sig"], validate=True)
        pub.verify(sig, pae(env["payloadType"], payload))
    except InvalidSignature:
        return False, "BAD signature"
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        return False, f"unreadable: {type(e).__name__}"
    return True, f"signature ok, {key}"


def check(path: str) -> bool:
    with open(path, "rb") as f:
        ok, why = signature_ok(f.read())
    print(f"{path}: {why}")
    return ok


def check_vectors(index_path: str) -> bool:
    """Compare every vector in an index (sidecars.json, withdrawals.json) with its signature_valid field."""
    folder = os.path.splitext(index_path)[0]  # sidecars.json -> sidecars/
    with open(index_path, encoding="utf-8") as f:
        index = json.load(f)
    bad = 0
    for v in index["vectors"]:
        with open(os.path.join(folder, v["file"]), "rb") as f:
            ok, why = signature_ok(f.read())
        if ok != v["signature_valid"]:
            bad += 1
            print(f"DISAGREE {v['file']}: index says {v['signature_valid']}, python says {ok} ({why})")
    print(f"{len(index['vectors']) - bad} of {len(index['vectors'])} vectors agree")
    return bad == 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--vectors":
        sys.exit(0 if check_vectors(sys.argv[2]) else 1)
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    results = [check(p) for p in sys.argv[1:]]
    sys.exit(0 if all(results) else 1)

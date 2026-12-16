"""Independent checks of Crib's rules, written from the spec without any crib code.

Signatures: rebuilds DSSE's pre-authentication encoding and verifies the Ed25519 signature
with the `cryptography` package. Logs (section 7.1): parses signed notes and checkpoints,
checks log signatures and witness cosignatures, and recomputes RFC 6962 roots. Policies
(section 5): parses policy files and decides which sidecars count. If this and `crib` ever
disagree about a vector, one of them is wrong.

    python -I scripts/xverify.py <sidecar.crib.json>...
    python -I scripts/xverify.py --vectors testdata/vectors/sidecars.json
    python -I scripts/xverify.py --vectors testdata/vectors/withdrawals.json
    python -I scripts/xverify.py --vectors testdata/vectors/log.json
    python -I scripts/xverify.py --vectors testdata/vectors/notes.json
    python -I scripts/xverify.py --vectors testdata/vectors/policy.json
    python -I scripts/xverify.py --vectors testdata/vectors/logs.json

Exit 0 when every signature verifies or every vector agrees, 1 otherwise. For sidecars and
withdrawals it checks the signature and the key, not the statement rules, files or trust.
"""

import base64
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


MAX_SIDECAR_BYTES = 16 << 20  # crib's own cap on a sidecar given by hand


def pae(payload_type: str, payload: bytes) -> bytes:
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def signed_key(data: bytes) -> tuple[str | None, str]:
    """The key that signed, and a message. The key is None unless the envelope has exactly one
    signature and it verifies over the PAE of the decoded payload with the ed25519 key the
    payload names. Deliberately lenient about everything else (JSON strictness, base64 padding
    bits), so it answers one question only. Callers must credit a document to this key, never
    to one they read from the payload themselves."""
    try:
        dec = json.JSONDecoder()
        env, _ = dec.raw_decode(data.decode("utf-8"))
        payload = base64.b64decode(env["payload"], validate=True)
        statement, _ = dec.raw_decode(payload.decode("utf-8", "surrogateescape"))
        # Sidecars name the key at predicate.attester.key, withdrawals at key. A sidecar with a
        # stray top-level "key" must not be checked against that one.
        key = statement["predicate"]["attester"]["key"] if "predicate" in statement else statement["key"]
        if not key.startswith("ed25519:"):
            return None, "not an ed25519 key"
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key[len("ed25519:"):]))
        if len(env["signatures"]) != 1:
            return None, "expected one signature"
        sig = base64.b64decode(env["signatures"][0]["sig"], validate=True)
        pub.verify(sig, pae(env["payloadType"], payload))
    except InvalidSignature:
        return None, "BAD signature"
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as e:
        return None, f"unreadable: {type(e).__name__}"
    return key, f"signature ok, {key}"


def check(path: str) -> bool:
    with open(path, "rb") as f:
        data = f.read(MAX_SIDECAR_BYTES + 1)
    if len(data) > MAX_SIDECAR_BYTES:
        key, why = None, f"larger than {MAX_SIDECAR_BYTES} bytes"
    else:
        key, why = signed_key(data)
        # Under a small-order key some signatures verify for every message (section 2).
        if key and not key_ok(key):
            key, why = None, "the key is not a canonical Ed25519 key, or has small order"
    print(f"{path}: {why}")
    return key is not None


def check_vectors(index_path: str) -> bool:
    """Compare every vector in an index (sidecars.json, withdrawals.json) with its signature_valid field."""
    folder = os.path.splitext(index_path)[0]  # sidecars.json -> sidecars/
    with open(index_path, encoding="utf-8") as f:
        index = json.load(f)
    bad = 0
    for v in index["vectors"]:
        with open(os.path.join(folder, v["file"]), "rb") as f:
            key, why = signed_key(f.read())
        ok = key is not None
        if ok != v["signature_valid"]:
            bad += 1
            print(f"DISAGREE {v['file']}: index says {v['signature_valid']}, python says {ok} ({why})")
    print(f"{len(index['vectors']) - bad} of {len(index['vectors'])} vectors agree")
    return bad == 0


# --- Ed25519 public keys (section 2: canonical, not small order) ---

P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def _point(b: bytes):
    """Decode an Ed25519 point per RFC 8032, refusing non-canonical encodings."""
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if x * x % P != x2:
        x = x * SQRT_M1 % P
    if x * x % P != x2:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return x, y


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


def key_ok(s: str) -> bool:
    """ed25519:<64 lowercase hex>, a canonical point that is not of small order."""
    m = re.fullmatch(r"ed25519:([0-9a-f]{64})", s)
    if not m:
        return False
    pt = _point(bytes.fromhex(m.group(1)))
    if pt is None:
        return False
    for _ in range(3):  # 8P
        pt = _add(pt, pt)
    return pt != (0, 1)


def key_bytes(s: str) -> bytes:
    return bytes.fromhex(s[len("ed25519:"):])


def verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- Witness log: RFC 6962 trees, signed notes, checkpoints (section 7.1) ---

def tree_hash(entries: list[bytes]) -> bytes:
    if not entries:
        return hashlib.sha256(b"").digest()
    if len(entries) == 1:
        return hashlib.sha256(b"\x00" + entries[0]).digest()
    k = 1
    while k * 2 < len(entries):
        k *= 2
    return hashlib.sha256(b"\x01" + tree_hash(entries[:k]) + tree_hash(entries[k:])).digest()


class TreeBuilder:
    """tree_hash of a growing list, one leaf at a time: the roots of the complete subtrees so
    far, largest first. Checking every checkpoint of a log takes one pass instead of one each."""

    def __init__(self):
        self.size, self.stack = 0, []

    def add(self, entry: bytes):
        h, n = hashlib.sha256(b"\x00" + entry).digest(), self.size
        while n & 1:  # each trailing one bit is a complete subtree the new one pairs with
            h, n = hashlib.sha256(b"\x01" + self.stack.pop() + h).digest(), n >> 1
        self.stack.append(h)
        self.size += 1

    def root(self) -> bytes:
        if not self.stack:
            return hashlib.sha256(b"").digest()
        h = self.stack[-1]
        for left in reversed(self.stack[:-1]):
            h = hashlib.sha256(b"\x01" + left + h).digest()
        return h


def name_ok(s: str) -> bool:
    if not s or len(s.encode("utf-8")) > 256:
        return False
    return not any(c == "+" or c == "�" or c.isspace() or unicodedata.category(c) in ("Cc", "Cf") for c in s)


def canonical_b64(s: str) -> bytes | None:
    try:
        b = base64.b64decode(s, validate=True)
    except ValueError:
        return None
    return b if base64.b64encode(b).decode() == s else None


MAX_NOTE_BYTES, MAX_SIG_LINES = 64 << 10, 100  # section 7.1


def parse_note(data: bytes):
    """Returns (text, [(name, keyhash, blob)]) or None."""
    if len(data) > MAX_NOTE_BYTES:
        return None
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if "\r" in s or "\n\n" not in s:
        return None
    i = s.index("\n\n")
    text, rest = s[: i + 1], s[i + 2:]
    if not rest.endswith("\n"):
        return None
    sigs = []
    for line in rest[:-1].split("\n"):
        if not line.startswith("— "):
            return None
        name, sep, b64 = line[2:].partition(" ")
        raw = canonical_b64(b64) if sep else None
        if not name_ok(name) or raw is None or len(raw) < 5:
            return None
        sigs.append((name, raw[:4], raw[4:]))
    if len(sigs) > MAX_SIG_LINES:
        return None
    return text, sigs


def parse_checkpoint(text: str):
    """Exactly origin, canonical decimal size and canonical base64 root. Returns (origin, size, root) or None."""
    if not text.endswith("\n"):
        return None
    lines = text[:-1].split("\n")
    if len(lines) != 3 or not name_ok(lines[0]) or not re.fullmatch(r"0|[1-9][0-9]*", lines[1]):
        return None
    root = canonical_b64(lines[2])
    if root is None or len(root) != 32 or int(lines[1]) >= 2**64:
        return None
    return lines[0], int(lines[1]), root


def keyhash(name: str, alg: int, pub: bytes) -> bytes:
    return hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([alg]) + pub).digest()[:4]


def signed_by(note, name: str, pub: bytes) -> bool:
    text, sigs = note
    kh = keyhash(name, 0x01, pub)
    for n, h, blob in sigs:
        if n == name and h == kh:  # first matching line only
            return verify(pub, blob, text.encode("utf-8"))
    return False


def cosigned_at(note, name: str, pub: bytes) -> int | None:
    text, sigs = note
    kh = keyhash(name, 0x04, pub)
    for n, h, blob in sigs:
        if n == name and h == kh:
            if len(blob) != 72:
                return None
            t = int.from_bytes(blob[:8], "big")
            msg = b"cosignature/v1\ntime %d\n" % t + text.encode("utf-8")
            return t if verify(pub, blob[8:], msg) else None
    return None


def note_facts(data: bytes, origin: str, log_pub: bytes, witness: str, wit_pub: bytes, entries: list[bytes]):
    note = parse_note(data)
    if note is None:
        return False, None
    cp = parse_checkpoint(note[0])
    log_valid = (cp is not None and cp[0] == origin and signed_by(note, origin, log_pub)
                 and cp[1] <= len(entries) and tree_hash(entries[: cp[1]]) == cp[2])
    return log_valid, cosigned_at(note, witness, wit_pub)


def check_notes(index_path: str) -> bool:
    folder = os.path.splitext(index_path)[0]
    with open(index_path, encoding="utf-8") as f:
        idx = json.load(f)
    entries = [bytes.fromhex(e) for e in idx["entries"]]
    bad = 0
    for v in idx["vectors"]:
        with open(os.path.join(folder, v["file"]), "rb") as f:
            got = note_facts(f.read(), idx["origin"], key_bytes(idx["log_key"]), idx["witness"],
                             key_bytes(idx["witness_key"]), entries)
        want = (v["log_valid"], v.get("cosigned_at"))
        if got != want:
            bad += 1
            print(f"DISAGREE {v['file']}: index says {want}, python says {got}")
    print(f"{len(idx['vectors']) - bad} of {len(idx['vectors'])} vectors agree")
    return bad == 0


def check_log(index_path: str) -> bool:
    with open(index_path, encoding="utf-8") as f:
        v = json.load(f)
    with open(os.path.join(os.path.dirname(index_path), v["checkpoint_file"]), "rb") as f:
        data = f.read()
    entries = [bytes.fromhex(e) for e in v["entries"]]
    log_pub, wit_pub = key_bytes(v["log_key"]), key_bytes(v["witness_key"])
    problems = []
    if len(entries) != v["size"] or len(set(entries)) != len(entries):
        problems.append("entries do not match the size, or repeat")
    if base64.b64encode(tree_hash(entries)).decode() != v["root_base64"]:
        problems.append("root differs from the RFC 6962 hash of the entries")
    ok, t = note_facts(data, v["origin"], log_pub, v["witness"], wit_pub, entries)
    if not ok or t != v["cosigned_at"]:
        problems.append(f"checkpoint: log signature and root {ok}, cosigned at {t}")
    for name, pub, field in ((v["origin"], log_pub, "log_verifier_key"), (v["witness"], wit_pub, "witness_verifier_key")):
        key_b64 = base64.b64encode(bytes([0x01]) + pub).decode()
        vk = f"{name}+{keyhash(name, 0x01, pub).hex()}+{key_b64}"
        if vk != v[field]:
            problems.append(f"{field} is not the signed-note form of the key")
    for p in problems:
        print(f"DISAGREE {index_path}: {p}")
    print("log vector agrees" if not problems else f"{len(problems)} disagreements")
    return not problems


# --- Policies (section 5) ---

KNOWN_CHECKS = {"hashes.recomputed", "pack.reproduced", "upstream.matched", "license.read",
                "pickle.scanned", "code.reviewed", "weights.loaded"}
DURATION = re.compile(r"(?:(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h))+")
UNIT = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "μs": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600}


def duration_seconds(s: str) -> float | None:
    """A positive Go-style duration such as 24h or 1h30m (no sign; enough for policies)."""
    if not DURATION.fullmatch(s):
        return None
    return sum(float(n) * UNIT[u] for n, u in re.findall(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)", s))


def parse_policy(text: str):
    """Returns a dict, or None when a v0.1 verifier must refuse the policy."""
    pol = {"keys": set(), "threshold": 1, "require": [], "log": None, "witnesses": {}, "fresh": 0, "require_log": False}
    for raw in text.split("\n"):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f = line.split()
        if f[0] == "log":
            if len(f) != 3 or pol["log"] is not None or not name_ok(f[1]) or not key_ok(f[2]):
                return None
            pol["log"] = (f[1], f[2])
        elif f[0] == "witness":
            if (len(f) != 3 or not name_ok(f[1]) or not key_ok(f[2]) or f[1] in pol["witnesses"]
                    or f[2] in pol["witnesses"].values()):
                return None
            pol["witnesses"][f[1]] = f[2]
        elif f[0] == "threshold":
            if len(f) != 2 or "threshold_line" in pol or not re.fullmatch(r"\+?[0-9]+", f[1]) or int(f[1]) < 1:
                return None
            pol["threshold"], pol["threshold_line"] = int(f[1]), True
        elif f[0] == "log-fresh":
            if len(f) != 3 or pol["fresh"] or not re.fullmatch(r"\+?[0-9]+", f[1]) or int(f[1]) < 1:
                return None
            age = duration_seconds(f[2])
            if not age or age <= 0:
                return None
            pol["fresh"] = int(f[1])
        elif f[0] == "require-log":
            if len(f) != 1:
                return None
            pol["require_log"] = True
        elif f[0] == "require-check":
            if len(f) != 2 or f[1] not in KNOWN_CHECKS:
                return None
            pol["require"].append(f[1])
        elif f[0].startswith("ed25519:"):
            if not key_ok(f[0]) or f[0] in pol["keys"]:
                return None
            pol["keys"].add(f[0])
        else:
            return None
    log_key = pol["log"][1] if pol["log"] else None
    if (not pol["keys"] or log_key in pol["witnesses"].values() or (pol["witnesses"] and pol["log"] is None)
            or (pol["fresh"] and (pol["log"] is None or pol["fresh"] > len(pol["witnesses"])))
            or (pol["require_log"] and not pol["fresh"]) or pol["threshold"] > len(pol["keys"])):
        return None
    return pol


def counted_keys(pol, sidecars: list[bytes], manifest, log=None) -> set[str]:
    """The trusted keys with at least one sidecar that counts, evaluated against a manifest
    only (no folder). With log (what read_log returns), sidecars their own key withdrew do
    not count, and with require-log neither do sidecars missing from the log. The vectors are
    valid sidecars; only their signatures are re-checked here, the statement rules are the
    sidecar vectors' job."""
    files = {f["path"]: f["sha256"] for f in manifest["files"]}
    counted = set()
    for data in sidecars:
        key, _ = signed_key(data)
        if not key:
            continue
        payload = base64.b64decode(json.loads(data)["payload"])
        st = json.loads(payload)
        pred = st["predicate"]
        if log is not None:
            h = hashlib.sha256(payload).hexdigest()
            if withdrawn(log, h, key) or (pol["require_log"] and h not in log["entries"]):
                continue
        subjects = {s["name"]: s["digest"]["sha256"] for s in st["subject"]}
        archive = pred.get("archive") or {}
        same_archive = all(archive.get(a) in (None, manifest.get(m))
                           for a, m in (("repo_id", "repo_id"), ("revision", "revision"), ("infohash_v2", "infohash_v2")))
        results = {c["type"]: c["result"] for c in pred["checks"]}
        if (key in pol["keys"] and subjects == files and same_archive
                and all(results.get(r) == "pass" for r in pol["require"])
                and "fail" not in results.values()):
            counted.add(key)
    return counted


def check_policy(index_path: str) -> bool:
    folder = os.path.splitext(index_path)[0]
    with open(index_path, encoding="utf-8") as f:
        idx = json.load(f)
    with open(os.path.join(folder, idx["manifest"]), encoding="utf-8") as f:
        manifest = json.load(f)
    names = {k: n for n, k in idx["keys"].items()}
    bad = 0
    for c in idx["cases"]:
        pol = parse_policy(c["policy"])
        got, want = {"policy_valid": pol is not None}, {"policy_valid": c["policy_valid"]}
        if pol is not None and c.get("sidecars") is not None:
            data = []
            for s in c["sidecars"]:
                with open(os.path.join(folder, s + ".crib.json"), "rb") as f:
                    data.append(f.read())
            keys = counted_keys(pol, data, manifest)
            got.update(counted=sorted(names.get(k, k) for k in keys), met=len(keys) >= pol["threshold"])
            want.update(counted=c["counted"], met=c["met"])
        if got != want:
            bad += 1
            print(f"DISAGREE {c['name']}: index says {want}, python says {got}")
    print(f"{len(idx['cases']) - bad} of {len(idx['cases'])} cases agree")
    return bad == 0


# --- Log folders (sections 7.1 to 7.3 and 8) ---

SIDECAR_TYPE = "application/vnd.in-toto+json"
WITHDRAWAL_TYPE = "application/vnd.cribprotocol.withdrawal+json"


class Refused(Exception):
    pass


# Section 7.1 limits: past any of them a reader refuses the log.
MAX_ENTRIES, MAX_DOC_BYTES = 65536, 4 << 20
MAX_PUBLISHED_BYTES, MAX_CHECKPOINT_BYTES = 256 << 20, 128 << 20


def _is_folder(path: str) -> bool:
    """A real folder: not a file, a symbolic link or a Windows junction, any of which could
    lead outside the log."""
    st = os.lstat(path)
    junction = getattr(st, "st_reparse_tag", 0) == getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", -1)
    return stat.S_ISDIR(st.st_mode) and not junction


def _read(path: str, limit: int) -> bytes:
    if os.path.islink(path) or not os.path.isfile(path):
        raise Refused(f"{path} is missing or not a regular file")
    with open(path, "rb") as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise Refused(f"{path} is larger than {limit} bytes")
    return data


def read_log(folder: str, origin: str, log_pub: bytes, witnesses: dict[str, bytes], now: int) -> dict:
    """Reads a log folder as section 7.3 says, raising Refused if a reader must refuse it.
    Returns the entries in order, each entry's earliest trusted cosignature time no more than 5
    minutes after now (a witness whose clock is further ahead proves nothing) and no earlier than
    that witness's time on a smaller checkpoint (its clock went backwards), each trusted
    witness's freshness time on the latest checkpoint, and the withdrawals."""
    raw = _read(os.path.join(folder, "entries.txt"), MAX_ENTRIES * 65).decode("ascii", "replace")
    if raw and not raw.endswith("\n"):
        raise Refused("entries.txt does not end with a newline")
    entries = raw[:-1].split("\n") if raw else []
    if len(entries) > MAX_ENTRIES:
        raise Refused(f"{len(entries)} entries, past the limit of {MAX_ENTRIES}")
    if any(not re.fullmatch(r"[0-9a-f]{64}", e) for e in entries) or len(set(entries)) != len(entries):
        raise Refused("entries.txt has a line that is not 64 lowercase hex, or repeats one")
    leaves = [bytes.fromhex(e) for e in entries]

    cp_dir = os.path.join(folder, "checkpoints")
    if not os.path.lexists(cp_dir) or not _is_folder(cp_dir):
        raise Refused("no checkpoints folder")
    names = os.listdir(cp_dir)
    if not names or any(not re.fullmatch(r"0|[1-9][0-9]*", n) for n in names):
        raise Refused("checkpoints/ is empty or holds something other than checkpoints")
    if len(names) > len(entries) + 1:  # at most one per size 0..entries; refused before reading any
        raise Refused(f"{len(names)} checkpoints for {len(entries)} entries")
    if sum(os.lstat(os.path.join(cp_dir, n)).st_size for n in names) > MAX_CHECKPOINT_BYTES:
        raise Refused("checkpoints together are past the limit")
    covered_by = []  # (size, trusted witness -> cosignature time), sizes ascending
    latest_text, latest_times, tree = None, {}, TreeBuilder()
    for size in sorted(int(n) for n in names):
        note = parse_note(_read(os.path.join(cp_dir, str(size)), MAX_NOTE_BYTES))
        cp = parse_checkpoint(note[0]) if note else None
        if (cp is None or cp[1] != size or cp[0] != origin or not signed_by(note, origin, log_pub)
                or size > len(leaves)):
            raise Refused(f"checkpoint {size} is not a valid checkpoint of these entries by the log key")
        while tree.size < size:
            tree.add(leaves[tree.size])
        if tree.root() != cp[2]:
            raise Refused(f"checkpoint {size} does not match entries.txt")
        times = {w: t for w, pub in witnesses.items() if (t := cosigned_at(note, w, pub)) is not None}
        covered_by.append((size, times))
        latest_text, latest_times = note[0], {w: [t] for w, t in times.items()}
    if covered_by[-1][0] != len(leaves):
        raise Refused("entries no checkpoint covers")

    # fresh/ only for the latest checkpoint, and only for freshness.
    # The document folders are checked here too: a link could point at documents outside the log.
    for k in ("fresh", "sidecars", "withdrawals"):
        p = os.path.join(folder, k)
        if os.path.lexists(p) and not _is_folder(p):
            raise Refused(f"{k} is a link or not a folder")
    fresh = os.path.join(folder, "fresh", str(covered_by[-1][0]))
    if os.path.lexists(fresh):
        note = parse_note(_read(fresh, MAX_NOTE_BYTES))
        if note is None or note[0] != latest_text:
            raise Refused("fresh/ for the latest checkpoint is not a copy of it")
        for w, pub in witnesses.items():
            t = cosigned_at(note, w, pub)
            if t is not None:
                latest_times.setdefault(w, []).append(t)

    kinds, by_key, by_pair, signers, published = [], set(), set(), {}, 0
    for e in entries:
        found = [k for k in ("sidecars", "withdrawals") if os.path.lexists(os.path.join(folder, k, e + ".crib.json"))]
        if len(found) != 1:
            raise Refused(f"entry {e} is published {len(found)} times")
        path = os.path.join(folder, found[0], e + ".crib.json")
        size = os.lstat(path).st_size
        published += size
        if size > MAX_DOC_BYTES or published > MAX_PUBLISHED_BYTES:
            raise Refused(f"entry {e}: published documents are past the limit")
        data = _read(path, MAX_DOC_BYTES)
        # shortcut: a published document is checked for its signature, type and payload hash, not
        # the section 2 rules (closed keys, duplicate keys, canonical base64) that make it a valid
        # sidecar or withdrawal; add them when a log vector carries a document that breaks one.
        key, _ = signed_key(data)
        env = json.loads(data) if key else {}
        payload = base64.b64decode(env.get("payload", ""))
        want = SIDECAR_TYPE if found[0] == "sidecars" else WITHDRAWAL_TYPE
        if not key or not key_ok(key) or env.get("payloadType") != want or hashlib.sha256(payload).hexdigest() != e:
            raise Refused(f"entry {e}: published document is not a valid {found[0][:-1]} for it")
        doc = json.loads(payload)
        kinds.append(found[0][:-1])
        if found[0] == "withdrawals":
            if doc.get("all_by_key"):
                by_key.add(key)
            by_pair.update((h, key) for h in doc.get("sidecars", []))
        else:
            signers[e] = key

    # Cosignatures that set a time bound: none more than 5 minutes after now, and none earlier
    # than the same witness's cosignature on a smaller checkpoint (its clock went backwards).
    counted, newest = [], {}
    for size, times in covered_by:
        for w, t in times.items():
            if t > now + 300 or t < newest.get(w, t):
                continue
            newest[w] = t
            counted.append((size, t))

    def bound(i):
        times = [t for size, t in counted if size > i]
        return min(times) if times else None

    return {"entries": entries, "kinds": kinds, "witnessed_at": [bound(i) for i in range(len(entries))],
            "latest": latest(latest_times, now), "latest_times": latest_times, "by_key": by_key, "by_pair": by_pair, "signers": signers}


def withdrawn(log: dict, entry: str, key: str) -> bool:
    """A withdrawal applies only to sidecars signed by its own key (section 8)."""
    return key in log["by_key"] or (entry, key) in log["by_pair"]


def latest(times: dict[str, list[int]], now: int) -> dict[str, int]:
    """Each witness's newest time on the latest checkpoint that is no more than 5 minutes ahead
    of now (section 7.3). Times further ahead are left out; they do not hide the others."""
    return {w: max(ok) for w, ts in times.items() if (ok := [t for t in ts if t <= now + 300])}


def fresh_witnesses(log: dict, now: int, max_age: int) -> int:
    """Trusted witnesses whose newest such time is within max_age."""
    return sum(1 for t in latest(log["latest_times"], now).values() if now - max_age <= t)


def check_logs(index_path: str) -> bool:
    folder = os.path.splitext(index_path)[0]
    with open(index_path, encoding="utf-8") as f:
        idx = json.load(f)
    witnesses = {w: key_bytes(k) for w, k in idx["witnesses"].items()}
    names = {k: n for n, k in idx["keys"].items()}
    with open(os.path.join(folder, idx["manifest"]), encoding="utf-8") as f:
        manifest = json.load(f)
    with open(os.path.join(folder, idx["unlogged"]), "rb") as f:
        unlogged = f.read()
    bad = 0
    for c in idx["cases"]:
        problems = []
        dir_ = os.path.join(folder, c["dir"])
        try:
            log = read_log(dir_, idx["origin"], key_bytes(idx["log_key"]), witnesses, idx["now"])
        except Refused as e:
            log, why = None, str(e)
        if (log is not None) != c["log_valid"]:
            problems.append(f"log_valid {c['log_valid']}, python says {log is not None}" + ("" if log else f" ({why})"))
        if log is not None and c["log_valid"]:
            got_entries = [{"entry": e, "kind": k, **({"witnessed_at": t} if t is not None else {})}
                           for e, k, t in zip(log["entries"], log["kinds"], log["witnessed_at"])]
            if got_entries != c["entries"]:
                problems.append(f"entries {got_entries}")
            if log["latest"] != c["latest"]:
                problems.append(f"latest {log['latest']}")
            got_withdrawn = sorted(e for e, key in log["signers"].items() if withdrawn(log, e, key))
            if got_withdrawn != c["withdrawn"]:
                problems.append(f"withdrawn {got_withdrawn}")
            for fc in c.get("fresh_checks", []):
                n = fresh_witnesses(log, fc["now"], fc["max_age_seconds"])
                if n != fc["fresh_witnesses"]:
                    problems.append(f"fresh at {fc['now']} max {fc['max_age_seconds']}s: {n}")
            for i, pc in enumerate(c.get("policy_checks", [])):
                pol = parse_policy(pc["policy"])
                docs = [unlogged] + [_read(os.path.join(dir_, "sidecars", e + ".crib.json"), MAX_DOC_BYTES) for e in log["signers"]]
                keys = counted_keys(pol, docs, manifest, log) if pol else set()
                got = (sorted(names.get(k, k) for k in keys), len(keys) >= pol["threshold"] if pol else None)
                if got != (pc["counted"], pc["met"]):
                    problems.append(f"policy {i}: counted {got[0]} met {got[1]}")
        for p in problems:
            print(f"DISAGREE {c['dir']}: {p}")
        bad += bool(problems)
    print(f"{len(idx['cases']) - bad} of {len(idx['cases'])} log folders agree")
    return bad == 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--vectors":
        check_index = {"log.json": check_log, "notes.json": check_notes, "policy.json": check_policy, "logs.json": check_logs}
        sys.exit(0 if check_index.get(os.path.basename(sys.argv[2]), check_vectors)(sys.argv[2]) else 1)
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    results = [check(p) for p in sys.argv[1:]]
    sys.exit(0 if all(results) else 1)

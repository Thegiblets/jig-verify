#!/usr/bin/env python3
"""jig-verify: check a JIG journal without trusting JIG.

    python jig_verify.py JIG_FOLDER --engine ed25519:<hex> --author ed25519:<hex> [--anchor LINE]...

Written from JIG's published journal format, importing nothing from JIG, so a
bug in JIG can't hide itself here. You supply the keys you trust: nothing in
the journal is believed until it chains back to them. Anchors you were given
separately catch a journal that was cut short, or rebuilt and re-signed.

Exit 0: every check passed. 1: a problem was found. 2: usage error.
The first problem is reported at the entry where it happens: journal[<seq>].

It doesn't re-run rules (only `jig replay` does), and it can't tell whether a
reported fact is true.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__version__ = "1.0.0"
FORMAT = 1
GENESIS_PREV = "sha256:0"
ENTRY = ("body", "hash", "kind", "prev", "seq", "sig")
BODIES = {
    "genesis": ("auth", "by", "engine", "jig"),
    "admit": ("capsule",),
    "retire": ("auth", "by", "capsule", "reason"),
    "author_add": ("auth", "by", "key"),
    "author_remove": ("auth", "by", "key"),
}
KINDS = tuple(BODIES) + ("observe",)
CAPSULE = ("author", "body", "id", "jig", "sig", "type")
TYPES = ("observation", "rule", "constraint", "goal")
ACTIVE = ("rule", "constraint", "goal")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
KEY = re.compile(r"ed25519:[0-9a-f]{64}")
SIG = re.compile(r"[0-9a-f]{128}")
LOW, HIGH, DEEPEST = -(2**63), 2**63 - 1, 128


class Problem(Exception):
    def __init__(self, code, seq, message):
        super().__init__(message)
        self.code, self.seq, self.message = code, seq, message

    def __str__(self):
        return (f"journal[{self.seq}]: " if self.seq is not None else "") + f"{self.code} {self.message}"


def require(ok, code, seq, message):
    if not ok:
        raise Problem(code, seq, message)


# --- canonical JSON (RFC 8785 for JIG's value types) ---------------------------

def _valid(value, depth=0):
    """True if value is something JIG's canonical JSON allows."""
    if depth > DEEPEST:
        return False
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, int):
        return LOW <= value <= HIGH
    if isinstance(value, str):
        return not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, list):
        return all(_valid(v, depth + 1) for v in value)
    if isinstance(value, dict):
        return all(_valid(k) and _valid(v, depth + 1) for k, v in value.items())
    return False


def canonical(value):
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be"))
        return b"{" + b",".join(canonical(k) + b":" + canonical(v) for k, v in items) + b"}"
    if isinstance(value, list):
        return b"[" + b",".join(canonical(v) for v in value) + b"]"
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def _pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_float(text):
    raise ValueError("float")


def parse(data):
    """Strict parse: UTF-8, no duplicate keys, no floats or NaN, JIG's value range. ValueError otherwise."""
    value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_no_float,
                       parse_constant=_no_float)
    if not _valid(value):
        raise ValueError("value out of range")
    return value


def digest(value):
    return "sha256:" + hashlib.sha256(canonical(value)).hexdigest()


def signed(key, text, signature):
    """True if signature is key's Ed25519 signature over text. Malformed input is just False."""
    if not (isinstance(key, str) and KEY.fullmatch(key) and isinstance(signature, str) and SIG.fullmatch(signature)):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key[8:])).verify(bytes.fromhex(signature), text.encode())
        return True
    except (InvalidSignature, ValueError):
        return False


# --- reading -------------------------------------------------------------------

def read(home):
    path = Path(home) / "journal.jsonl"
    if not path.is_file():
        raise Problem("E_JOURNAL_MISSING", None, f"no journal at {path}")
    data = path.read_bytes()
    require(data, "E_GENESIS", 0, "the journal is empty")
    lines = data.split(b"\n")
    require(lines[-1] == b"", "E_TORN_TAIL", len(lines) - 1, "the last line is incomplete")
    entries = []
    for seq, line in enumerate(lines[:-1]):
        try:
            entry = parse(line)
        except (ValueError, UnicodeDecodeError) as exc:
            raise Problem("E_CHAIN_FORMAT", seq, f"not valid JIG JSON ({exc})") from None
        require(canonical(entry) == line, "E_CHAIN_FORMAT", seq, "line isn't in canonical form")
        entries.append(entry)
    return entries


# --- checking ------------------------------------------------------------------

class Checker:
    def __init__(self, home, engine, author):
        self.capsules = Path(home) / "capsules"
        self.engine, self.author = engine, author
        self.head, self.hashes = GENESIS_PREV, []
        self.trusted, self.active, self.retired, self.observed = set(), set(), set(), set()
        self.counts = dict.fromkeys(KINDS, 0)

    def capsule(self, seq, ref):
        require(isinstance(ref, str) and DIGEST.fullmatch(ref), "E_CHAIN_FORMAT", seq, "capsule reference isn't a sha256 id")
        path = self.capsules / (ref[7:] + ".json")
        require(path.is_file(), "E_STORE_MISSING", seq, f"no capsule file for {ref}")
        try:
            c = parse(path.read_bytes())
        except (ValueError, UnicodeDecodeError) as exc:
            code = "E_JSON_FLOAT" if str(exc) == "float" else "E_JSON_INVALID"
            raise Problem(code, seq, f"capsule file for {ref} isn't valid JIG JSON") from None
        require(isinstance(c, dict) and c.get("id") == ref, "E_ID_MISMATCH", seq, f"capsule file doesn't hold {ref}")
        require(digest({k: v for k, v in c.items() if k not in ("id", "sig")}) == ref,
                "E_ID_MISMATCH", seq, f"capsule file for {ref} doesn't hash to its name")
        require(set(CAPSULE) <= set(c), "E_FIELD_MISSING", seq, "capsule is missing a field")
        require(set(c) <= set(CAPSULE) | {"tags"}, "E_FIELD_UNKNOWN", seq, "capsule has an unknown field")
        require(c["jig"] == FORMAT and not isinstance(c["jig"], bool), "E_VERSION", seq, "unsupported capsule format")
        require(c["type"] in TYPES, "E_TYPE_UNKNOWN", seq, f"unknown capsule type {c['type']!r}")
        require(isinstance(c["sig"], str) and SIG.fullmatch(c["sig"]), "E_SIG_FORMAT", seq, "capsule signature is malformed")
        require(signed(c["author"], ref, c["sig"]), "E_SIG_INVALID", seq, f"capsule {ref} isn't signed by its author")
        return c

    def approval(self, seq, kind, prev, body, trusted):
        require(body["by"] in trusted, "E_AUTHOR_UNTRUSTED", seq, f"{body['by']} isn't trusted here")
        message = digest({"kind": kind, "prev": prev, "body": {k: v for k, v in body.items() if k != "auth"}})
        require(signed(body["by"], message, body["auth"]), "E_AUTH_INVALID", seq, "author approval doesn't cover this entry")

    def entry(self, seq, e):
        require(isinstance(e, dict) and sorted(e) == list(ENTRY), "E_CHAIN_FORMAT", seq, "wrong entry fields")
        require(e["seq"] == seq and not isinstance(e["seq"], bool), "E_CHAIN_SEQ", seq, f"expected seq {seq}")
        require(e["prev"] == self.head, "E_CHAIN_PREV", seq, "prev doesn't match the previous entry's hash")
        kind, body = e["kind"], e["body"]
        require(kind in KINDS, "E_KIND_UNKNOWN", seq, f"unknown kind {kind!r}")
        require((seq == 0) == (kind == "genesis"), "E_GENESIS", seq, "genesis must be entry 0, and only entry 0")
        require(isinstance(body, dict), "E_CHAIN_FORMAT", seq, "body isn't an object")
        require(kind not in BODIES or sorted(body) == list(BODIES[kind]), "E_CHAIN_FORMAT", seq, f"wrong {kind} fields")
        require(e["hash"] == digest({k: e[k] for k in ("seq", "kind", "prev", "body")}),
                "E_CHAIN_HASH", seq, "hash doesn't match the entry")
        if kind == "genesis":
            require(body["engine"] == self.engine, "E_ENGINE_KEY", seq, "journal's engine key isn't the one you trust")
        require(signed(self.engine, e["hash"], e["sig"]), "E_CHAIN_SIG", seq, "engine signature doesn't verify")
        getattr(self, kind)(seq, e["prev"], body)
        self.counts[kind] += 1
        self.head = e["hash"]
        self.hashes.append(e["hash"])

    def genesis(self, seq, prev, body):
        require(body["jig"] == FORMAT and not isinstance(body["jig"], bool), "E_VERSION", seq, "unsupported format")
        require(isinstance(body["by"], str) and KEY.fullmatch(body["by"]), "E_AUTH_INVALID", seq, "malformed author key")
        require(body["by"] == self.author, "E_AUTHOR_UNTRUSTED", seq, "first author isn't the one you trust")
        self.approval(seq, "genesis", prev, body, {self.author})
        self.trusted.add(body["by"])

    def admit(self, seq, prev, body):
        c = self.capsule(seq, body["capsule"])
        require(c["type"] in ACTIVE, "E_NOT_ADMISSIBLE", seq, "only rules, constraints and goals are admitted")
        require(c["author"] in self.trusted, "E_AUTHOR_UNTRUSTED", seq, f"{c['author']} wasn't trusted here")
        require(c["id"] not in self.active, "E_ALREADY_ACTIVE", seq, "already active")
        require(c["id"] not in self.retired, "E_RETIRED", seq, "already retired")
        self.active.add(c["id"])

    def retire(self, seq, prev, body):
        self.approval(seq, "retire", prev, body, self.trusted)
        target = body["capsule"]
        require(target in self.active, "E_RETIRED" if target in self.retired else "E_NOT_ACTIVE", seq, "not active")
        require(isinstance(body["reason"], str) and 0 < len(body["reason"]) <= 200,
                "E_CHAIN_FORMAT", seq, "reason must be 1-200 characters")
        self.active.discard(target)
        self.retired.add(target)

    def author_add(self, seq, prev, body):
        self.approval(seq, "author_add", prev, body, self.trusted)
        require(isinstance(body["key"], str) and KEY.fullmatch(body["key"]), "E_KEY_FORMAT", seq, "malformed key")
        require(body["key"] not in self.trusted, "E_AUTHOR_EXISTS", seq, "already trusted")
        self.trusted.add(body["key"])

    def author_remove(self, seq, prev, body):
        self.approval(seq, "author_remove", prev, body, self.trusted)
        require(body["key"] in self.trusted, "E_AUTHOR_UNTRUSTED", seq, "not a trusted author")
        require(len(self.trusted) > 1, "E_LAST_AUTHOR", seq, "can't remove the last author")
        self.trusted.discard(body["key"])

    def observe(self, seq, prev, body):
        o = self.capsule(seq, body.get("observation"))
        require(o["type"] == "observation", "E_NOT_ADMISSIBLE", seq, "only observations are observed")
        require(o["author"] in self.trusted, "E_AUTHOR_UNTRUSTED", seq, f"{o['author']} wasn't trusted here")
        require(o["id"] not in self.observed, "E_DUPLICATE_OBSERVATION", seq, "already observed")
        self.observed.add(o["id"])


def anchor(line):
    parts = line.strip().split(":")
    ok = (len(parts) == 5 and parts[:2] == ["jig-anchor", str(FORMAT)] and re.fullmatch(r"0|[1-9][0-9]*", parts[2])
          and DIGEST.fullmatch(parts[3] + ":" + parts[4]))
    require(ok, "E_ANCHOR_FORMAT", None, f"not an anchor line: {line!r}")
    return int(parts[2]), parts[3] + ":" + parts[4]


def verify(home, engine, author, anchors=()):
    """The Checker after a clean run. Raises Problem at the first problem found."""
    for name, key in (("--engine", engine), ("--author", author)):
        require(KEY.fullmatch(key or ""), "E_KEY_FORMAT", None, f"{name} must be ed25519: and 64 lowercase hex digits")
    wanted = [anchor(line) for line in anchors]
    checker = Checker(home, engine, author)
    for seq, e in enumerate(read(home)):
        checker.entry(seq, e)
    for seq, want in wanted:
        require(seq < len(checker.hashes), "E_ANCHOR_MISMATCH", seq, "the journal is shorter than the anchor: cut off")
        require(checker.hashes[seq] == want, "E_ANCHOR_MISMATCH", seq, "not the anchored entry: history was rewritten")
    return checker


def main(argv=None):
    p = argparse.ArgumentParser(prog="jig_verify", description="Check a JIG journal without trusting JIG.")
    p.add_argument("home", help="the JIG folder (holds journal.jsonl and capsules/)")
    p.add_argument("--engine", required=True, help="the engine public key you trust")
    p.add_argument("--author", required=True, help="the first author's public key you trust")
    p.add_argument("--anchor", action="append", default=[], help="an anchor line you were given separately")
    p.add_argument("--version", action="version", version=f"jig-verify {__version__}")
    args = p.parse_args(argv)
    try:
        c = verify(args.home, args.engine, args.author, args.anchor)
    except Problem as problem:
        print(f"FAIL: {problem}")
        return 2 if problem.code in ("E_KEY_FORMAT", "E_ANCHOR_FORMAT") and problem.seq is None else 1
    n = len(c.hashes)
    print(f"entries: {n}  admits: {c.counts['admit']}  retires: {c.counts['retire']}  "
          f"observations: {c.counts['observe']}  authors trusted at the end: {len(c.trusted)}")
    if args.anchor:
        last = max(anchor(line)[0] for line in args.anchor)
        print(f"history up to seq {last} matches your anchor(s)"
              + (f"; entries after {last} rely on the keys alone" if last < n - 1 else ""))
    else:
        print("no anchor given: a journal cut short or fully rebuilt would still pass")
    print("OK: every check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# jig-verify

Check a [JIG](https://github.com/Thegiblets/jig) journal **without trusting JIG**.

One Python file, [jig_verify.py](jig_verify.py), written from JIG's published journal format and importing nothing from JIG, so a bug in JIG can't hide itself here. You supply the keys you trust, and nothing in the journal is believed until it chains back to them.

**Status:** v1.0.0 (draft), built as phase 5 of the [JIG rebuild](https://github.com/Thegiblets/jig/blob/main/docs/engineering-plan.md). It's the official version of [the original jig-verify](https://github.com/JamesTheGiblet/jig-verify), rebuilt from scratch after it passed [Lens Review](https://github.com/Thegiblets/lens-review/blob/main/reviews/2026-12-10-jig-verify.md).

## Use it

Needs Python 3.11+ and `pip install cryptography`.

```
python jig_verify.py JIG_FOLDER --engine ed25519:<hex> --author ed25519:<hex> [--anchor LINE]...
```

- `--engine` and `--author` are the public keys you trust: the journal's engine key and its first author. Get them from the journal's owner directly, not from the journal.
- `--anchor` is an anchor line (`jig-anchor:1:<seq>:sha256:<hex>`) you were given separately. Without one, a journal that was cut short, or rebuilt and re-signed with both keys, still passes.

Exit status: `0` every check passed, `1` a problem was found in the journal, `2` usage error (a malformed key or anchor line). The first problem is reported at the entry where it happens, for example `FAIL: journal[6]: E_CHAIN_HASH hash doesn't match the entry`.

## Try it

`tests/tampered/` holds a clean journal and 25 tampered copies, made with throwaway DEMO keys:

```
python jig_verify.py tests/tampered/clean   --engine ed25519:ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1   --author ed25519:8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c   --anchor jig-anchor:1:9:sha256:45b1680afe6c2f60a354486850536cef7c67468b6c2570aa27ddc4ca798e7fe5
```

```
entries: 10  admits: 4  retires: 1  observations: 3  authors trusted at the end: 2
history up to seq 9 matches your anchor(s)
OK: every check passed
```

Point it at `tests/tampered/edited`, `deleted` or `approval_moved` to see each kind of tampering caught. `samples/original/` holds the original JIG's eight example journals; their DEMO keys are in [samples/keys.json](samples/keys.json).

## What it checks

- Every line is canonical JSON. `seq` runs 0, 1, 2 with no gaps, every `prev` is the hash of the entry before it, and every hash recomputes.
- Every entry is signed by the engine key you gave, and the first author is the author key you gave.
- Every author approval (genesis, retire, author changes) is signed by an author trusted at that point, over that exact place in the chain.
- Every admitted rule, constraint and goal, and every observation, is in `capsules/`, is valid JSON with the right envelope (fields, `jig: 1`, a known type), hashes to its id, and is signed by an author trusted at that point. Nothing is admitted twice or after being retired, and no observation is counted twice.
- Every anchor you give matches.

## What it doesn't prove

- **That rules were applied correctly.** It doesn't re-run cycles. Only `jig replay` does that. So someone with the engine key can rewrite a cycle's outcome after the last author approval, and this check still passes. An anchor taken after that cycle catches it.
- **That reported facts are true.** A false observation, signed by a trusted author, is recorded faithfully.
- **Capsule bodies.** It checks a capsule's envelope, id and signature, but not its body: not whether a rule's condition is valid, or a goal's deadline is a real time. JIG refuses those when admitting. So a malformed capsule that a trusted author signed would pass here but not in JIG. Only someone holding an author key can make one.
- **Session records.** It doesn't check the contents of an `observe` entry beyond the observation it names. Only `jig replay` does.

## How it's tested

`python -m unittest discover -s tests -t .` checks the three requirements in [JIG's plan](https://github.com/Thegiblets/jig/blob/main/docs/engineering-plan.md):

| | Requirement | Test |
|---|---|---|
| V1 | Share no code with JIG | Imports only the standard library and `cryptography`; no Python file has the same bytes as one in JIG |
| V2 | Catch every tampering JIG catches, at the same entry | The shared tamper set: JIG's tests and these tests check the same `expected.json`. JIG's CI rebuilds the set and fails if it differs from the one here |
| V3 | Pass clean journals from the new and the original JIG | The clean case, and the original's eight examples |

CI runs on Windows, macOS and Linux.

## Licence

MIT for code, CC BY 4.0 for everything else. See [LICENSE](LICENSE).

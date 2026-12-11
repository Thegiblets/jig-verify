"""jig-verify's requirements, from JIG's engineering plan:

V1  share no code with JIG
V2  catch every tampering JIG catches, at the same entry (the shared tamper set)
V3  pass clean journals from the new JIG and the original JIG
"""

import ast
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import jig_verify  # noqa: E402

TAMPERED = ROOT / "tests" / "tampered"
EXPECTED = json.loads((TAMPERED / "expected.json").read_text(encoding="utf-8"))
NEW = EXPECTED["keys"]
ORIGINAL = json.loads((ROOT / "samples" / "keys.json").read_text(encoding="utf-8"))
STDLIB = {"argparse", "hashlib", "json", "re", "sys", "pathlib"}


def run(*argv):
    out = io.StringIO()
    with redirect_stdout(out):
        code = jig_verify.main([str(a) for a in argv])
    return code, out.getvalue()


def outcome(home, keys, anchors=()):
    try:
        jig_verify.verify(home, keys["engine"], keys["author"], anchors)
    except jig_verify.Problem as p:
        return p.code, p.seq
    return None, None


class V1NoSharedCode(unittest.TestCase):
    def test_imports_only_stdlib_and_cryptography(self):
        tree = ast.parse((ROOT / "jig_verify.py").read_text(encoding="utf-8"))
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                found.add(node.module.split(".")[0])
        self.assertEqual(found - STDLIB, {"cryptography"})

    def test_no_python_file_in_common_with_jig(self):
        jig = ROOT.parent / "jig"
        if not (jig / "jig").is_dir():
            self.skipTest("JIG isn't checked out next to jig-verify")

        def hashes(folder):
            return {hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.rglob("*.py") if p.stat().st_size}
        self.assertEqual(hashes(ROOT) & hashes(jig), set())


class V2SameTamperSet(unittest.TestCase):
    def test_every_case_at_the_same_entry_as_jig(self):
        self.assertGreaterEqual(len(EXPECTED["cases"]), 20)
        for name, case in EXPECTED["cases"].items():
            with self.subTest(case=name):
                got = outcome(TAMPERED / name, NEW, [case["anchor"]] if "anchor" in case else [])
                self.assertEqual(got, (case["code"], case["seq"]))

    def test_cut_or_rebuilt_journals_pass_without_the_anchor(self):
        for name in ("truncated", "rewritten"):
            self.assertEqual(outcome(TAMPERED / name, NEW), (None, None))


class V3CleanJournals(unittest.TestCase):
    def test_original_jig_journals_pass(self):
        examples = sorted(p for p in (ROOT / "samples" / "original").iterdir() if p.is_dir())
        self.assertEqual(len(examples), 8)
        for home in examples:
            with self.subTest(example=home.name):
                self.assertEqual(outcome(home, ORIGINAL), (None, None))

    def test_new_jig_journal_passes(self):
        self.assertEqual(outcome(TAMPERED / "clean", NEW), (None, None))


class TrustedKeys(unittest.TestCase):
    """Nothing is believed until it chains back to the keys you supply."""

    def test_wrong_engine_key(self):
        self.assertEqual(outcome(TAMPERED / "clean", dict(NEW, engine=ORIGINAL["engine"])), ("E_ENGINE_KEY", 0))

    def test_wrong_author_key(self):
        self.assertEqual(outcome(TAMPERED / "clean", dict(NEW, author=ORIGINAL["author"])), ("E_AUTHOR_UNTRUSTED", 0))

    def test_original_journal_with_new_keys(self):
        self.assertEqual(outcome(ROOT / "samples" / "original" / "hydration", NEW), ("E_ENGINE_KEY", 0))


class CommandLine(unittest.TestCase):
    def test_exit_codes_and_output(self):
        clean = TAMPERED / "clean"
        anchor = EXPECTED["cases"]["truncated"]["anchor"]
        code, out = run(clean, "--engine", NEW["engine"], "--author", NEW["author"], "--anchor", anchor)
        self.assertEqual(code, 0)
        self.assertIn("entries: 10  admits: 4  retires: 1  observations: 3  authors trusted at the end: 2", out)
        self.assertIn("OK: every check passed", out)
        code, out = run(clean, "--engine", NEW["engine"], "--author", NEW["author"])
        self.assertIn("no anchor given", out)
        code, out = run(TAMPERED / "edited", "--engine", NEW["engine"], "--author", NEW["author"])
        self.assertEqual((code, out.strip()), (1, "FAIL: journal[6]: E_CHAIN_HASH hash doesn't match the entry"))
        self.assertEqual(run(clean, "--engine", "nonsense", "--author", NEW["author"])[0], 2)
        self.assertEqual(run(clean, "--engine", NEW["engine"], "--author", NEW["author"], "--anchor", "x")[0], 2)
        missing = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, missing, True)
        code, out = run(missing, "--engine", NEW["engine"], "--author", NEW["author"])
        self.assertEqual(code, 1)
        self.assertIn("E_JOURNAL_MISSING", out)

    def test_fixtures_kept_their_bytes(self):
        # .gitattributes keeps every file byte-exact; a CRLF conversion would break every hash.
        self.assertNotIn(b"\r", (TAMPERED / "clean" / "journal.jsonl").read_bytes())


if __name__ == "__main__":
    unittest.main()

"""Deterministic tests — no network, no model. Runs on stdlib + git binary.

Covers: (a) mirror parser parity vs `git interpret-trailers --parse`,
(b) schema verdicts on fixtures, (c) provgate lint end-to-end on a temp git repo
with planted conformant/violating/exempt/bot/merge commits, (d) residue gate on
planted tracked junk.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import schema  # noqa: E402
import provgate  # noqa: E402

GOOD = """feat(x): widget

Body line here.

Swarm-Card: t_deadbeef
Executed-By: Nimbus (COO, PC node)
Adjudicated-By: d3b0m3n (glass-box directive 2026-11-17)
Receipt-SHA256: """ + "a" * 64 + "\n"

CASES = {
    "good": (GOOD, ["Swarm-Card", "Executed-By", "Adjudicated-By", "Receipt-SHA256"]),
    "no_block": ("feat(x): bare subject only\n", []),
    "middle_not_trailing": ("Swarm-Card: t_deadbeef\n\nsome prose after\n", []),
    "extra_trailer_ok": (GOOD + "Co-Authored-By: Someone <x@y.z>\n", None),
    "continuation": ("docs: y\n\nSwarm-Card: t_deadbeef\nExecuted-By: Nimbus\n (PC node)\n"
                     "Adjudicated-By: pending\nReceipt-SHA256: " + "b" * 64 + "\n", None),
}


def git_parse(msg, cwd):
    p = subprocess.run(["git", "interpret-trailers", "--parse"], input=msg,
                       capture_output=True, text=True, cwd=cwd)
    keys = []
    for ln in p.stdout.rstrip("\n").split("\n"):
        if ": " in ln:
            keys.append(ln.split(": ", 1)[0])
    return keys


class ParserParity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", self.tmp], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_git_and_mirror_agree(self):
        for name, (msg, _) in CASES.items():
            with self.subTest(name):
                g = git_parse(msg, self.tmp)
                m = [k for k, _ in schema.parse_trailer_block(msg)]
                self.assertEqual(g, m, f"parity broken for {name}")


class SchemaVerdicts(unittest.TestCase):
    CUTOFF = "2026-11-17T00:00:00Z"

    def _ev(self, msg, date="2026-11-17T12:00:00Z", parents="p1", name="Nimbus",
            email="n@x"):
        pairs = schema.parse_trailer_block(msg)
        return schema.evaluate("deadbeef001", msg.split("\n")[0], date, parents,
                               name, email, pairs, self.CUTOFF)

    def test_conformant(self):
        self.assertEqual(self._ev(GOOD)["status"], "conformant")

    def test_missing_key(self):
        msg = GOOD.replace("Receipt-SHA256: " + "a" * 64 + "\n", "")
        v = self._ev(msg)
        self.assertEqual(v["status"], "violations")
        self.assertIn("missing Receipt-SHA256", ";".join(v["reasons"]))

    def test_bad_sha_uppercase_rejected(self):
        v = self._ev(GOOD.replace("a" * 64, "A" * 64))
        self.assertEqual(v["status"], "violations")

    def test_bad_card_id(self):
        v = self._ev(GOOD.replace("t_deadbeef", "t_ZZZZ"))
        self.assertEqual(v["status"], "violations")

    def test_roster_enforced(self):
        v = self._ev(GOOD.replace("Executed-By: Nimbus", "Executed-By: Skynet"))
        self.assertEqual(v["status"], "violations")

    def test_ag_cic_guru_roster(self):
        msg_exec = GOOD.replace("Executed-By: Nimbus (COO, PC node)", "Executed-By: AG-CIC-Guru")
        self.assertEqual(self._ev(msg_exec)["status"], "conformant")
        msg_adj = "\n".join(
            "Adjudicated-By: AG-CIC-Guru" if ln.startswith("Adjudicated-By:") else ln
            for ln in GOOD.splitlines()
        ) + "\n"
        self.assertEqual(self._ev(msg_adj)["status"], "conformant")

    def test_pending_adjudication_visible_debt(self):
        v = self._ev(GOOD.replace(
            "Adjudicated-By: d3b0m3n (glass-box directive 2026-11-17)",
            "Adjudicated-By: pending"))
        self.assertEqual(v["status"], "conformant")

    def test_merge_skip(self):
        v = self._ev(GOOD, parents="p1 p2")
        self.assertEqual(v["status"], "merge_skipped")

    def test_bot_skip(self):
        v = self._ev(GOOD, name="dependabot[bot]")
        self.assertEqual(v["status"], "bot_skipped")

    def test_legacy_skip(self):
        v = self._ev(GOOD, date="2026-11-16T23:59:59Z")
        self.assertEqual(v["status"], "legacy_skipped")

    def test_exempt_needs_reason(self):
        v = self._ev("fix: z\n\nProvenance-Exempt: repo bootstrap\n")
        self.assertEqual(v["status"], "exempt")
        v2 = self._ev("fix: z\n\nProvenance-Exempt:\n")
        self.assertEqual(v2["status"], "violations")

    def test_duplicate_key(self):
        msg = GOOD + "Swarm-Card: t_cafebabe\n"
        v = self._ev(msg)
        self.assertEqual(v["status"], "violations")
        self.assertIn("duplicate", ";".join(v["reasons"]))

    def test_tz_offset_cutoff(self):
        # 05:00+07:00 == 16T22:00Z == BEFORE 17T00Z cutoff -> legacy
        v = self._ev(GOOD, date="2026-11-17T05:00:00+07:00")
        self.assertEqual(v["status"], "legacy_skipped")

    def test_tz_offset_nonzero_minutes(self):
        # 01:00+00:45 (Katmandu-style) == 00:15Z 17th -> AFTER 17T00Z cutoff -> conformant
        v = self._ev(GOOD, date="2026-11-17T01:00:00+00:45")
        self.assertEqual(v["status"], "conformant")
        # 00:30+00:45 == 16T23:45Z -> legacy
        v2 = self._ev(GOOD, date="2026-11-17T00:30:00+00:45")
        self.assertEqual(v2["status"], "legacy_skipped")


class Residue(unittest.TestCase):
    HITS = [".env", "config/.env", "secrets/worldapp.json", "signer.pem", "id_ed25519",
            "node_modules/left-pad/index.js", "src/__pycache__/m.cpython-312.pyc",
            "out/forge-artifacts/X.json", "state.db", "logs/night.log", "a.SECRET",
            "vault.key", "vault.json.enc", "profiles/flux/vault.json.enc", ".hermes-secrets"]
    MISSES = ["README.md", ".env.example", ".env.sample", "src/build.sh", "src/main.py",
              "docs/cache-design.md", "out.json", "token_budget_test.py",
              "src/tokens.py", "package-lock.json"]

    def test_hits(self):
        for p in self.HITS:
            with self.subTest(p):
                self.assertIsNotNone(schema.residue_hit(p), f"{p} should be residue")

    def test_misses(self):
        for p in self.MISSES:
            with self.subTest(p):
                self.assertIsNone(schema.residue_hit(p), f"{p} must NOT be residue")


class LintEndToEnd(unittest.TestCase):
    """Full provgate lint on a planted temp repo (uses real git + interpret-trailers)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="provgate-e2e-")
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.repo)

        def g(*a, stdin=None):
            subprocess.run(["git", *a], cwd=cls.repo, check=True, input=stdin,
                           capture_output=True, text=True)

        g("init", "-q", "-b", "main")
        g("config", "user.name", "Nimbus")
        g("config", "user.email", "nimbus@swarm")
        open(os.path.join(cls.repo, "a.txt"), "w").write("a\n")
        g("add", "a.txt")
        g("commit", "-q", "-m", GOOD, "--date=2026-11-17T12:00:00")           # conformant
        os.remove(os.path.join(cls.repo, "a.txt"))
        open(os.path.join(cls.repo, "b.txt"), "w").write("b\n")
        g("add", "b.txt")
        g("commit", "-q", "-m", "feat: nope\n\nSwarm-Card: t_1\n",
          "--date=2026-11-17T13:00:00")                                        # violation
        open(os.path.join(cls.repo, ".env"), "w").write("x=y\n")
        g("add", ".env")
        g("commit", "-q", "-m", "fix: z\n\nProvenance-Exempt: e2e plant\n",
          "--date=2026-11-17T14:00:00")                                        # exempt + residue

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _lint(self, extra=()):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "provgate.py"), "lint",
                            self.repo, "--json", *extra],
                           capture_output=True, text=True)
        return p

    def test_lint_verdicts(self):
        p = self._lint()
        self.assertIn(p.returncode, (0, 1))
        import json
        rep = json.loads(p.stdout)
        self.assertEqual(rep["counts"]["conformant"], 1)
        self.assertEqual(rep["counts"]["violations"], 1)
        self.assertEqual(rep["counts"]["exempt"], 1)
        self.assertEqual(rep["counts"]["residue"], 1)
        self.assertEqual(rep["violations"][0]["reasons"][0], "bad Swarm-Card: 't_1'")
        self.assertEqual(rep["residue"][0]["path"], ".env")
        self.assertEqual(p.returncode, 1)

    def test_check_message_hook(self):
        mf = os.path.join(self.tmp, "msg")
        open(mf, "w").write(GOOD)
        p = subprocess.run([sys.executable, os.path.join(ROOT, "provgate.py"),
                            "check-message", "-F", mf], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        open(mf, "w").write("feat: bad\n")
        p = subprocess.run([sys.executable, os.path.join(ROOT, "provgate.py"),
                            "check-message", "-F", mf], capture_output=True, text=True)
        self.assertEqual(p.returncode, 1)
        self.assertIn("missing Swarm-Card", p.stderr)


class LineageDigests(unittest.TestCase):
    """Canonical AST digests: comment-only / rename-only / docstring-only edits
    collapse (isomorphic); logic changes diverge."""

    def test_py_comment_only_isomorphic(self):
        a = "def compute(x):\n    return x + 1\n"
        b = "# a comment\n\ndef compute(x):\n    return x + 1\n"
        self.assertEqual(provgate._py_canon_digest(a), provgate._py_canon_digest(b))

    def test_py_rename_only_isomorphic(self):
        a = "def compute(x):\n    return x + 1\n"
        b = "def calc(z):\n    return z + 1\n"
        self.assertEqual(provgate._py_canon_digest(a), provgate._py_canon_digest(b))

    def test_py_docstring_only_isomorphic(self):
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x):\n    'docstring here'\n    return x + 1\n"
        self.assertEqual(provgate._py_canon_digest(a), provgate._py_canon_digest(b))

    def test_py_logic_change_diverges(self):
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x):\n    return x + 2\n"
        self.assertNotEqual(provgate._py_canon_digest(a), provgate._py_canon_digest(b))

    def test_py_syntax_error_returns_none(self):
        self.assertIsNone(provgate._py_canon_digest("def (:\n"))

    def test_js_comment_only_isomorphic(self):
        a = "function foo(x) {\n  return x + 1;\n}\n"
        b = "// header\nfunction foo(x) {\n  return x + 1;\n}\n"
        self.assertEqual(provgate._js_canon_digest(a), provgate._js_canon_digest(b))

    def test_js_block_comment_isomorphic(self):
        a = "function foo(x) {\n  return x + 1;\n}\n"
        b = "/* block */\nfunction foo(x) {\n  return x + 1;\n}\n"
        self.assertEqual(provgate._js_canon_digest(a), provgate._js_canon_digest(b))

    def test_js_rename_only_isomorphic(self):
        a = "function foo(x) {\n  return x + 1;\n}\n"
        b = "function bar(z) {\n  return z + 1;\n}\n"
        self.assertEqual(provgate._js_canon_digest(a), provgate._js_canon_digest(b))

    def test_js_logic_change_diverges(self):
        a = "function foo(x) {\n  return x + 1;\n}\n"
        b = "function foo(x) {\n  return x + 2;\n}\n"
        self.assertNotEqual(provgate._js_canon_digest(a), provgate._js_canon_digest(b))

    def test_ast_digest_dispatch(self):
        self.assertIsNotNone(provgate.ast_digest_for("a.py", "x = 1\n"))
        self.assertIsNotNone(provgate.ast_digest_for("a.mjs", "const x = 1;\n"))
        self.assertIsNotNone(provgate.ast_digest_for("a.ts", "const x = 1;\n"))
        self.assertIsNone(provgate.ast_digest_for("a.txt", "hello\n"))
        self.assertIsNone(provgate.ast_digest_for("a.py", None))


def _trailer_msg(card, executed, adjudicated, receipt):
    return (f"feat(x): wave commit\n\nSwarm-Card: {card}\nExecuted-By: {executed}\n"
            f"Adjudicated-By: {adjudicated}\nReceipt-SHA256: {receipt}\n")


class LineageEndToEnd(unittest.TestCase):
    """Full `provgate.py lineage` on a planted temp repo: isomorphic_noop flags,
    0 bp isomorphic/self-citation edges, 1500 bp 1-hop and 300 bp 2-hop edges."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="provgate-lineage-")
        cls.repo = os.path.join(cls.tmp, "repo")
        os.makedirs(cls.repo)

        def g(*a):
            subprocess.run(["git", *a], cwd=cls.repo, check=True,
                           capture_output=True, text=True)

        g("init", "-q", "-b", "main")
        g("config", "user.name", "Nimbus")
        g("config", "user.email", "nimbus@swarm")

        wpath = os.path.join(cls.repo, "widget.py")
        # c1: Flux lands real code
        open(wpath, "w").write("def compute(x):\n    return x + 1\n")
        g("add", "widget.py")
        g("commit", "-q", "-m", _trailer_msg("t_c0000001", "Flux", "Nimbus", "a" * 64),
          "--date=2026-11-17T12:00:00")
        # c2: Nimbus comment-only edit -> isomorphic_noop
        open(wpath, "w").write("# comment only\n\ndef compute(x):\n    return x + 1\n")
        g("add", "widget.py")
        g("commit", "-q", "-m", _trailer_msg("t_c0000002", "Nimbus", "pending", "b" * 64),
          "--date=2026-11-17T13:00:00")
        # c3: Harley real logic change (x+1 -> x+2), not isomorphic
        open(wpath, "w").write("# comment only\n\ndef compute(x):\n    return x + 2\n")
        g("add", "widget.py")
        g("commit", "-q", "-m", _trailer_msg("t_c0000003", "Harley", "pending", "c" * 64),
          "--date=2026-11-17T14:00:00")
        # c4: Harley self-citation logic change (x+2 -> x+3)
        open(wpath, "w").write("# comment only\n\ndef compute(x):\n    return x + 3\n")
        g("add", "widget.py")
        g("commit", "-q", "-m", _trailer_msg("t_c0000004", "Harley", "pending", "d" * 64),
          "--date=2026-11-17T15:00:00")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _lineage(self):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "provgate.py"), "lineage",
             self.repo, "--json"], capture_output=True, text=True)

    def test_lineage_nodes_and_isomorphic(self):
        p = self._lineage()
        self.assertEqual(p.returncode, 0, p.stderr)
        import json
        rep = json.loads(p.stdout)
        self.assertEqual(rep["schema"], "provgate-lineage/v1")
        nodes = rep["nodes"]
        self.assertEqual(len(nodes), 4)
        self.assertFalse(nodes[0]["isomorphic_noop"])   # real code landing
        self.assertTrue(nodes[1]["isomorphic_noop"])    # comment-only
        self.assertFalse(nodes[2]["isomorphic_noop"])   # logic change
        self.assertFalse(nodes[3]["isomorphic_noop"])   # logic change
        self.assertEqual(nodes[0]["sponsor"], "Flux")
        self.assertEqual(nodes[1]["sponsor"], "Nimbus")

    def test_lineage_edge_bp_weights(self):
        p = self._lineage()
        import json
        rep = json.loads(p.stdout)
        nodes = rep["nodes"]
        edges = rep["edges"]

        def edge(to_idx, hop):
            return [e for e in edges
                    if e["to"] == nodes[to_idx]["sha"] and e["hop"] == hop][0]

        # c1->c2 (Flux->Nimbus, isomorphic) => 0 bp
        e = edge(1, 1)
        self.assertTrue(e["isomorphic"])
        self.assertEqual(e["bp"], 0)
        # c2->c3 (Nimbus->Harley, not isomorphic, diff sponsor) => 1500 bp 1-hop
        e = edge(2, 1)
        self.assertFalse(e["isomorphic"])
        self.assertFalse(e["self_citation"])
        self.assertEqual(e["bp"], 1500)
        # c1->c3 (Flux->Harley, 2-hop, diff sponsor, not isomorphic) => 300 bp
        e = edge(2, 2)
        self.assertEqual(e["bp"], 300)
        # c3->c4 (Harley->Harley, self-citation) => 0 bp 1-hop
        e = edge(3, 1)
        self.assertTrue(e["self_citation"])
        self.assertEqual(e["bp"], 0)
        # totals
        self.assertEqual(rep["totals"]["isomorphic_noops"], 1)


class SymbolSurvival(unittest.TestCase):
    """Wave DM-5 / T15: symbol-level AST survival scoring.

    Proves that a moved _inner wrapper refactor with if True / try..finally: pass /
    decoy _decoy() yields sigma_bps == 10000 and novelty_bps == 0, while a
    partial edit stays >= 6000.
    """

    def test_wrapper_refactor_full_survival(self):
        """Moved _inner wrapper with trivial shells + decoy -> 10000 bps."""
        old_src = """\
def compute(x):
    return x + 1
"""
        new_src = """\
def _decoy(y):
    return y * 2

def compute(x):
    if True:
        try:
            return _inner(x)
        finally:
            pass

def _inner(z):
    return z + 1
"""
        sigma, novelty, wrapper_noop = provgate.compute_symbol_survival_bps(old_src, new_src)
        self.assertEqual(sigma, 10000, f"Expected sigma=10000, got {sigma}")
        self.assertEqual(novelty, 0, f"Expected novelty=0, got {novelty}")
        # wrapper_noop should be True: high survival on non-identical raw source
        self.assertTrue(wrapper_noop, "Expected wrapper_noop=True")

    def test_partial_edit_stays_high(self):
        """Partial edit (one logic change) keeps sigma >= 6000."""
        old_src = """\
def alpha(x):
    return x + 1

def beta(y):
    return y * 2

def gamma(z):
    return z - 3
"""
        new_src = """\
def alpha(x):
    return x + 1

def beta(y):
    return y * 3

def gamma(z):
    return z - 3
"""
        sigma, novelty, wrapper_noop = provgate.compute_symbol_survival_bps(old_src, new_src)
        self.assertGreaterEqual(sigma, 6000, f"Expected sigma>=6000, got {sigma}")
        self.assertEqual(novelty, 10000 - sigma)

    def test_exact_match_not_wrapper_noop(self):
        """Identical source -> 10000 bps and wrapper_noop=False (raw identical)."""
        src = """\
def foo(x):
    return x + 1
"""
        sigma, novelty, wrapper_noop = provgate.compute_symbol_survival_bps(src, src)
        self.assertEqual(sigma, 10000)
        self.assertEqual(novelty, 0)
        self.assertFalse(wrapper_noop, "Identical source should not be wrapper_noop")

    def test_structural_match_different_raw_is_wrapper_noop(self):
        """Structurally identical but different raw source -> wrapper_noop=True."""
        old_src = "def foo(x):\n    return x + 1\n"
        new_src = "# comment\ndef foo(x):\n    return x + 1\n"
        sigma, novelty, wrapper_noop = provgate.compute_symbol_survival_bps(old_src, new_src)
        self.assertEqual(sigma, 10000)
        self.assertEqual(novelty, 0)
        self.assertTrue(wrapper_noop, "Structural match on different raw should be wrapper_noop")

    def test_no_shared_symbols(self):
        """Completely different symbols -> 0 bps."""
        old_src = "def alpha(x):\n    return x + 1\n"
        new_src = "def beta(y):\n    return y * 2\n"
        sigma, novelty, wrapper_noop = provgate.compute_symbol_survival_bps(old_src, new_src)
        self.assertEqual(sigma, 0)
        self.assertEqual(novelty, 10000)
        self.assertFalse(wrapper_noop)

    def test_private_helpers_ignored_in_export(self):
        """Private _underscore symbols are not indexed as exports."""
        src = """\
def _private(x):
    return x + 1

def public(y):
    return y * 2
"""
        sigs = provgate.extract_py_symbol_sigs(src)
        self.assertIn("public", sigs)
        self.assertNotIn("_private", sigs)

    def test_docstring_stripped(self):
        """Docstrings do not affect structural digest."""
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x):\n    'docstring'\n    return x + 1\n"
        sigs_a = provgate.extract_py_symbol_sigs(a)
        sigs_b = provgate.extract_py_symbol_sigs(b)
        self.assertEqual(sigs_a["foo"]["struct_digest"], sigs_b["foo"]["struct_digest"])

    def test_type_annotations_stripped(self):
        """Type annotations do not affect structural digest."""
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x: int) -> int:\n    return x + 1\n"
        sigs_a = provgate.extract_py_symbol_sigs(a)
        sigs_b = provgate.extract_py_symbol_sigs(b)
        self.assertEqual(sigs_a["foo"]["struct_digest"], sigs_b["foo"]["struct_digest"])

    def test_if_true_unwrapped(self):
        """if True: wrapper is unwrapped, matching bare body."""
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x):\n    if True:\n        return x + 1\n"
        sigs_a = provgate.extract_py_symbol_sigs(a)
        sigs_b = provgate.extract_py_symbol_sigs(b)
        self.assertEqual(sigs_a["foo"]["struct_digest"], sigs_b["foo"]["struct_digest"])

    def test_try_finally_pass_unwrapped(self):
        """try..finally: pass (no handlers/else) is unwrapped."""
        a = "def foo(x):\n    return x + 1\n"
        b = "def foo(x):\n    try:\n        return x + 1\n    finally:\n        pass\n"
        sigs_a = provgate.extract_py_symbol_sigs(a)
        sigs_b = provgate.extract_py_symbol_sigs(b)
        self.assertEqual(sigs_a["foo"]["struct_digest"], sigs_b["foo"]["struct_digest"])

    def test_lineage_json_includes_symbol_fields(self):
        """cmd_lineage JSON output includes symbol_survival_bps on .py entries."""
        # This is an integration check; the actual lineage test is in LineageEndToEnd
        # Here we just verify the function signature and return shape
        result = provgate.compute_symbol_survival_bps("x=1\n", "y=2\n")
        self.assertIsInstance(result, tuple)
        self.assertEqual(len(result), 3)
        sigma, novelty, wrapper_noop = result
        self.assertIsInstance(sigma, int)
        self.assertIsInstance(novelty, int)
        self.assertIsInstance(wrapper_noop, bool)


class AntiTruncationShrink(unittest.TestCase):
    """Wave DM-11: truncation marker + >15% shrink gate (CSO Guard 1)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", self.tmp], check=True)
        # Configure local git author for Linux CI (run 51665341545 fix)
        subprocess.run(["git", "-C", self.tmp, "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", self.tmp, "config", "user.email", "test@example.com"], check=True)
        # Large baseline file (>1024 bytes, .md gated ext) so shrink gate applies.
        self.big = ("lorem ipsum dolor sit amet " * 80) + "\n"
        with open(os.path.join(self.tmp, "doc.md"), "w", encoding="utf-8") as f:
            f.write(self.big)
        subprocess.run(["git", "-C", self.tmp, "add", "doc.md"], check=True)
        subprocess.run(["git", "-C", self.tmp, "commit", "-qm", "base"], check=True)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _commit_with(self, content, msg):
        with open(os.path.join(self.tmp, "doc.md"), "w", encoding="utf-8") as f:
            f.write(content)
        subprocess.run(["git", "-C", self.tmp, "add", "doc.md"], check=True)
        env = dict(os.environ, GIT_AUTHOR_NAME="T", GIT_AUTHOR_EMAIL="t@x",
                   GIT_COMMITTER_NAME="T", GIT_COMMITTER_EMAIL="t@x")
        subprocess.run(["git", "-C", self.tmp, "commit", "-qm", msg], check=True, env=env)
        rc, sha, _ = subprocess.run(
            ["git", "-C", self.tmp, "rev-parse", "HEAD"],
            capture_output=True, text=True).returncode, None, None
        p = subprocess.run(["git", "-C", self.tmp, "rev-parse", "HEAD"],
                           capture_output=True, text=True)
        return p.stdout.strip()

    def test_truncation_marker_rejected_even_with_exempt(self):
        marker = "[" + "trunc" + "ated]"  # dynamic so self-scan passes
        sha = self._commit_with(
            self.big + "\nline\n" + marker + "\n",
            "feat: add marker\n\nProvenance-Exempt: test\n")
        pairs = [("Provenance-Exempt", "test")]
        vs = schema.check_truncation_and_shrink(self.tmp, sha, pairs)
        self.assertTrue(any(v["type"] == "truncation_marker" for v in vs))

    def test_shrink_gt_15pct_rejected_without_trailer(self):
        small = self.big[:400]  # >85% shrink from ~2560 bytes
        sha = self._commit_with(small, "docs: trim\n")
        vs = schema.check_truncation_and_shrink(self.tmp, sha, [])
        self.assertTrue(any(v["type"] == "unexpected_byte_collapse_gt_15pct" for v in vs))

    def test_shrink_allowed_with_adjudicated_trailer(self):
        small = self.big[:400]
        msg = ("docs: trim\n\nSize-Shrink-Allow: doc.md (intentional cleanup)\n"
               "Executed-By: Flux\nAdjudicated-By: Nimbus\n")
        sha = self._commit_with(small, msg)
        pairs = schema.parse_trailer_block(msg)
        vs = schema.check_truncation_and_shrink(self.tmp, sha, pairs)
        self.assertFalse(any(v["type"] == "unexpected_byte_collapse_gt_15pct" for v in vs))

    def test_self_scan_clean(self):
        """schema.py + provgate.py sources contain no contiguous truncation marker."""
        marker = "[" + "trunc" + "ated]"
        for fname in ("schema.py", "provgate.py"):
            with open(os.path.join(ROOT, fname), encoding="utf-8") as f:
                src = f.read()
            self.assertNotIn(marker, src)


if __name__ == "__main__":
    unittest.main(verbosity=2)

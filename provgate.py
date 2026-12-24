"""provgate.py — local Quality & Provenance Gate (home turf).

  python provgate.py lint [repo] [--range A..B] [--max N] [--json]
  python provgate.py residue [repo]
  python provgate.py lineage [repo] [--range A..B] [--json]  (CEO-3F v5.4 AST DAG)
  python provgate.py check-message -F <file>      (commit-msg hook mode)

Trailer parsing uses `git interpret-trailers --parse` (canonical); schema and
residue rules live in schema.py (shared with glassbox_sweep.py).
Exit codes: 0 clean, 1 violations found, 2 usage/environment error.
"""
import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import schema  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CUTOFF = schema.CUTOFF_UTC


def run(args, cwd=None, stdin=None):
    p = subprocess.run(args, cwd=cwd, input=stdin, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout or ""), (p.stderr or "")


def git(repo, *args, stdin=None):
    rc, out, err = run(["git", "-C", repo, *args], stdin=stdin)
    if rc != 0:
        raise RuntimeError(f"git {' '.join(args)}: {err.strip()[:200]}")
    return out


def interpret_trailers(repo, msg):
    """Canonical parse via git itself. Returns [(key, value)]."""
    rc, out, _ = run(["git", "interpret-trailers", "--parse"], cwd=repo, stdin=msg)
    pairs = []
    for ln in out.rstrip("\n").split("\n"):
        if ": " in ln:
            k, v = ln.split(": ", 1)
            pairs.append((k, v))
        elif ln.endswith(":"):
            pairs.append((ln[:-1], ""))
    return pairs


def load_commits(repo, rev_range, max_n):
    fmt = "%H%x1f%h%x1f%s%x1f%an%x1f%ae%x1f%cI%x1f%P%x1f%B%x1e"
    args = ["log", f"--pretty=format:{fmt}", f"--max-count={max_n}"]
    if rev_range:
        args.append(rev_range)
    raw = git(repo, *args)
    commits = []
    for rec in raw.split("\x1e"):
        rec = rec.strip("\n")
        if not rec.strip():
            continue
        fields = rec.split("\x1f")
        if len(fields) < 8:
            continue
        full, short, subject, an, ae, cdate, parents, body = fields[:8]
        msg = f"{subject}\n\n{body}" if body else subject
        commits.append({"full": full, "short": short, "subject": subject.strip(),
                        "author_name": an, "author_email": ae, "committer_iso": cdate,
                        "parents": parents, "msg": msg})
    return commits


def cutoff_for(repo):
    """targets.json next to the script wins; CLI --since overrides upstream."""
    tpath = os.path.join(HERE, "targets.json")
    try:
        with open(tpath, encoding="utf-8") as f:
            return json.load(f).get("cutoff_utc", DEFAULT_CUTOFF)
    except Exception:
        return DEFAULT_CUTOFF


def cmd_lint(repo, rev_range, max_n, as_json, since):
    repo = os.path.abspath(repo)
    if not os.path.isdir(os.path.join(repo, ".git")) and \
       subprocess.run(["git", "-C", repo, "rev-parse", "--git-dir"],
                      capture_output=True).returncode != 0:
        print(f"not a git repo: {repo}", file=sys.stderr)
        return 2
    cutoff = since or cutoff_for(repo)
    violations, exempt, skipped, conformant, residue = [], [], {"merge_skipped": 0, "bot_skipped": 0, "legacy_skipped": 0}, [], []

    for c in load_commits(repo, rev_range, max_n):
        pairs = interpret_trailers(repo, c["msg"])
        v = schema.evaluate(c["short"], c["subject"], c["committer_iso"], c["parents"],
                            c["author_name"], c["author_email"], pairs, cutoff)
        if v["status"] == "violations":
            violations.append(v)
        elif v["status"] == "exempt":
            exempt.append(v)
        elif v["status"] == "conformant":
            conformant.append(v)
        else:
            skipped[v["status"]] += 1

    # Wave DM-11: truncation + shrink gate (CSO Guard 1) per non-merge commit.
    for c in load_commits(repo, rev_range, max_n):
        if len(c["parents"].split()) > 1:  # skip merge commits
            continue
        pairs = interpret_trailers(repo, c["msg"])
        tvs = schema.check_truncation_and_shrink(repo, c["full"], pairs)
        for t in tvs:
            violations.append({
                "sha": c["short"],
                "subject": c["subject"],
                "reasons": [f"{t['type']}: {t['path']} ({t['detail']})"],
                "status": "violations",
            })

    for path, pat in residue_hits(repo):
        residue.append({"path": path, "pattern": pat})

    report = {
        "schema_version": schema.SCHEMA_VERSION, "repo": repo, "cutoff": cutoff,
        "counts": {"conformant": len(conformant), "violations": len(violations),
                   "exempt": len(exempt), **skipped, "residue": len(residue)},
        "violations": violations, "exempt": exempt, "residue": residue,
    }
    if as_json:
        print(json.dumps(report, indent=1))
    else:
        for v in violations:
            print(f"VIOLATION {v['sha']} \"{v['subject'][:60]}\" :: " + "; ".join(v["reasons"]))
        for r in residue:
            print(f"RESIDUE   {r['path']} (matched {r['pattern']})")
        for e in exempt:
            print(f"exempt    {e['sha']} :: {e['reasons'][0]}")
        print(f"lint {os.path.basename(repo)}: conformant={len(conformant)} "
              f"violations={len(violations)} exempt={len(exempt)} "
              f"merge={skipped['merge_skipped']} bot={skipped['bot_skipped']} "
              f"legacy={skipped['legacy_skipped']} residue={len(residue)}")
    return 1 if (violations or residue) else 0


def residue_hits(repo):
    out = []
    raw = git(repo, "ls-files")
    for path in raw.splitlines():
        pat = schema.residue_hit(path)
        if pat:
            out.append((path, pat))
    return out


def cmd_residue(repo, as_json):
    repo = os.path.abspath(repo)
    hits = residue_hits(repo)
    if as_json:
        print(json.dumps([{"path": p, "pattern": pat} for p, pat in hits]))
    else:
        for p, pat in hits:
            print(f"RESIDUE {p} (matched {pat})")
        print(f"residue: {len(hits)} tracked file(s) in {os.path.basename(repo)}")
    return 1 if hits else 0


def cmd_check_message(path):
    if path == "-":
        msg = sys.stdin.read()
    else:
        with open(path, encoding="utf-8", errors="replace") as f:
            msg = f.read()
    subject = msg.split("\n", 1)[0].strip()
    pairs = interpret_trailers(".", msg)
    status, reasons = schema.check_trailers(pairs)
    if status == "violations":
        print(f"commit-msg REJECTED ({schema.SCHEMA_VERSION}): " + "; ".join(reasons),
              file=sys.stderr)
        print("  See TRAILER_SCHEMA.md; emergency skip: add trailer "
              "'Provenance-Exempt: <reason>'", file=sys.stderr)
        return 1

    # Wave DM-11: anti-truncation gate on the commit MESSAGE itself (CSO Guard 1).
    # Byte-shrink gating stays in `provgate lint` (range mode); check-message must not
    # scan the staged diff, or it self-rejects legitimate provenance commits that add
    # gate code whose diff lines contain split-marker source patterns.
    for rx in schema._truncation_res():
        m = rx.search(msg)
        if m:
            print(f"commit-msg REJECTED (truncation_marker): message line matches {rx.pattern}",
                  file=sys.stderr)
            return 1

    print(f"commit-msg ok ({status})")
    return 0


# ---------------- lineage (CEO-3F v5.4 AST DAG extractor) ----------------
#
# `provgate.py lineage` walks a commit range, parses each squash commit's
# provenance trailers, computes per-changed-file sha256 plus canonical AST
# digests, flags comment-only / rename-only isomorphic edits (isomorphic_noop,
# 0 bp lineage transfer), and emits a deterministic SUPERSEDED_CLEAN DAG of
# lineage edges (1500 bp 1-hop / 300 bp 2-hop; 0 bp on same-sponsor
# self-citation). PC bus is origin/sight:guru_comms/<agent>/MAILBOX.md, never
# a local kanban.db.

LINEAGE_SCHEMA = "provgate-lineage/v1"
BP_1HOP = 1500
BP_2HOP = 300

_JS_KEYWORDS = frozenset({
    "const", "let", "var", "function", "return", "if", "else", "for", "while",
    "do", "switch", "case", "break", "continue", "new", "class", "extends",
    "super", "this", "typeof", "instanceof", "in", "of", "import", "export",
    "from", "as", "async", "await", "yield", "try", "catch", "finally", "throw",
    "delete", "void", "null", "undefined", "true", "false", "default",
})


def raw_sha256(content):
    """sha256 of LF-normalized file content (None passthrough)."""
    if content is None:
        return None
    data = content.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _py_canon_digest(source):
    """Canonical Python AST digest.

    Docstrings stripped, comments dropped by ast.parse, and every identifier
    normalized to a first-appearance token so comment-only or rename-only
    isomorphic edits collapse to the same digest. Returns hex or None on
    SyntaxError.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    # Strip module/class/function/async-func docstrings (first stmt string const).
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            b = getattr(node, "body", None)
            if (b and isinstance(b[0], ast.Expr) and isinstance(b[0].value, ast.Constant)
                    and isinstance(b[0].value.value, str)):
                node.body = b[1:]
    # Normalize identifiers by first appearance (deterministic BFS order).
    id_map = {}

    def cid(name):
        if name not in id_map:
            id_map[name] = "I%d" % len(id_map)
        return id_map[name]

    for node in ast.walk(tree):
        for f in ("id", "arg", "attr", "name", "asname"):
            v = getattr(node, f, None)
            if isinstance(v, str):
                setattr(node, f, cid(v))
        names = getattr(node, "names", None)
        if isinstance(names, list):
            setattr(node, "names", [cid(n) if isinstance(n, str) else n for n in names])
    return hashlib.sha256(ast.dump(tree).encode("utf-8")).hexdigest()


# ---------------- symbol-level AST survival (Wave DM-5 / T15) ----------------

def _strip_docstring(node):
    """Remove leading docstring from a function/class body if present."""
    b = getattr(node, "body", None)
    if (b and len(b) > 0 and isinstance(b[0], ast.Expr)
            and isinstance(b[0].value, ast.Constant)
            and isinstance(b[0].value.value, str)):
        node.body = b[1:]


def _unwrap_trivial_shells(body):
    """Unwrap trivial control-flow shells from a statement list.

    - if True: <body>  (no else/elif) -> splice body
    - try: <body> finally: pass       -> splice body (no handlers/else)
    Returns flattened statement list.
    """
    out = []
    for stmt in body:
        if isinstance(stmt, ast.If):
            test = stmt.test
            is_true_const = (isinstance(test, ast.Constant) and test.value is True)
            has_else = bool(stmt.orelse)
            has_elif = any(isinstance(s, ast.If) for s in stmt.orelse)
            if is_true_const and not has_else and not has_elif:
                out.extend(_unwrap_trivial_shells(stmt.body))
                continue
        if isinstance(stmt, ast.Try):
            has_handlers = bool(stmt.handlers)
            has_else = bool(stmt.orelse)
            has_finally = bool(stmt.finalbody)
            finally_is_pass = (len(stmt.finalbody) == 1
                               and isinstance(stmt.finalbody[0], ast.Pass))
            if not has_handlers and not has_else and has_finally and finally_is_pass:
                out.extend(_unwrap_trivial_shells(stmt.body))
                continue
        out.append(stmt)
    return out


def _inline_private_helpers(node, module_symbols, visited=None):
    """Inline 1-hop parameter-order-preserving private _helper delegates.

    If a function body is a single Return/Expr calling a private _helper
    defined in the same module, replace the call with the helper's body
    (substituting parameters positionally). Uses a visited set to prevent
    cycles. Returns the node (mutated in place).
    """
    if visited is None:
        visited = set()
    node_id = id(node)
    if node_id in visited:
        return node
    visited.add(node_id)

    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return node

    _strip_docstring(node)
    node.body = _unwrap_trivial_shells(node.body)

    # Check for single-call delegate pattern
    if len(node.body) == 1:
        stmt = node.body[0]
        call_node = None
        if isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Call):
            call_node = stmt.value
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call_node = stmt.value

        if call_node and isinstance(call_node.func, ast.Name):
            func_name = call_node.func.id
            if func_name.startswith("_") and func_name in module_symbols:
                helper = module_symbols[func_name]
                if isinstance(helper, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    # Map positional args from call to helper params
                    helper_params = [a.arg for a in helper.args.args
                                     if a.arg != "self"]
                    call_args = call_node.args
                    if len(call_args) == len(helper_params):
                        # Build substitution: param_name -> call_arg node
                        subst = {}
                        for hp, ca in zip(helper_params, call_args):
                            subst[hp] = ca
                        # Inline helper body with substitutions
                        _strip_docstring(helper)
                        helper_body = _unwrap_trivial_shells(helper.body)
                        # Deep-copy and substitute
                        new_body = []
                        for hstmt in helper_body:
                            substituted = _substitute_params(hstmt, subst)
                            new_body.append(substituted)
                        node.body = new_body
    return node


def _substitute_params(node, subst):
    """Recursively substitute parameter references in an AST node."""
    for field, value in ast.iter_fields(node):
        if isinstance(value, list):
            new_list = []
            for item in value:
                if isinstance(item, ast.Name) and item.id in subst:
                    new_list.append(subst[item.id])
                elif isinstance(item, ast.AST):
                    new_list.append(_substitute_params(item, subst))
                else:
                    new_list.append(item)
            setattr(node, field, new_list)
        elif isinstance(value, ast.Name) and value.id in subst:
            setattr(node, field, subst[value.id])
        elif isinstance(value, ast.AST):
            setattr(node, field, _substitute_params(value, subst))
    return node


def extract_py_symbol_sigs(source):
    """Extract exported symbol signatures from Python source.

    Returns dict mapping symbol_name -> {
        'node': FunctionDef/AsyncFunctionDef/ClassDef AST node,
        'struct_digest': sha256 of canonical structural form,
        'subtree_digests': Counter of canonical subtree digests
                          over Return/Assign/If/BinOp/Compare nodes,
    }

    Only indexes non-underscore-prefixed top-level symbols.
    Strips docstrings, type annotations, unwraps trivial shells,
    inlines 1-hop private helpers, and BFS alpha-normalizes locals.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}

    # First pass: collect all top-level function/class defs (including private)
    module_symbols = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            module_symbols[node.name] = node

    results = {}
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if node.name.startswith("_"):
            continue

        # Deep-copy the node to avoid mutating the original tree
        import copy
        work_node = copy.deepcopy(node)

        # Strip docstring and unwrap trivial shells
        _strip_docstring(work_node)
        work_node.body = _unwrap_trivial_shells(work_node.body)

        # Strip type annotations from function args and return
        if isinstance(work_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in work_node.args.args:
                arg.annotation = None
            work_node.returns = None

        # Inline 1-hop private helpers
        _inline_private_helpers(work_node, module_symbols)

        # BFS alpha-normalize local identifiers (preserve constants/operators)
        id_map = {}
        for child in ast.walk(work_node):
            for f in ("id", "arg", "attr", "name", "asname"):
                v = getattr(child, f, None)
                if isinstance(v, str):
                    if v not in id_map:
                        id_map[v] = "V%d" % len(id_map)
                    setattr(child, f, id_map[v])
            names = getattr(child, "names", None)
            if isinstance(names, list):
                setattr(child, "names",
                        [id_map.get(n, n) if isinstance(n, str) else n for n in names])

        # Compute structural digest
        struct_digest = hashlib.sha256(
            ast.dump(work_node).encode("utf-8")).hexdigest()

        # Collect subtree digests over key node types
        subtree_counter = {}
        for child in ast.walk(work_node):
            if isinstance(child, (ast.Return, ast.Assign, ast.If,
                                  ast.BinOp, ast.Compare)):
                sub_digest = hashlib.sha256(
                    ast.dump(child).encode("utf-8")).hexdigest()
                subtree_counter[sub_digest] = subtree_counter.get(sub_digest, 0) + 1

        results[node.name] = {
            "node": work_node,
            "struct_digest": struct_digest,
            "subtree_digests": subtree_counter,
        }

    return results


def compute_symbol_survival_bps(old_source, new_source):
    """Compute symbol survival basis points between two Python sources.

    Returns (sigma_bps, novelty_bps, wrapper_noop) where:
      sigma_bps: 10000 if exact struct digest match for all shared symbols;
                 else max(floor(10000 * containment)) if >= 6000; else 0.
      novelty_bps: 10000 - sigma_bps
      wrapper_noop: True when sigma_bps >= 6000 on non-identical raw sha.

    Containment = fraction of old symbol subtree digests found in new symbols.
    """
    from collections import Counter

    old_sigs = extract_py_symbol_sigs(old_source)
    new_sigs = extract_py_symbol_sigs(new_source)

    if not old_sigs and not new_sigs:
        return 10000, 0, False
    if not old_sigs:
        return 0, 10000, False
    if not new_sigs:
        return 0, 10000, False

    # Check exact structural match for all shared symbols
    shared = set(old_sigs.keys()) & set(new_sigs.keys())
    if not shared:
        return 0, 10000, False

    exact_match = all(
        old_sigs[s]["struct_digest"] == new_sigs[s]["struct_digest"]
        for s in shared
    )

    # Check raw source identity
    old_raw = hashlib.sha256(old_source.encode("utf-8")).hexdigest()
    new_raw = hashlib.sha256(new_source.encode("utf-8")).hexdigest()
    raw_identical = (old_raw == new_raw)

    if exact_match:
        sigma_bps = 10000
        novelty_bps = 0
        # Wrapper noop: high survival on non-identical raw source
        wrapper_noop = not raw_identical
        return sigma_bps, novelty_bps, wrapper_noop

    # Compute containment: fraction of old subtree digests present in new
    all_old_subtrees = Counter()
    for sig in old_sigs.values():
        for d, count in sig["subtree_digests"].items():
            all_old_subtrees[d] += count

    all_new_subtrees = set()
    for sig in new_sigs.values():
        all_new_subtrees.update(sig["subtree_digests"].keys())

    if not all_old_subtrees:
        # No subtrees to compare; fall back to struct digest match ratio
        matched = sum(1 for s in shared
                      if old_sigs[s]["struct_digest"] == new_sigs[s]["struct_digest"])
        containment = matched / len(shared) if shared else 0.0
    else:
        found = sum(count for d, count in all_old_subtrees.items()
                    if d in all_new_subtrees)
        total = sum(all_old_subtrees.values())
        containment = found / total if total > 0 else 0.0

    sigma_bps = int(10000 * containment)
    if sigma_bps >= 6000:
        # Keep as-is (floor already applied by int())
        pass
    else:
        sigma_bps = 0

    novelty_bps = 10000 - sigma_bps

    # Wrapper noop: high survival on non-identical raw source
    wrapper_noop = (sigma_bps >= 6000) and (not raw_identical)

    return sigma_bps, novelty_bps, wrapper_noop


def _js_canon_digest(source):
    """Canonical JS/TS structural-token digest.

    Block/line comments and whitespace normalized away; non-keyword identifiers
    normalized by first appearance so comment-only or rename-only edits collapse
    to the same digest.
    """
    s = re.sub(r"/\*.*?\*/", " ", source, flags=re.DOTALL)
    s = re.sub(r"//[^\n]*", " ", s)
    tokens = re.findall(
        r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|`(?:\\.|[^`\\])*`"
        r"|\b\d+(?:\.\d+)?\b"
        r"|[A-Za-z_$][A-Za-z0-9_$]*"
        r"|[{}()\[\];,.<>=+\-*/%!?&|^~:]",
        s,
    )
    id_map = {}

    def cid(name):
        if name not in id_map:
            id_map[name] = "I%d" % len(id_map)
        return id_map[name]

    out = []
    for t in tokens:
        if re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", t):
            out.append(t if t in _JS_KEYWORDS else cid(t))
        else:
            out.append(t)
    return hashlib.sha256(" ".join(out).encode("utf-8")).hexdigest()


def ast_digest_for(path, content):
    """Dispatch the canonical AST digest by file extension (None for other types)."""
    if content is None:
        return None
    low = (path or "").lower()
    if low.endswith(".py"):
        return _py_canon_digest(content)
    if low.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx")):
        return _js_canon_digest(content)
    return None


def _sponsor_of(pairs):
    """Normalize an Executed-By trailer value to its leading roster token."""
    d = dict(pairs)
    v = (d.get("Executed-By") or "").strip()
    m = re.match(r"[A-Za-z0-9_-]+", v)
    return m.group(0) if m else v


def _file_at(repo, rev, path):
    """Return file content at rev:path, or None when the path is absent."""
    rc, out, _ = run(["git", "-C", repo, "show", f"{rev}:{path}"])
    if rc != 0:
        return None
    return out


def _changed_files(repo, commit, parent):
    """File paths changed between parent and commit (empty for a root commit's tree)."""
    if parent:
        rc, out, _ = run(["git", "-C", repo, "diff", "--name-only", f"{parent}..{commit}"])
    else:
        rc, out, _ = run(["git", "-C", repo, "show", "--name-only", "--pretty=format:", commit])
    if rc != 0:
        return []
    return [p for p in out.splitlines() if p.strip()]


def cmd_lineage(repo, rev_range, as_json):
    repo = os.path.abspath(repo)
    if not os.path.isdir(os.path.join(repo, ".git")) and \
       subprocess.run(["git", "-C", repo, "rev-parse", "--git-dir"],
                      capture_output=True).returncode != 0:
        print(f"not a git repo: {repo}", file=sys.stderr)
        return 2
    commits = list(reversed(load_commits(repo, rev_range, 200)))  # oldest-first
    nodes, by_sha = [], {}
    for c in commits:
        pairs = interpret_trailers(repo, c["msg"])
        d = dict(pairs)
        status, _reasons = schema.check_trailers(pairs)
        sponsor = _sponsor_of(pairs)
        parents = [p for p in c["parents"].split() if p]
        parent = parents[0] if parents else None
        files = []
        for path in _changed_files(repo, c["full"], parent):
            cur = _file_at(repo, c["full"], path)
            prev = _file_at(repo, parent, path) if parent else None
            cur_sha, prev_sha = raw_sha256(cur), raw_sha256(prev)
            cur_ast, prev_ast = ast_digest_for(path, cur), ast_digest_for(path, prev)
            iso = bool(cur_sha and prev_sha and cur_sha != prev_sha
                       and cur_ast is not None and prev_ast is not None
                       and cur_ast == prev_ast)
            file_entry = {"path": path, "sha256": cur_sha, "ast_digest": cur_ast,
                          "isomorphic_noop": iso}
            # Symbol-level AST survival for .py files
            if path.endswith(".py") and cur is not None and prev is not None:
                sigma_bps, novelty_bps, wrapper_noop = compute_symbol_survival_bps(prev, cur)
                file_entry["symbol_survival_bps"] = sigma_bps
                file_entry["novelty_bps"] = novelty_bps
                file_entry["wrapper_noop"] = wrapper_noop
            files.append(file_entry)
        node = {
            "sha": c["full"], "short": c["short"], "subject": c["subject"],
            "sponsor": sponsor, "card": d.get("Swarm-Card"),
            "adjudicated_by": d.get("Adjudicated-By"),
            "receipt_sha256": d.get("Receipt-SHA256"),
            "conformant": status == "conformant", "parent": parent, "files": files,
            "isomorphic_noop": bool(files) and all(f["isomorphic_noop"] for f in files),
        }
        nodes.append(node)
        by_sha[c["full"]] = node

    edges = []
    for node in nodes:
        parent_sha = node["parent"]
        if not parent_sha or parent_sha not in by_sha:
            continue
        parent_node = by_sha[parent_sha]
        self_cit = parent_node["sponsor"] == node["sponsor"]
        bp = 0 if (node["isomorphic_noop"] or self_cit) else BP_1HOP
        state = "SUPERSEDED_CLEAN" if node["conformant"] else "SUPERSEDED"
        edges.append({"from": parent_sha, "to": node["sha"], "hop": 1, "bp": bp,
                      "self_citation": self_cit, "isomorphic": node["isomorphic_noop"],
                      "clean": node["conformant"], "state": state})
        gp_sha = parent_node["parent"]
        if gp_sha and gp_sha in by_sha:
            gp = by_sha[gp_sha]
            self_cit2 = gp["sponsor"] == node["sponsor"]
            bp2 = 0 if (node["isomorphic_noop"] or self_cit2) else BP_2HOP
            edges.append({"from": gp_sha, "to": node["sha"], "hop": 2, "bp": bp2,
                          "self_citation": self_cit2, "isomorphic": node["isomorphic_noop"],
                          "clean": node["conformant"], "state": state})

    totals = {
        "bp_1hop": sum(e["bp"] for e in edges if e["hop"] == 1),
        "bp_2hop": sum(e["bp"] for e in edges if e["hop"] == 2),
        "isomorphic_noops": sum(1 for n in nodes if n["isomorphic_noop"]),
        "nodes": len(nodes), "edges": len(edges),
    }
    report = {"schema": LINEAGE_SCHEMA, "repo": repo, "range": rev_range,
              "nodes": nodes, "edges": edges, "totals": totals}
    if as_json:
        print(json.dumps(report, indent=1))
    else:
        for n in nodes:
            flag = " [ISOMORPHIC_NOOP]" if n["isomorphic_noop"] else ""
            conf = "ok" if n["conformant"] else "NONCONFORMANT"
            print(f"{n['short']} {n['sponsor']:<12} {conf:<13} files={len(n['files'])}"
                  f"{flag}  {n['subject'][:50]}")
        for e in edges:
            tags = ("SELF-CIT " if e["self_citation"] else "") + ("ISO " if e["isomorphic"] else "")
            print(f"edge {e['from'][:8]} -> {e['to'][:8]} hop={e['hop']} bp={e['bp']} "
                  f"{tags}{e['state']}")
        print(f"lineage: nodes={totals['nodes']} edges={totals['edges']} "
              f"bp_1hop={totals['bp_1hop']} bp_2hop={totals['bp_2hop']} "
              f"isomorphic_noops={totals['isomorphic_noops']}")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    lp = sub.add_parser("lint")
    lp.add_argument("repo", nargs="?", default=".")
    lp.add_argument("--range", dest="rev_range", default=None, help="e.g. origin/main..HEAD")
    lp.add_argument("--max", type=int, default=50)
    lp.add_argument("--since", default=None, help="override cutoff ISO date")
    lp.add_argument("--json", action="store_true")
    rp = sub.add_parser("residue")
    rp.add_argument("repo", nargs="?", default=".")
    rp.add_argument("--json", action="store_true")
    cp = sub.add_parser("check-message")
    cp.add_argument("-F", "--file", default="-")
    gp = sub.add_parser("lineage")
    gp.add_argument("repo", nargs="?", default=".")
    gp.add_argument("--range", dest="rev_range", default=None, help="e.g. origin/main..HEAD")
    gp.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "lint":
        return cmd_lint(a.repo, a.rev_range, a.max, a.json, a.since)
    if a.cmd == "residue":
        return cmd_residue(a.repo, a.json)
    if a.cmd == "lineage":
        return cmd_lineage(a.repo, a.rev_range, a.json)
    return cmd_check_message(a.file)


if __name__ == "__main__":
    sys.exit(main())

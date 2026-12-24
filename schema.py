"""Canonical provenance-trailer schema — 2026-11-17.v1.

Single source of truth for both enforcement layers:
  provgate.py       (local, uses git interpret-trailers --parse for parity)
  glassbox_sweep.py (remote, anonymous API, pure-Python mirror parser)

tests/test_provgate.py cross-checks the two parsers on fixtures, so the
mirror cannot silently drift from git's own trailer semantics.
"""
import os
import re
import subprocess

SCHEMA_VERSION = "2026-11-17.v1"
CUTOFF_UTC = "2026-11-17T00:00:00Z"

CORE_ROSTER = ("Flux", "Nimbus", "Harley")  # 2/3 quorum core (owner architecture lock 2026-12-13)
AUX_MOBILE = ("Tufai", "Xixi")  # laptop AUX: non-voting, exempt from stale_sitrep/unread gates
ROSTER = r"(Flux|Nimbus|Harley|Tufai|Xixi|AG-CIC-Guru|d3b0m3n|Farrow)"

# (key, value regex) — required exactly once each in the trailer block
REQUIRED = [
    ("Swarm-Card", re.compile(r"^t_[0-9a-f]{8}$")),
    ("Executed-By", re.compile(r"^" + ROSTER + r"\b.*$", re.DOTALL)),
    ("Adjudicated-By", re.compile(r"^(?:" + ROSTER + r"\b.*|pending)$", re.DOTALL)),
    ("Receipt-SHA256", re.compile(r"^[0-9a-f]{64}$")),
]
EXEMPT_KEY = "Provenance-Exempt"
SIZE_SHRINK_ALLOW_KEY = "Size-Shrink-Allow"

# Truncation marker detection (Wave DM-11) — constructed dynamically to avoid self-scan
TRUNCATION_MARKERS = [
    "[" + "trunc" + "ated]",           # literal marker, assembled at runtime
    r"\[\.\.\.+\d+\s+lines?\]",       # regex: [...+N lines]
    r"\.{3}\s*\(" + "tru" + "ncated" + r"\)",  # ellipsis-paren marker pattern
]

# Files eligible for >15% shrink gate (CSO Guard 1)
SHRINK_GATE_EXTS = {".html", ".json", ".md", ".js", ".mjs"}

_TRAILER_LINE = re.compile(r"^([A-Za-z0-9-]+):[ \t]*([^\n]*)$")


def parse_trailer_block(msg):
    """Mirror `git interpret-trailers --parse`: trailers are the FINAL paragraph
    of the message; every line must be a `Key: value` trailer or a whitespace
    continuation of the previous one. Returns list[(key, value)] or []."""
    lines = msg.rstrip("\n").rstrip("\r").split("\n")
    end = len(lines)
    while end > 0 and not lines[end - 1].strip():
        end -= 1
    if end == 0:
        return []
    start = end
    while start > 0 and lines[start - 1].strip():
        start -= 1
    if start == 0:
        # FIX (Tier-2 Bug 1 — squash-merge blank-line): the trailer paragraph
        # starts at line 0, i.e. there is NO subject/body paragraph above it.
        # `git interpret-trailers --parse` yields no trailers for such a message
        # (a subject-only line like "feat: x (#412)" or a trailers-only message
        # is not a valid trailing paragraph), so the mirror must return [] too.
        return []
    out = []
    for ln in lines[start:end]:
        if ln[:1] in (" ", "\t") and out:          # continuation line
            out[-1] = (out[-1][0], out[-1][1] + " " + ln.strip())
            continue
        m = _TRAILER_LINE.match(ln)
        if m:
            out.append((m.group(1), m.group(2).rstrip()))
        else:
            return []                              # non-trailer line => no block
    return out


def check_class(sha, committer_iso, parents, author_name, author_email, cutoff_iso):
    """Skip classes evaluated before schema. Returns status or None (= must conform)."""
    if len([p for p in parents.split() if p]) > 1:
        return "merge_skipped"
    idblob = f"{author_name} {author_email}"
    if "[bot]" in idblob:
        return "bot_skipped"
    # ISO-8601 dates with fixed offsets: normalize to UTC for comparison
    if _to_utc(committer_iso) < _to_utc(cutoff_iso):
        return "legacy_skipped"
    return None


def _to_utc(iso):
    iso = iso.strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$", iso)
    if not m:
        raise ValueError(f"unparseable ISO date: {iso!r}")
    from datetime import datetime, timedelta, timezone
    dt = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    off = m.group(2) or "Z"
    if off == "Z":
        delta = timedelta(0)
    else:
        sign = 1 if off[0] == "+" else -1
        digits = off[1:].replace(":", "")          # "+05:45"/"+0545" -> "0545"
        delta = sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0))
    return dt.replace(tzinfo=timezone.utc) - delta


def check_trailers(pairs):
    """Schema-check a parsed [(key, value)] block.
    Returns (status, reasons): status in {"conformant","exempt","violations"}."""
    keys = [k for k, _ in pairs]
    if EXEMPT_KEY in keys:
        val = dict(pairs)[EXEMPT_KEY].strip()
        if val:
            return "exempt", [f"Provenance-Exempt: {val}"]
        return "violations", ["Provenance-Exempt present but reason is empty"]
    reasons = []
    d = dict(pairs)
    for key, rx in REQUIRED:
        n = keys.count(key)
        if n == 0:
            reasons.append(f"missing {key}")
            continue
        if n > 1:
            reasons.append(f"duplicate {key} (x{n})")
        v = d[key].strip()
        if not rx.match(v):
            reasons.append(f"bad {key}: {v[:40]!r}")
    return ("conformant", []) if not reasons else ("violations", reasons)


def evaluate(sha, subject, committer_iso, parents, author_name, author_email,
             pairs, cutoff_iso=CUTOFF_UTC):
    """Full verdict for one commit. Returns dict."""
    skip = check_class(sha, committer_iso, parents, author_name, author_email, cutoff_iso)
    if skip:
        return {"sha": sha, "subject": subject, "status": skip, "reasons": []}
    status, reasons = check_trailers(pairs)
    return {"sha": sha, "subject": subject, "status": status, "reasons": reasons}


# ---------------- residue blocklist ----------------

# fnmatch patterns against the full lowercased repo-relative path
RESIDUE_GLOBS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*",
    "vault.key", "vault.json.enc", ".hermes-secrets", ".hermes-secrets*",
    "*secret*", "*credential*", "*apikey*", "*api-key*", "*api_key*",
    "*mnemonic*", "*seedphrase*", "*.kdbx", "*.sqlite", "*.sqlite3",
    "state.db", "kanban.db", "*.pyc", "*.pyo", ".ds_store", "thumbs.db", "*.log",
]
# exact single-path-segment matches (artifact dirs)
RESIDUE_SEGMENTS = {
    "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
    "out", "cache", "target", ".next", ".foundry",
}
_RESIDUE_ALLOW = {".env.example", ".env.sample", "build/README.md"}  # full-path exact allows


def _import_fnm():
    from fnmatch import fnmatch
    return fnmatch


def residue_hit(path):
    """Return matched pattern if tracked path is residue, else None. Path-level only."""
    p = path.lower().replace("\\", "/")
    if p in _RESIDUE_ALLOW:
        return None
    fnmatch = _import_fnm()
    segs = p.split("/")
    for pat in RESIDUE_GLOBS:
        if fnmatch(p, pat) or any(fnmatch(s, pat) for s in segs[-1:]):
            return pat
    for s in segs[:-1]:
        if s in RESIDUE_SEGMENTS:
            return f"{s}/"
    return None


# ---------------- Wave DM-11: truncation & shrink gate (CSO Guard 1) ----------------

SHRINK_GATE_EXTS = {".html", ".json", ".md", ".js", ".mjs"}


def _run(args, cwd=None):
    """Subprocess helper (schema.py is standalone; provgate.run lives in the CLI layer)."""
    p = subprocess.run(args, cwd=cwd, capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return p.returncode, (p.stdout or ""), (p.stderr or "")


def run(args, cwd=None):
    """Alias so schema.check_truncation_and_shrink can call run() directly."""
    return _run(args, cwd=cwd)


def _file_at(repo, rev, path):
    """Return file content at rev:path, or None when the path is absent."""
    rc, out, _ = _run(["git", "-C", repo, "show", f"{rev}:{path}"])
    if rc != 0:
        return None
    return out


def _truncation_patterns():
    """Truncation marker regexes, assembled at runtime so no literal marker
    ever appears as a contiguous string in this source (self-scan safe)."""
    return [
        re.compile(r"\[" + "tru" + "ncated" + r"\]"),                 # bracketed literal
        re.compile(r"\[\s*\.\.\.\s*\+\d+\s+lines?\s*\]"),            # [...+N lines]
        re.compile(r"\.{3}\s*\(\s*" + "tru" + "ncated" + r"\s*\)"),  # ellipsis-paren literal
    ]


_TRUNCATION_RES = None


def _truncation_res():
    global _TRUNCATION_RES
    if _TRUNCATION_RES is None:
        _TRUNCATION_RES = _truncation_patterns()
    return _TRUNCATION_RES


def _diff_files(repo, rev_args):
    """Return {rel_path: (old_content_or_None, new_content_or_None)} for a diff.

    rev_args: list of git-diff revision args (e.g. ["A", "B"] or ["--cached"]).
    Uses `git diff --no-color -U0` so added lines are plain text.
    """
    rc, out, _ = run(["git", "-C", repo, "diff", "--no-color", "-U0", *rev_args])
    if rc != 0:
        return {}

    files = {}
    cur_old = cur_new = None
    for ln in out.splitlines():
        if ln.startswith("diff --git "):
            m = re.match(r"^diff --git a/(.*?) b/(.*)$", ln)
            cur_old = cur_new = None
            if m:
                cur_new = m.group(2)
                files.setdefault(cur_new, [None, None])
        elif ln.startswith("--- ") and cur_new in files:
            p = ln[4:].split("\t")[0].strip()
            if p != "/dev/null" and p.startswith("a/"):
                files[cur_new][0] = _file_at(repo, rev_args[0], p[2:]) \
                    if len(rev_args) >= 2 else None
        elif ln.startswith("+++ ") and cur_new in files:
            p = ln[4:].split("\t")[0].strip()
            if p != "/dev/null" and p.startswith("b/"):
                rev = rev_args[-1] if len(rev_args) >= 2 else None
                files[cur_new][1] = _file_at(repo, rev, p[2:]) if rev else ""

    # For --cached: old side comes from HEAD, new side from the index.
    if "--cached" in rev_args:
        for path, (old, new) in list(files.items()):
            files[path][0] = _file_at(repo, "HEAD", path)
            rc2, idx_out, _ = run(["git", "-C", repo, "show", f":{path}"])
            files[path][1] = idx_out if rc2 == 0 else ""

    return {p: (o, n) for p, (o, n) in files.items()}


def _added_lines(repo, rev_args):
    """Yield (rel_path, added_line_text) for every '+' line (excluding '+++')."""
    rc, out, _ = run(["git", "-C", repo, "diff", "--no-color", "-U0", *rev_args])
    if rc != 0:
        return
    cur = None
    for ln in out.splitlines():
        if ln.startswith("+++ "):
            p = ln[4:].split("\t")[0].strip()
            cur = p[2:] if p.startswith("b/") else None
        elif ln.startswith("+") and not ln.startswith("+++") and cur:
            yield cur, ln[1:]


def check_truncation_and_shrink(repo, commit_sha_or_none, pairs, is_precommit=False):
    """CSO Guard 1 (Wave DM-11): anti-truncation + >15% shrink gate.

    Returns a list of violation dicts (empty == clean):
      - truncation_marker: any ADDED line matching a truncation marker regex.
        NEVER exemptible (Provenance-Exempt does not suppress it).
      - unexpected_byte_collapse_gt_15pct: modified file in SHRINK_GATE_EXTS with
        old_len >= 1024 and new_len * 100 < old_len * 85, unless a
        `Size-Shrink-Allow: <rel_path> (<reason>)` trailer permits it. In cmd_lint
        the trailer is honored ONLY when Executed-By != Adjudicated-By and
        Adjudicated-By != "pending".

    commit_sha_or_none: commit to scan (lint mode) or None.
    pairs: parsed trailers of that commit/message.
    is_precommit: True -> scan the staged index diff instead (check-message mode).
    """
    violations = []
    trunc_res = _truncation_res()

    if is_precommit:
        rev_args = ["--cached"]
    elif commit_sha_or_none:
        rc, parent_sha, _ = run(["git", "-C", repo, "rev-parse",
                                 f"{commit_sha_or_none}^1"])
        if rc != 0:
            # Root commit: no parent; diff against empty tree.
            rev_args = ["4b825dc642cb6eb9a060e54bf8d69288fbee4904", commit_sha_or_none]
        else:
            rev_args = [parent_sha.strip(), commit_sha_or_none]
    else:
        return violations

    # --- Gate 1: truncation markers on added lines (non-exemptible) ---
    seen_trunc = set()
    for path, text in _added_lines(repo, rev_args):
        if path in seen_trunc:
            continue
        for rx in trunc_res:
            if rx.search(text):
                seen_trunc.add(path)
                violations.append({
                    "type": "truncation_marker",
                    "path": path,
                    "detail": f"added line matches {rx.pattern}",
                    "exemptible": False,
                })
                break

    # --- Gate 2: >15% byte collapse on gated extensions ---
    for path, (old, new) in _diff_files(repo, rev_args).items():
        ext = os.path.splitext(path)[1].lower()
        if ext not in SHRINK_GATE_EXTS or old is None or new is None:
            continue
        old_len = len(old.encode("utf-8"))
        new_len = len(new.encode("utf-8"))
        if old_len < 1024:
            continue
        if new_len * 100 >= old_len * 85:
            continue  # shrink <= 15% (or growth) -> fine
        allowed = False
        if is_precommit:
            # pre-commit hook has no adjudication context; trailer alone suffices
            allowed = _shrink_allowed_by_trailer(pairs, path)
        else:
            d = dict(pairs)
            executed = (d.get("Executed-By") or "").strip()
            adjudicated = (d.get("Adjudicated-By") or "").strip()
            if executed and adjudicated and executed != adjudicated \
                    and adjudicated.lower() != "pending":
                allowed = _shrink_allowed_by_trailer(pairs, path)
        if not allowed:
            violations.append({
                "type": "unexpected_byte_collapse_gt_15pct",
                "path": path,
                "detail": f"{old_len} -> {new_len} bytes ({(1 - new_len / old_len) * 100:.1f}% shrink)",
                "exemptible": True,
            })

    return violations


def _shrink_allowed_by_trailer(pairs, rel_path):
    """Check if a Size-Shrink-Allow trailer permits this path.

    Honors the trailer ONLY when Executed-By != Adjudicated-By and
    Adjudicated-By is not 'pending'. Returns True if allowed, False otherwise.
    """
    d = dict(pairs)
    executed = (d.get("Executed-By") or "").strip()
    adjudicated = (d.get("Adjudicated-By") or "").strip()

    # Gate: only honor when Executed-By != Adjudicated-By AND Adjudicated-By != "pending"
    if not executed or not adjudicated:
        return False
    if executed == adjudicated:
        return False
    if adjudicated.lower() == "pending":
        return False

    # Parse Size-Shrink-Allow trailers (can be multiple)
    allowed_paths = []
    for k, v in pairs:
        if k == SIZE_SHRINK_ALLOW_KEY:
            # Format: <rel_path> (<reason>)
            m = re.match(r"^([^\s]+)\s*\(", v.strip())
            if m:
                allowed_paths.append(m.group(1))

    # Normalize path for comparison (forward slashes, case-insensitive)
    norm_path = rel_path.replace("\\", "/").lower()
    return any(ap.lower() == norm_path for ap in allowed_paths)


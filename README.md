# provenance-gate

Machine-checked governance for a public engineering record. Every commit carries structured provenance trailers; an anonymous nightly sweep verifies the public repos conform — no credentials, no exceptions, no rewriting.

## How it works

Two layers:

1. **Local lint** (`provgate.py`) — validates trailer schema (`git interpret-trailers`) and scans tracked files for committed residue (secrets, scratch dumps, machine-local paths). Ships as a `commit-msg` hook template so faults die at authoring time.
2. **Public sweep** (`glassbox_sweep.py`) — a cron that reads each target repo **from the public GitHub API only**, exactly as any visitor would. Empty stdout = clean night. Any output is a finding worth waking for. Baseline violations found at `--init` are recorded and forever visible in `--digest`, but only *new* faults alert. Wall faults — a public repo going anonymously unreadable — always alert: that's the glass box fogging over.

## Layout

| File | Role |
|---|---|
| `TRAILER_SCHEMA.md` | The spec: required trailers, skip/exempt rules, residue blocklist |
| `schema.py` | Canonical schema implementation (shared by both layers) |
| `provgate.py` | Local lint — trailer check + residue gate; `commit-msg` hook mode |
| `glassbox_sweep.py` | Nightly anonymous sweep — public-API-only conformance watchdog |
| `targets.json` | Repo list + cutoff dates |
| `hooks/commit-msg` | Pre-commit enforcement template |
| `tests/` | Deterministic tests, incl. parser-parity against real `git interpret-trailers` |

## Use

```sh
python provgate.py lint ~/repo                      # last 50 commits + residue
python provgate.py lint ~/repo --range origin/main..HEAD
python provgate.py check-message -F .git/COMMIT_EDITMSG
cp hooks/commit-msg ~/repo/.git/hooks/commit-msg    # enforce at authoring time
python glassbox_sweep.py --init                     # full baseline, seed state
python glassbox_sweep.py --digest                   # human-readable report
```

## Dogfooding

Every post-bootstrap commit in this repo carries the four trailers, and this repo sweeps itself nightly. Fix-forward is absolute: a bad commit is answered by a better one, never an amend.

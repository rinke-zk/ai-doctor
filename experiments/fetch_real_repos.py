#!/usr/bin/env python3
"""Fetch the 26 public whole-repo audit targets into
experiments/samples/real-repos/ for real_corpus_proxy / whole_repo_sample.
Third-party repos are not vendored (volume and mixed/absent licences);
this fetches them from GitHub at the pinned revisions.

Pinned by default: if results/real_repos_lock.json exists, each repo is
fetched at its locked head_sha and checked out detached, so counts match
the frozen audit instead of drifting with upstream HEAD. A repo whose
lock entry is missing or has head_sha null/"unknown" is cloned at
upstream HEAD and reported UNPINNED (never silently treated as frozen).
An existing clone at the wrong revision is fetched and moved to the
locked sha; a dirty existing clone is left alone and reported as a
failure rather than overwritten.

--minimal fetches only what the two real-repo benches read: the four
whole_repo_sample targets in full, the other 22 as blobless sparse
checkouts containing only the real_corpus_proxy candidate files
(AGENTS.md / SKILL.md / CLAUDE.md / *.mdc / .mcp.json / mcp.json at any
depth). Candidate enumeration over a minimal tree is identical to the
full clone, so bench counts are unchanged, at a fraction of the
download. run_checker_benchmarks.py runs this automatically when the
samples are missing (opt out: --no-auto-fetch there). A later plain
(full) run upgrades sparse trees to full checkouts in place.

Overrides (for testing): AI_DOCTOR_REAL_REPOS_DEST, AI_DOCTOR_REAL_REPOS_LOCK.
"""
import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

REPOS = [
    "agentsmd/agents.md", "Blazity/next-enterprise", "cloudflare/agents",
    "DietrichGebert/ponytail", "wshobson/agents", "anthropics/skills",
    "obra/superpowers", "PatrickJS/awesome-cursorrules",
    "sanjeed5/awesome-cursor-rules-mdc", "flyeric0212/cursor-rules",
    "modelcontextprotocol/servers", "ChromeDevTools/chrome-devtools-mcp",
    "upstash/context7", "browser-use/browser-use", "mem0ai/mem0",
    "google-gemini/gemini-cli", "ciembor/agent-rules-books",
    "dustinlyons/nixos-config", "hoangnb24/repository-harness",
    "Graphify-Labs/graphify", "D4Vinci/Scrapling",
    "openai/openai-agents-python", "pydantic/pydantic-ai",
    "huggingface/smolagents", "langchain-ai/langgraph",
    "anthropics/claude-quickstarts",
]
# whole_repo_sample audits these four trees in full; every other target
# only contributes real_corpus_proxy candidate files.
FULL_REPOS = {"anthropics/skills", "wshobson/agents",
              "modelcontextprotocol/servers", "obra/superpowers"}
CANDIDATE_PATTERNS = ["**/AGENTS.md", "**/SKILL.md", "**/CLAUDE.md",
                      "**/*.mdc", "**/.mcp.json", "**/mcp.json"]
HERE = os.path.dirname(os.path.abspath(__file__))
DEST = os.environ.get("AI_DOCTOR_REAL_REPOS_DEST",
                      os.path.join(HERE, "samples", "real-repos"))
LOCK_PATH = os.environ.get(
    "AI_DOCTOR_REAL_REPOS_LOCK",
    os.path.join(os.path.dirname(HERE), "results", "real_repos_lock.json"))


def load_lock():
    if not os.path.exists(LOCK_PATH):
        print(f"WARNING: no lock file at {LOCK_PATH}; cloning upstream HEAD "
              "(UNPINNED, counts will drift from the frozen audit)",
              file=sys.stderr)
        return {}
    with open(LOCK_PATH) as f:
        data = json.load(f)
    return {r["repo"]: r for r in data.get("repos", [])}


def git(path, *args):
    return subprocess.run(["git", "-C", path, *args],
                          capture_output=True, text=True, check=False)


def head_sha(path):
    proc = git(path, "rev-parse", "HEAD")
    return proc.stdout.strip() if proc.returncode == 0 else None


def is_sparse(path):
    proc = git(path, "config", "--get", "core.sparseCheckout")
    return proc.stdout.strip().lower() == "true"


def checkout_locked(path, url, sha, sparse=False):
    """Fetch exactly sha (shallow) into path and check it out detached.

    sparse=True: blobless partial clone + sparse checkout of only the
    candidate-file patterns. Falls back to a full shallow fetch when
    the server refuses partial-clone filters or fetch-by-sha."""
    if not os.path.isdir(os.path.join(path, ".git")):
        os.makedirs(path, exist_ok=True)
        if git(path, "init", "-q").returncode != 0:
            return False
        git(path, "remote", "add", "origin", url)
    if sparse:
        git(path, "sparse-checkout", "set", "--no-cone",
            *CANDIDATE_PATTERNS)
        if git(path, "fetch", "--depth", "1", "--filter=blob:none",
               "origin", sha).returncode != 0:
            # Partial clone refused: drop sparse and fetch in full.
            git(path, "sparse-checkout", "disable")
            sparse = False
    if not sparse:
        if is_sparse(path):
            # Upgrading a minimal tree to a full checkout.
            git(path, "sparse-checkout", "disable")
        if git(path, "fetch", "--depth", "1", "origin", sha).returncode != 0:
            # Some servers refuse fetch-by-sha; fall back to a full fetch.
            if git(path, "fetch", "origin").returncode != 0:
                return False
    if git(path, "checkout", "-q", "--detach", sha).returncode != 0:
        return False
    return head_sha(path) == sha


def fetch_one(repo, lock, minimal):
    """Returns (repo, ok, message)."""
    name = repo.replace("/", "_")
    path = os.path.join(DEST, name)
    entry = lock.get(repo) or {}
    sha = entry.get("head_sha")
    if sha in (None, "", "unknown"):
        sha = None
    url = entry.get("url") or f"https://github.com/{repo}.git"
    sparse = minimal and repo not in FULL_REPOS
    exists = os.path.isdir(os.path.join(path, ".git"))
    if exists and sha and head_sha(path) == sha:
        if sparse or not is_sparse(path):
            return repo, True, f"skip (at locked sha) {name}"
        # Full fetch requested over a minimal sparse tree: upgrade.
        dirty = git(path, "status", "--porcelain").stdout.strip()
        if dirty:
            return repo, False, f"dirty sparse clone left alone: {name}"
        ok = checkout_locked(path, url, sha, sparse=False)
        return repo, ok, f"upgrade sparse to full {name}"
    if exists and sha:
        dirty = git(path, "status", "--porcelain").stdout.strip()
        if dirty:
            return repo, False, f"dirty clone not at locked sha, left alone: {name}"
        ok = checkout_locked(path, url, sha, sparse=sparse)
        return repo, ok, f"checkout locked sha {repo} {sha[:12]}"
    if exists:
        return repo, True, f"skip (UNPINNED, no locked sha) {name}"
    if os.path.isdir(path) and os.listdir(path):
        return repo, False, f"incomplete (no .git, not empty): {name}"
    if sha:
        ok = checkout_locked(path, url, sha, sparse=sparse)
        kind = "sparse candidate files" if sparse else "full tree"
        return repo, ok, f"fetch {repo} at locked sha {sha[:12]} ({kind})"
    proc = subprocess.run(["git", "clone", "--depth", "1", url, path],
                          capture_output=True, text=True, check=False)
    ok = proc.returncode == 0 and os.path.isdir(os.path.join(path, ".git"))
    return repo, ok, f"clone UNPINNED (no locked sha) {repo}"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--minimal", action="store_true",
                    help="fetch only what the real-repo benches read "
                         "(4 full trees + 22 sparse candidate-file trees)")
    ap.add_argument("--jobs", type=int, default=8,
                    help="parallel fetches (default 8)")
    args = ap.parse_args(argv)
    lock = load_lock()
    os.makedirs(DEST, exist_ok=True)
    failures = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        for repo, ok, message in pool.map(
                lambda r: fetch_one(r, lock, args.minimal), REPOS):
            print(message, flush=True)
            if not ok:
                failures.append(repo)
    if failures:
        print(f"FAILED {len(failures)}/{len(REPOS)}: {failures}",
              file=sys.stderr)
        return 1
    print("done:", DEST)
    return 0


if __name__ == "__main__":
    sys.exit(main())

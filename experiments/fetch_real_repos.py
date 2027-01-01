#!/usr/bin/env python3
"""Fetch the 26 public whole-repo audit targets into
experiments/samples/real-repos/ for real_corpus_proxy / whole_repo_sample.
Third-party repos are not vendored; this fetches them from GitHub.

Pinned by default: if results/real_repos_lock.json exists, each repo is
fetched at its locked head_sha and checked out detached, so counts match
the frozen audit instead of drifting with upstream HEAD. A repo whose
lock entry is missing or has head_sha null/"unknown" is cloned at
upstream HEAD and reported UNPINNED (never silently treated as frozen).
An existing clone at the wrong revision is fetched and moved to the
locked sha; a dirty existing clone is left alone and reported as a
failure rather than overwritten.

Overrides (for testing): AI_DOCTOR_REAL_REPOS_DEST, AI_DOCTOR_REAL_REPOS_LOCK.
"""
import json
import os
import subprocess
import sys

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


def checkout_locked(path, url, sha):
    """Fetch exactly sha (shallow) into path and check it out detached."""
    if not os.path.isdir(os.path.join(path, ".git")):
        os.makedirs(path, exist_ok=True)
        if git(path, "init", "-q").returncode != 0:
            return False
        git(path, "remote", "add", "origin", url)
    if git(path, "fetch", "--depth", "1", "origin", sha).returncode != 0:
        # Some servers refuse fetch-by-sha; fall back to a full fetch.
        if git(path, "fetch", "origin").returncode != 0:
            return False
    if git(path, "checkout", "-q", "--detach", sha).returncode != 0:
        return False
    return head_sha(path) == sha


if __name__ == "__main__":
    lock = load_lock()
    os.makedirs(DEST, exist_ok=True)
    failures = []
    for repo in REPOS:
        name = repo.replace("/", "_")
        path = os.path.join(DEST, name)
        entry = lock.get(repo) or {}
        sha = entry.get("head_sha")
        if sha in (None, "", "unknown"):
            sha = None
        url = entry.get("url") or f"https://github.com/{repo}.git"
        exists = os.path.isdir(os.path.join(path, ".git"))
        if exists and sha and head_sha(path) == sha:
            print("skip (at locked sha)", name); continue
        if exists and sha:
            dirty = git(path, "status", "--porcelain").stdout.strip()
            if dirty:
                print(f"dirty clone not at locked sha, left alone: {name}",
                      file=sys.stderr)
                failures.append(repo)
                continue
            print("checkout locked sha", repo, sha[:12], flush=True)
            if not checkout_locked(path, url, sha):
                failures.append(repo)
            continue
        if exists:
            print("skip (UNPINNED, no locked sha)", name); continue
        if os.path.isdir(path) and os.listdir(path):
            print("incomplete (no .git, not empty):", name, file=sys.stderr)
            failures.append(repo)
            continue
        if sha:
            print("fetch", repo, "at locked sha", sha[:12], flush=True)
            if not checkout_locked(path, url, sha):
                failures.append(repo)
        else:
            print("clone UNPINNED (no locked sha)", repo, flush=True)
            proc = subprocess.run(["git", "clone", "--depth", "1", url, path],
                                  check=False)
            if proc.returncode != 0 or not os.path.isdir(
                    os.path.join(path, ".git")):
                failures.append(repo)
    if failures:
        print(f"FAILED {len(failures)}/{len(REPOS)}: {failures}",
              file=sys.stderr)
        sys.exit(1)
    print("done:", DEST)

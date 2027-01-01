#!/usr/bin/env python3
"""Clone the 26 public whole-repo audit targets (shallow) into
experiments/samples/real-repos/ for real_corpus_proxy / whole_repo_sample.
Third-party repos are not vendored; this fetches them from GitHub.
Note: upstream HEAD moves, so counts drift from the frozen audit."""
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
DEST = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "samples", "real-repos")

if __name__ == "__main__":
    os.makedirs(DEST, exist_ok=True)
    for repo in REPOS:
        name = repo.replace("/", "_")
        path = os.path.join(DEST, name)
        if os.path.isdir(path):
            print("skip", name); continue
        print("clone", repo, flush=True)
        subprocess.run(["git", "clone", "--depth", "1",
                        f"https://github.com/{repo}.git", path],
                       check=False)
    print("done:", DEST)

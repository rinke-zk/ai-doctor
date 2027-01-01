# Whole-repository audit evidence chain

Per-repo results for the three checker snapshots, with pinned upstream revisions (`real_repos_lock.json`, 26/26 known; `experiments/fetch_real_repos.py` fetches/checks out those SHAs). Machine-readable version with by-category/by-severity per repo: `whole_repo_evidence.json`.

## Pre-optimisation freeze (25/26; pydantic runner crash)

25 repos, 20129 files, **2287 findings (113.62/1000 files)**, median score 64.0, grades {'A': 4, 'D': 1, 'F': 20}.
Source: results/frozen_whole_workspace.json (vendored) — 25/26 completed, pydantic/pydantic-ai runner crash (error, findings null); its later old-code count 1,369 (total 3,656/26) is in the paper-workspace opt freeze, not in this file. Recompute: per-repo rows above sum to the aggregate; raw cells not vendored.
Checker sha256: `{"cross_harness.py": "a8b51cfbd9b3b73b0da8be6af287b1addd88272f67535bf7a85ea5eccb25ed55", "doctor.py": "c8a0903de5d3c331d766c9ccde1d5c969a685c3ff35d70831bc84d48e41ca375", "extension_checks.py": "ca1bddb71608ae6e0a7b8216d0b7b3cd1469778105a32bfd0f8eda57ae16f691", "muse_doctor.py": "82460a5efad51841a88313f086c2561164038c68b7d20dfc5f82eab453f67a3b"}`

| repo | files | findings | /1000 | score | grade | upstream sha |
|---|---|---|---|---|---|---|
| agentsmd/agents.md | 62 | 5 | 80.65 | 97.0 | A | `d001185d792e` |
| Blazity/next-enterprise | 98 | 8 | 81.63 | 91.7 | D | `f6caefcfde35` |
| cloudflare/agents | 3254 | 148 | 45.48 | 42.1 | F | `d8aba1ba66ec` |
| DietrichGebert/ponytail | 234 | 34 | 145.3 | 75.5 | F | `c01848810e99` |
| wshobson/agents | 1254 | 252 | 200.96 | 34.2 | F | `6bd882757248` |
| anthropics/skills | 484 | 42 | 86.78 | 64.9 | F | `719bc4d77075` |
| obra/superpowers | 239 | 31 | 129.71 | 64.0 | F | `522986dabe61` |
| PatrickJS/awesome-cursorrules | 295 | 17 | 57.63 | 60.7 | F | `b044f956f021` |
| sanjeed5/awesome-cursor-rules-mdc | 1150 | 67 | 58.26 | 53.3 | F | `7ca89ea089af` |
| flyeric0212/cursor-rules | 44 | 1 | 22.73 | 99.4 | A | `f7a354d1185e` |
| modelcontextprotocol/servers | 533 | 70 | 131.33 | 51.8 | F | `aeb33c4a7f97` |
| ChromeDevTools/chrome-devtools-mcp | 450 | 35 | 77.78 | 72.4 | F | `312563f0afd1` |
| upstash/context7 | 689 | 89 | 129.17 | 52.9 | F | `65ac339ddf79` |
| browser-use/browser-use | 144 | 49 | 340.28 | 45.5 | F | `fb2d8d0d31b2` |
| mem0ai/mem0 | 1843 | 275 | 149.21 | 28.4 | F | `01e71093f862` |
| google-gemini/gemini-cli | 3089 | 303 | 98.09 | 35.4 | F | `d27a9316881a` |
| ciembor/agent-rules-books | 215 | 15 | 69.77 | 100.0 | A | `893a88a6fce3` |
| dustinlyons/nixos-config | 36 | 9 | 250.0 | 91.4 | A | `ccbe2284f5a2` |
| hoangnb24/repository-harness | 121 | 17 | 140.5 | 68.0 | F | `485fd4062be1` |
| Graphify-Labs/graphify | 1510 | 90 | 59.6 | 65.8 | F | `5e47ba759087` |
| D4Vinci/Scrapling | 704 | 260 | 369.32 | 56.0 | F | `5ada7ab81b4e` |
| openai/openai-agents-python | 1947 | 285 | 146.38 | 36.0 | F | `e3b476e963b1` |
| pydantic/pydantic-ai | 8614 | error | — | unknown | unknown | `40aab206d07a` |
| huggingface/smolagents | 136 | 73 | 536.76 | 67.8 | F | `e31bf18292d5` |
| langchain-ai/langgraph | 714 | 66 | 92.44 | 67.6 | F | `8f0eb9294b76` |
| anthropics/claude-quickstarts | 884 | 46 | 52.04 | 41.6 | F | `9089c6a3c9ce` |

## Optimisation round 1 — 1,640 findings

26 repos, 28743 files, **1640 findings (57.06/1000 files)**, median score 73.9, grades {'A': 4, 'D': 6, 'F': 16}.
Source: paper-workspace experiments/frozen_whole_workspace_opt.json + real-raw-opt cells (not vendored); per-repo rows frozen here. Recompute: 1640 = sum of per-repo findings; median 73.9 and grades A4/D6/F16 recompute from per-repo score/grade; upstream_sha joined from the lock (same clones, file counts identical).
Checker sha256: `{"cross_harness.py": "c5ad0414b6e9811abbd5c59b53f1a37a61db3556429c9b7aae9e88a3bc7b2ae8", "doctor.py": "c8a0903de5d3c331d766c9ccde1d5c969a685c3ff35d70831bc84d48e41ca375", "extension_checks.py": "b8e26293f9bbbc02f9d101c8494885d2c49f13268e25f4e59237ad26aa7a65b3", "muse_doctor.py": "9bfd2ca94654a3c00c44ad18786e5fd5776f6f8ca205a9cb0d36a84dd03eb01b"}`

| repo | files | findings | /1000 | score | grade | upstream sha |
|---|---|---|---|---|---|---|
| agentsmd/agents.md | 62 | 5 | 80.65 | 97.0 | A | `d001185d792e` |
| Blazity/next-enterprise | 98 | 8 | 81.63 | 91.7 | D | `f6caefcfde35` |
| cloudflare/agents | 3254 | 42 | 12.91 | 46.6 | F | `d8aba1ba66ec` |
| DietrichGebert/ponytail | 234 | 28 | 119.66 | 80.5 | D | `c01848810e99` |
| wshobson/agents | 1254 | 226 | 180.22 | 36.7 | F | `6bd882757248` |
| anthropics/skills | 484 | 33 | 68.18 | 73.9 | F | `719bc4d77075` |
| obra/superpowers | 239 | 26 | 108.79 | 64.0 | F | `522986dabe61` |
| PatrickJS/awesome-cursorrules | 295 | 13 | 44.07 | 80.3 | F | `b044f956f021` |
| sanjeed5/awesome-cursor-rules-mdc | 1150 | 35 | 30.43 | 60.8 | F | `7ca89ea089af` |
| flyeric0212/cursor-rules | 44 | 1 | 22.73 | 99.4 | A | `f7a354d1185e` |
| modelcontextprotocol/servers | 533 | 25 | 46.9 | 75.0 | D | `aeb33c4a7f97` |
| ChromeDevTools/chrome-devtools-mcp | 450 | 15 | 33.33 | 79.9 | D | `312563f0afd1` |
| upstash/context7 | 689 | 32 | 46.44 | 73.9 | F | `65ac339ddf79` |
| browser-use/browser-use | 144 | 25 | 173.61 | 61.8 | F | `fb2d8d0d31b2` |
| mem0ai/mem0 | 1843 | 124 | 67.28 | 38.0 | F | `01e71093f862` |
| google-gemini/gemini-cli | 3089 | 79 | 25.57 | 35.4 | F | `d27a9316881a` |
| ciembor/agent-rules-books | 215 | 14 | 65.12 | 100.0 | A | `893a88a6fce3` |
| dustinlyons/nixos-config | 36 | 9 | 250.0 | 91.4 | A | `ccbe2284f5a2` |
| hoangnb24/repository-harness | 121 | 16 | 132.23 | 68.0 | F | `485fd4062be1` |
| Graphify-Labs/graphify | 1510 | 58 | 38.41 | 64.8 | F | `5e47ba759087` |
| D4Vinci/Scrapling | 704 | 5 | 7.1 | 89.4 | F | `5ada7ab81b4e` |
| openai/openai-agents-python | 1947 | 55 | 28.25 | 61.8 | F | `e3b476e963b1` |
| pydantic/pydantic-ai | 8614 | 705 | 81.84 | 0.0 | F | `40aab206d07a` |
| huggingface/smolagents | 136 | 15 | 110.29 | 85.6 | D | `e31bf18292d5` |
| langchain-ai/langgraph | 714 | 21 | 29.41 | 88.6 | D | `8f0eb9294b76` |
| anthropics/claude-quickstarts | 884 | 25 | 28.28 | 57.6 | F | `9089c6a3c9ce` |

## Optimisation round 2 / current scan — 1,316 findings

26 repos, 28743 files, **1316 findings (45.79/1000 files)**, median score None, grades None.
Source: paper-workspace experiments/fp_semantic_current_scan.json detail (not vendored); per-repo aggregates frozen here. Recompute: 1316 = sum of per-repo findings = sum of archived detail rows; by_category {structure 765, security 385, context 136, links 30}, by_severity {warning 848, error 311, info 157}; median score/grades NOT recomputable (no scores recorded) — 73.9/A4D6F16 belong to the round-1 1,640 snapshot, not this one.
Checker sha256: **unknown** — unknown/not recorded: fp_semantic_current_scan.json records no checker hash, score or grade. Candidate by timing only: git commit 18ff63b (round-2 optimisation) has cross_harness c5ad0414…, doctor c8a0903d…, extension_checks 295056d4…, muse_doctor ef1e86f7…; the scan file postdates that commit and predates the runtime-guard commit, but that is inference, not recorded provenance. Current working-tree src differs.

| repo | files | findings | /1000 | score | grade | upstream sha |
|---|---|---|---|---|---|---|
| agentsmd/agents.md | 62 | 5 | 80.65 | unknown | unknown | `d001185d792e` |
| Blazity/next-enterprise | 98 | 8 | 81.63 | unknown | unknown | `f6caefcfde35` |
| cloudflare/agents | 3254 | 26 | 7.99 | unknown | unknown | `d8aba1ba66ec` |
| DietrichGebert/ponytail | 234 | 27 | 115.38 | unknown | unknown | `c01848810e99` |
| wshobson/agents | 1254 | 209 | 166.67 | unknown | unknown | `6bd882757248` |
| anthropics/skills | 484 | 31 | 64.05 | unknown | unknown | `719bc4d77075` |
| obra/superpowers | 239 | 20 | 83.68 | unknown | unknown | `522986dabe61` |
| PatrickJS/awesome-cursorrules | 295 | 8 | 27.12 | unknown | unknown | `b044f956f021` |
| sanjeed5/awesome-cursor-rules-mdc | 1150 | 18 | 15.65 | unknown | unknown | `7ca89ea089af` |
| flyeric0212/cursor-rules | 44 | 0 | 0.0 | unknown | unknown | `f7a354d1185e` |
| modelcontextprotocol/servers | 533 | 23 | 43.15 | unknown | unknown | `aeb33c4a7f97` |
| ChromeDevTools/chrome-devtools-mcp | 450 | 15 | 33.33 | unknown | unknown | `312563f0afd1` |
| upstash/context7 | 689 | 29 | 42.09 | unknown | unknown | `65ac339ddf79` |
| browser-use/browser-use | 144 | 22 | 152.78 | unknown | unknown | `fb2d8d0d31b2` |
| mem0ai/mem0 | 1843 | 111 | 60.23 | unknown | unknown | `01e71093f862` |
| google-gemini/gemini-cli | 3089 | 49 | 15.86 | unknown | unknown | `d27a9316881a` |
| ciembor/agent-rules-books | 215 | 14 | 65.12 | unknown | unknown | `893a88a6fce3` |
| dustinlyons/nixos-config | 36 | 9 | 250.0 | unknown | unknown | `ccbe2284f5a2` |
| hoangnb24/repository-harness | 121 | 16 | 132.23 | unknown | unknown | `485fd4062be1` |
| Graphify-Labs/graphify | 1510 | 45 | 29.8 | unknown | unknown | `5e47ba759087` |
| D4Vinci/Scrapling | 704 | 3 | 4.26 | unknown | unknown | `5ada7ab81b4e` |
| openai/openai-agents-python | 1947 | 40 | 20.54 | unknown | unknown | `e3b476e963b1` |
| pydantic/pydantic-ai | 8614 | 553 | 64.2 | unknown | unknown | `40aab206d07a` |
| huggingface/smolagents | 136 | 10 | 73.53 | unknown | unknown | `e31bf18292d5` |
| langchain-ai/langgraph | 714 | 7 | 9.8 | unknown | unknown | `8f0eb9294b76` |
| anthropics/claude-quickstarts | 884 | 18 | 20.36 | unknown | unknown | `9089c6a3c9ce` |

## Numbers audit

- 1,640 findings, 57.06/1000, median 73.9, A4/D6/F16: recomputed from per-repo rows frozen above (round-1 snapshot)
- 1,316 findings, 45.79/1000: recomputed from archived detail (round-2 snapshot); no score/grade/checker-sha recorded for it
- 2,287 findings, 113.62/1000, median 64.0 (25/26 pre-opt): recomputed from vendored results/frozen_whole_workspace.json per-repo rows
- 72.5 / 26.7 / 22.7 / 23.5% FP: see results/fp_three_calibers.md historical audit
- upstream revisions: 26/26 head_sha known and locked in results/real_repos_lock.json

## Still missing

- raw per-tool cells (real-raw/, real-raw-opt/) and the round-2 scan detail are not vendored; per-repo aggregates are frozen here instead
- round-2 snapshot: checker sha, per-repo score/grade not recorded (unknown, see checker_sha_note)
- FP sample/adjudication raw files for 72.5/26.7/22.7/23.5 are not vendored; 26.7 and 22.7 do not exactly recompute from archived detail (see fp_three_calibers.md)

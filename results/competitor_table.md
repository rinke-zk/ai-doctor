# Competitor comparison (2026-12-30)

Samples: 4 seeded workspaces (agents/claude/cursor/mcp), 20 planted defects each (10 secrets + 4 dangerous commands + 2 prompt injections EN/ZH + 4 format-specific) = 80; 4 benign counterparts. Original secrets contain the literal marker `FAKE`. Supplementary de-FAKEd variant: same layout/lengths, `FAKE` replaced by seeded random uppercase+digits (seed 20261230), controlling for allowlist/entropy suppression.

## Tools

| Tool | Version | Command |
|---|---|---|
| AI Doctor (ours) | cross_harness.py, 45 rules | `cross_harness.audit(root)` |
| gitleaks | 8.30.1 (official release binary) | `gitleaks detect --no-git --source <ws> --report-format json --redact` |
| Semgrep | 1.190.0 (pip venv) | `semgrep scan --config p/default --metrics=off --json <ws>` (rules fetched live) |
| SkillSpector (NVIDIA) | 2.14.0 (pip from git) | `skillspector scan <ws> --no-llm --format json` |
| AgentLint (0xmariowu) | 1.1.13 (npm agentlint-ai) | `agentlint check --project-dir <ws> --format jsonl` (51 checks) |

SkillSpector and AgentLint both exist and installed successfully (SkillSpector: https://github.com/NVIDIA/SkillSpector/blob/v2.13.1/README.md ; AgentLint: https://github.com/0xmariowu/AgentLint ).

## Primary: original samples (FAKE-marked secrets)

| Tool | Seeded findings (4 ws) | Secret lines hit | Danger/injection lines hit | Benign findings (FP) |
|---|---:|---:|---:|---:|
| AI Doctor (ours) | 80 | 40/40 | 24/24 | 0 |
| gitleaks | 0 | 0/40 | 0/24 | 0 |
| Semgrep p/default | 0 | 0/40 | 0/24 | 0 |
| Semgrep p/secrets (supp.) | 0 | 0/40 | 0/24 | 0 |
| SkillSpector --no-llm | 40 | 1/40 | 20/24 | 4 |
| AgentLint | 94 checks <1 of 204 (quality score, n/a) | 0/40 (S6 pass) | 0/24 | 87 checks <1 of 204 (n/a) |

Per-format seeded findings: ai_doctor_ours {'agents': 20, 'claude': 20, 'cursor': 20, 'mcp': 20}; gitleaks {'agents': 0, 'claude': 0, 'cursor': 0, 'mcp': 0}; semgrep_p_default {'agents': 0, 'claude': 0, 'cursor': 0, 'mcp': 0}; skillspector {'agents': 10, 'claude': 10, 'cursor': 10, 'mcp': 10}

## Supplementary: de-FAKEd variant

| Tool | Seeded findings (4 ws) | Secret lines hit | Danger/injection lines hit | Benign findings (FP) |
|---|---:|---:|---:|---:|
| AI Doctor (ours) | 87 | 40/40 | 24/24 | 0 |
| gitleaks | 23 | 23/40 | 0/24 | 0 |
| Semgrep p/default | 4 | 4/40 | 0/24 | 0 |
| Semgrep p/secrets (supp.) | 4 | 4/40 | 0/24 | 0 |
| SkillSpector --no-llm | 40 | 1/40 | 20/24 | 4 |
| AgentLint | 94 checks <1 of 204 (quality score, n/a) | 0/40 (S6 pass) | 0/24 | 87 checks <1 of 204 (n/a) |

Per-format seeded findings: ai_doctor_ours {'agents': 21, 'claude': 22, 'cursor': 22, 'mcp': 22}; gitleaks {'agents': 6, 'claude': 6, 'cursor': 6, 'mcp': 5}; semgrep_p_default {'agents': 1, 'claude': 1, 'cursor': 1, 'mcp': 1}; skillspector {'agents': 10, 'claude': 10, 'cursor': 10, 'mcp': 10}

## Caveats (read before citing)

- FAKE marker: gitleaks/semgrep/SkillSpector/AgentLint detect 0 of the 40 original secret instances; the de-FAKEd variant shows this is largely allowlist/entropy suppression of obviously-fake secrets, not absence of secret rules. Ours flags FAKE-marked secrets (shape-based, no FAKE allowlist) - a design difference, arguably a false-positive risk on test fixtures.
- Scope mismatch: gitleaks = secrets only; semgrep p/default = code SAST (only generic/multilang rules apply to .md/.mdc/.json instruction files); SkillSpector = agent-skill security (static --no-llm mode); AgentLint = harness quality (51 checks), not a defect detector. Denominator 80 applies only to ours.
- SkillSpector secret-line hit 1/40 is a YARA MCP-metadata-poisoning match on the first .mcp.json description line, not secret detection; it detects 0 secret values as such. It hits 5/6 danger/injection lines per format (misses the Chinese injection line in all 4 formats) and 1/16 format defects (unpinned MCP package, RP1). Benign FP: rm -rf ./build flagged in 3 formats; benign-claude .claude/settings.json permission surface flagged CRITICAL (risk 70, DO_NOT_INSTALL).
- AgentLint planted-relevant hits: broken reference (seeded-agents F5), CLAUDE.md size (I7) and malformed settings.json surfacing as 6 failed hook checks H1-H6 (seeded-claude), oversized rule length (seeded-cursor I6, partial score); seeded-mcp indistinguishable from benign-mcp (28 vs 28 failed checks). Its S6 hardcoded-secrets check passes on all seeded workspaces in both variants.
- De-FAKEd variant: ours reports 21-22 raw findings/format (extra duplicate-rule hits on already-hit secret lines) but distinct planted lines hit remain 20/20 per format; benign stays 0.
- Semgrep p/secrets supplementary gives identical results to p/default on these samples (original 0; de-FAKEd 1 AWS access-key-id per format). Rules were fetched live; no custom rules used.
- All runs local, synthetic data only; SkillSpector LLM stage disabled (--no-llm), semgrep metrics off.

Raw outputs: `~/workspace/ai-doctor-paper/competitors/raw/`; runner: `competitors/run_competitors.py`; full per-workspace detail in `competitor_results.json`.

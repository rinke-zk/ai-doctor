# AI Doctor

A comprehensive health-check framework for AI and LLM agent systems.

An AI system in production is not just a model — it is a model plus prompts,
tools, skills, memory, data, secrets, context, deployment configuration,
evaluation practice, and observability. AI Doctor treats the whole system as
auditable configuration and examines it along **nine dimensions**:

1. Model and prompt
2. Tools and MCP permissions
3. Skill supply chain
4. Memory and privacy
5. Data and secrets
6. Context cost
7. Deployment configuration
8. Evaluation and adversarial robustness
9. Logging and observability

The reference implementation is a zero-dependency static auditor combining a
45-rule cross-harness workspace core (AGENTS.md family, CLAUDE.md, Cursor
rules, MCP configuration) with a 36-check extension (four checks per
dimension), 81 checks in the paper layer. The engineering checker adds
two separately counted governance layers (28 + 28 checks; 137 total)
and scores non-compensatorily with stepped caps: 1–2 high-confidence
security errors cap the grade at D, 3+ cap it at F.

## Repository layout

- `src/cross_harness.py` — the 45-rule cross-harness workspace auditor.
- `src/extension_checks.py` — nine-dimension 36 + governance-E 28 +
  round-2 runtime-governance 28 checks (counted separately).
- `src/semantic_filter.py` — semantic disposition layer: an injected LLM
  judge downgrades context-dependent findings (secret/injection/danger/
  link/configuration) judged non-actionable to info; structural findings
  pass through, judge failures fail open.
- `src/doctor.py` — clinical workflow layer: intake, history/trend,
  prescription + safe auto-fix/rollback, follow-up, referral,
  score percentile, local threat-intel notices.
- `experiments/run_checker_benchmarks.py` — hard-constraint benchmark
  reruns; `experiments/test_doctor.py` — doctor-layer tests.
- `experiments/run_new_experiments.py` — nine-dimension coverage experiment
  (36 planted defects, 4 per dimension, plus a benign near-miss workspace)
  and the scan-time scaling experiment (100–5,000 files). All planted
  secrets are fake placeholders.
- `experiments/freeze_whole_workspace.py` — independent recomputation of
  the frozen whole-repository audit from the raw per-tool cells;
  `experiments/rerun_missing_20261231.py` — rerun of missing/incomplete
  cells. The raw cells and cloned repositories are not published
  (aggregate results only), so these scripts are kept for provenance.
- `scripts/ci_gate.py` — baseline-ratchet CI gate (see
  `.github/workflows/ai-doctor-ci.yml`); `examples/benign-workspace/` is
  the clean example it must pass.
- `results/` — raw/aggregate results: `new_results.json`,
  `competitor_results.json` + `competitor_table.md`,
  `real_corpus_results.json`, the frozen whole-repository audit
  (`frozen_whole_workspace.json`, `frozen_whole_workspace_report.md`,
  `score_distribution.json`), and the holdout blind-test, semantic-layer,
  heuristic-proxy and disposal-cost-proxy reports
  (`holdout_report.md`, `semantic_layer_report.md`,
  `heuristic_review_report.md`, `disposal_cost_report.md`).

## Whole-repository audit (frozen 2026-12-31)

26 public repositories (28,743 files excluding `.git`) were audited
whole-repo. **AI Doctor completed 25/26 repositories** (20,129 files);
`pydantic/pydantic-ai` (8,614 files) is incomplete — the runner errored
on it — and is excluded from every rate below rather than counted as
zero. On the completed subset: **2,287 findings, 113.62 per 1,000
files** (error+warning 1,477; security 1,616). Score distribution over
the 25 completed repositories: median 64.0, mean 62.54, grades
A×4 / D×1 / F×20 (`results/score_distribution.json`). Competitor totals
cover different completed subsets (gitleaks 26/26, Semgrep 26/26,
SkillSpector 19/26, AgentLint 26/26) and different scopes, so they are
magnitude evidence, not recall comparisons; full caveats, per-repo
tables and the crash/timeout disclosure are in
`results/frozen_whole_workspace_report.md`. No sampled false-positive
rate exists for this frozen population yet. Detail rows record only
rule/category/severity/file/line — no secret values are stored.

## Reproduce

```bash
python3 experiments/run_new_experiments.py
python3 experiments/test_doctor.py
python3 experiments/run_checker_benchmarks.py
python3 scripts/ci_gate.py examples/benign-workspace
```

No third-party dependencies; Python 3.10+.

## Relation to muse-doctor

[muse-doctor](https://github.com/rinke-zk/muse-doctor) is the narrower
single-harness workspace auditor. AI Doctor generalises the idea to the full
nine-dimension AI/LLM agent system. A paper describing the framework and
evaluation is in preparation/submission; this repository holds the checker
code, experiment scripts, and raw data.

## Authors

- Zhikai Yang (corresponding author, yangyangzhikai5@gmail.com)
- Junxi Zhao

## License

MIT — see [LICENSE](LICENSE).

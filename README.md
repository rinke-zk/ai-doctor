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
- `src/runtime_guard.py` + `scripts/runtime_guard.py` — runtime
  interception layer (defence-in-depth layer 4 at execution time):
  pre-spawn command assessment (destructive commands, download-and-run,
  reverse shells, credential reads, secret exfiltration, including
  recursive decoding of embedded base64/hex blobs), in-process Python
  audit-hook interception of subprocess spawns, non-allowlisted network
  egress/DNS, credential-path reads, and dynamic code; secret-shaped
  outbound payloads are blocked and redacted in alerts; child-process
  environments are scrubbed of secret-named variables. Blocked actions
  raise/print a structured alert and never take effect (CLI exit 3).
  This catches payloads that are opaque on disk but must materialise as
  a concrete command/connection/read at run time. It is a guardrail, not
  a sandbox — pair it with OS-level sandboxing and least-privilege
  credentials. Tests: `experiments/test_runtime_guard.py`.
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

## Whole-repository audit (26/26, optimised checker)

26 public repositories (28,743 files excluding `.git`) audited whole-repo:
**1,640 findings, 57.06 per 1,000 files** after the first optimisation
round (error+warning 1,383; security 674; median score 73.9, grades
A×4 / D×6 / F×16), and **1,316 findings, 45.79 per 1,000 files** with
the current (second-round) checker, before semantic downgrading. The pre-optimisation freeze (25/26 completed,
2,287 findings, 113.62/1,000; `pydantic/pydantic-ai` crashed the runner,
since fixed) is kept in `results/frozen_whole_workspace*.md` for
provenance. Competitor totals cover different subsets/scopes, so they
are magnitude evidence, not recall comparisons.

False-positive sampling (stratified, dual-model adjudication): the
pre-optimisation population sampled at **72.5% FP** (240 items); after
static optimisation 26.7% on the same sample and 22.7%/23.5% on two
fresh 200-item samples; after the semantic disposition layer
(`src/semantic_filter.py`) **6.9%** on 305 retained fresh-sample items,
**9.2%** under independent Qwen re-adjudication (91.2% agreement),
retaining 253/255 true positives. Detail rows record only
rule/category/severity/file/line — no secret values are stored.

## Reproduce

```bash
python3 experiments/run_new_experiments.py
python3 experiments/test_doctor.py
python3 experiments/test_runtime_guard.py
python3 experiments/run_checker_benchmarks.py
python3 scripts/ci_gate.py examples/benign-workspace
python3 scripts/runtime_guard.py --shell "ls -la"
python3 scripts/runtime_guard.py --allow-host api.example.com --python agent_tool.py
```

Static detection of deep obfuscation (post-hoc, after the blind holdout):
multi-layer recursive unpacking (base64/hex/base32/base85, depth 3),
alphabet-position transliteration (Greek/Cyrillic letter index → Latin),
small-matrix column/row permutation reversal (strong-shape gated),
bit-grid traversal decoding (spiral/snake/diagonal/ring, 7/8-bit,
inverted/LSB), and expanded numeric-stream masks (full affine, quadratic,
LCG keystream; interest-gated). On the 40-category holdout this moves the
post-hoc result from 36/40 to 39/40 at error severity; the remaining
position-masked byte array is flagged only as an opaque-blob entropy
anomaly (info hint, not a plaintext detection), so it is not counted as
detected. Benign competitor workspaces stay at 0 errors/warnings. The
first blind run remains 2/40 — these are post-hoc mechanisms, not blind
results.

No third-party dependencies; Python 3.10+. Synthetic benchmark samples
are vendored in `experiments/samples/` (all secrets fake placeholders),
so evasion30/holdout/competitor run from a clean clone. The two
real-repo benches (`real_corpus_proxy`, `whole_repo_sample`) need
`python3 experiments/fetch_real_repos.py` first (shallow-clones the 26
public targets; upstream drift means counts differ from the freeze).
If any bench is skipped, `run_checker_benchmarks.py` prints a loud
`WARNING: PARTIAL REPRODUCTION`, marks `"_reproduction":
{"complete": false}` in its output and exits 2 (`--allow-partial` to
accept a partial run) — a skipped bench is not a reproduced result.
Benchmark output defaults to the gitignored
`experiments/checker_benchmark_results.local.json` and never overwrites
the frozen `experiments/checker_benchmark_results.json` unless
`--update-frozen` is passed explicitly; likewise
`experiments/new_results.json` (from `run_new_experiments.py`) is a
local run artifact — do not commit either file.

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

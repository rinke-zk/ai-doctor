# Disposal-cost proxy evaluation (AI Doctor findings triage)

Date: 2026-12-30 17:33 CST. **Proxy evaluation** — model verdict latency stands in for
disposition effort; it is not a human-time measurement (see Limitations).

> **Frozen-denominator update (2026-12-31):** the 107.3 findings/1,000 files
> below is the partial 21-repo snapshot at sampling time. The frozen
> whole-repository audit is 25/26 repos completed (pydantic/pydantic-ai
> incomplete: runner error), 20,129 files, 2,287 findings =
> **113.62/1,000 files**; see `frozen_whole_workspace_report.md`. The 59
> sampled labels were not redrawn from the frozen population.

## Sample

- Source: `real_workspace_results.json` was absent at sampling;
  used the partial whole-workspace per-repo cells `real-raw/cell-ours-*.json`
  (21 repos, 1765 findings, 16448 repo files,
  107.3 findings/1000 repo files, frozen snapshot; audit still running).
- Old `real_corpus_results.json` (287 findings / 276 harness config files; manual sample of 50:
  28 TP / 3 FP / 19 isolation artifacts) has no per-finding records, so it could not be
  re-judged item-by-item; it supplies only the config-file hit-rate denominator below.
- Stratified sample: **59 findings** across 22 rules
  (caps per rule; dominant rules capped, rare rules included). Contexts are sanitised
  snippets (rule/category/severity/file type + ±1 line); secret values were replaced by
  kind tags ([ENV-REF]/[PLACEHOLDER-LIKE-VALUE]/[VAR-REF]/[REDACTED-VALUE len=N]) —
  no suspected real secret was sent to any model.
- Manual labels (single labeller, rubric: TP = genuine issue needing fix or explicit
  accept; FP = benign/placeholder/env-ref/test fixture/defensive mention/template/
  not-applicable): **13 TP / 46 FP** in sample;
  rule-weighted TP share of the frozen population ≈ **24.7%**.
  Most sampled security hits sit in tests/docs/templates, hence the FP majority —
  unlike the old config-file corpus (28/31 TP excluding artifacts).

## Model triage (sequential, one JSON verdict per finding, AMD free API)

| Model | Agreement with manual labels | Excl. uncertain | Rule-weighted agreement | Wall s/item mean/median/p90 | Rule-weighted s/item | Tokens/item |
|---|---|---|---|---|---|---|
| DeepSeek-V4-Flash | 46/59 (78.0%) | 46/57 (80.7%) | 79.0% | 4.97 / 3.29 / 6.13 | 5.72 | 260.6 |
| Qwen3.8-27B | 47/52 (90.4%) | 47/52 (90.4%) | 89.0% | 9.86 / 6.51 / 15.01 | 9.2 | 819.8 |

- Inter-model agreement: 75.0% (52 items judged by both).
- Verdict mix: DeepSeek-V4-Flash: {'false_positive': 55, 'true_positive': 2, 'uncertain': 2}; Qwen3.8-27B: {'false_positive': 39, 'true_positive': 13}.
- Confusion (manual->model): DeepSeek-V4-Flash: {'false_positive->false_positive': 45, 'false_positive->true_positive': 1, 'true_positive->false_positive': 10, 'true_positive->true_positive': 1, 'true_positive->uncertain': 2}; Qwen3.8-27B: {'false_positive->false_positive': 37, 'false_positive->true_positive': 3, 'true_positive->false_positive': 2, 'true_positive->true_positive': 10}.
- Qwen3.8-27B returned HTTP 429 (rate limit) on 7/59 items (D20-D26) and recovered;
  those items were not retried, so Qwen agreement/time cover the 52 parsed verdicts
  (wall-time statistics exclude the 429 responses).
- Gemma-4-31B-IT pilot (14 items on an earlier partial population) ran 4–158 s/item
  (free-tier queueing) and was dropped; statistics above are the two complete models.

## Extrapolation per 1000 files

| Denominator | Findings /1000 files | Model-proxy minutes (DeepSeek / Qwen, rule-weighted s/item) | Human scenario minutes @15s / @30s / @60s per finding |
|---|---|---|---|
| Whole-repo files, partial snapshot (1765/16448) | 107.3 | 10.2 / 16.5 | 26.8 / 53.7 / 107.3 |
| Old harness-config corpus, all findings (287/276) | 1039.9 | 99.1 / 159.4 | 260.0 / 519.9 / 1039.9 |
| Old corpus excl. isolation artifacts (181/276) | 655.8 | 62.5 / 100.6 | 163.9 / 327.9 / 655.8 |

Reading: at whole-repo hit rates, disposition is roughly **107 findings per 1000 files**;
a model proxy clears them in ~10-17 minutes, while a human at a conservative
15–60 s/finding needs roughly **27–107 minutes per 1000 repo files**.
Per 1000 harness config files the load is ~10x higher.

## Limitations

- Proxy evaluation: model wall-clock per item is API latency for a one-shot JSON verdict, NOT human review time. Humans must open files, check references and record decisions and are usually slower; human minutes are scenario assumptions (15/30/60 s per finding), not measurements.
- Sample is rule-stratified (rare security rules oversampled, dominant secret-generic/secret-url-password/skill-no-provenance capped); unweighted figures describe the sample, rule-weighted figures describe the frozen population. Neither generalises beyond these repos.
- Manual labels are single-labeller judgements; provenance/context-missing/duplicate-name labels encode applicability judgements another reviewer could flip. Provenance alone is ~18% of the frozen population, so flipping it moves weighted agreement materially.
- Contexts are sanitised snippets (secret values replaced by kind tags); models never saw raw values, so secret verdicts test disposition of the pattern, not credential validity.
- Population snapshot is partial (whole-workspace run unfinished); hit rates will change when it completes.
- Sequential single-item calls via amd_tf.py; batching/parallelism would cut model wall-clock, queueing can raise it (Gemma pilot). Token counts as reported by the API.

## Data

- `disposal_cost_results.json` — per-item sanitised context, manual label, both model
  verdicts/reasons, wall/API seconds and tokens, plus all aggregates above.
- Raw call cache and sampler: `.disposal_b11/` (cache.jsonl, sample.json, population.json, run.py).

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
dimension), 81 checks in total, scored non-compensatorily: any security
error caps the grade at F.

## Repository layout

- `src/cross_harness.py` — the 45-rule cross-harness workspace auditor.
- `experiments/run_new_experiments.py` — nine-dimension coverage experiment
  (36 planted defects, 4 per dimension, plus a benign near-miss workspace)
  and the scan-time scaling experiment (100–5,000 files). All planted
  secrets are fake placeholders.
- `results/new_results.json` — raw results of the experiments above.

## Reproduce

```bash
python3 experiments/run_new_experiments.py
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
- Junchi Liu

## License

MIT — see [LICENSE](LICENSE).

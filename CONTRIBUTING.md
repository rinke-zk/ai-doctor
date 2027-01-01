# Contributing

Thanks for your interest in AI Doctor. Issues and pull requests are welcome.

## Ground rules

- **Never commit real secrets or personal data.** Benchmark fixtures use
  fake placeholders only. Note that `experiments/samples/competitor-defaked/`
  intentionally contains key-shaped fake values without a `FAKE` marker
  (to test scanner behaviour); secret scanners will flag them — that is
  expected, and they must not be copied elsewhere.
- **Do not edit frozen results.** Files under `results/` and
  `experiments/checker_benchmark_results.json` are frozen experiment
  outputs. Regenerate into the gitignored `*.local.json` outputs instead;
  only replace a frozen file deliberately, with the change explained in
  the commit message.
- **Zero third-party dependencies.** The checker and experiments run on
  the Python 3.10+ standard library only. Keep it that way.
- **Report numbers honestly.** If a benchmark is skipped or partial, say
  so; a partial reproduction is not a reproduced result.

## Before opening a pull request

Run the same gates CI runs:

```bash
python3 experiments/test_doctor.py
python3 scripts/ci_gate.py examples/benign-workspace
python3 scripts/ci_gate.py . --baseline scripts/ci_baseline.json --exclude-dir experiments/samples/real-repos
```

If your change adds a known false positive when the auditor scans this
repository itself, update `scripts/ci_baseline.json` in the same PR and
explain why in the commit message.

## Reporting a false positive / missed detection

Open an issue with a minimal example workspace (fake secrets only) that
reproduces it, the command you ran, and the rule ID involved.

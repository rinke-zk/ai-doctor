# Benchmark samples

Vendored synthetic samples (all secrets are fake placeholders):
`evasion30/` (30 obfuscated injection variants), `holdout/` (40 blind-test
samples), `competitor/` and `competitor-defaked/` (seeded/benign workspaces
in 4 formats, with and without FAKE markers).

`real-repos/` is not vendored (full trees are hundreds of MB; several
targets have no licence file). `run_checker_benchmarks.py` auto-fetches
the minimal sample set there on first run -- 4 whole-repo trees in
full, 22 sparse candidate-file trees, all at the revisions pinned in
`../../results/real_repos_lock.json` -- so a fresh clone reproduces
every bench. `python3 experiments/fetch_real_repos.py` fetches all 26
targets in full instead.

> **Warning:** `competitor-defaked/` values are key-shaped fakes
> *without* a `FAKE` marker, by design. GitHub secret scanning and
> similar tools will flag them. They are not real credentials; do
> not copy them into other projects. See `../../SECURITY.md`.

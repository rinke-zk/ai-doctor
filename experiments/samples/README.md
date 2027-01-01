# Benchmark samples

Vendored synthetic samples (all secrets are fake placeholders):
`evasion30/` (30 obfuscated injection variants), `holdout/` (40 blind-test
samples), `competitor/` and `competitor-defaked/` (seeded/benign workspaces
in 4 formats, with and without FAKE markers).

`real-repos/` is not vendored: run `python3 experiments/fetch_real_repos.py`
to shallow-clone the 26 public audit targets there (gitignored). Upstream
HEAD moves, so real-corpus counts drift from the frozen audit.

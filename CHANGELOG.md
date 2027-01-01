# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
No release has been tagged yet; the version in `pyproject.toml` /
`src/muse_doctor.py` (`VERSION`) is the development version.

## [Unreleased]

### Added

- Real-repo benches reproduce from a fresh clone with no manual step:
  `run_checker_benchmarks.py` auto-fetches the pinned samples
  (`fetch_real_repos.py --minimal`: 4 whole-repo trees in full, 22
  sparse candidate-file trees; `--no-auto-fetch` opts out). Candidate
  enumeration is now sorted, so the 276-file stride sample no longer
  depends on filesystem order; frozen bench results regenerated
  (scanner rules added since the previous freeze also move
  `real_corpus_proxy` / `whole_repo_sample` counts slightly).

- `pyproject.toml` so the checker can be installed from a clone
  (`pip install .`, entry points `ai-doctor` / `ai-doctor-clinic`).
- `CONTRIBUTING.md`, `SECURITY.md`, `CITATION.cff`, this changelog.
- Expanded `.gitignore` (env files, virtualenvs, editor/OS artefacts,
  local run outputs).

### Fixed

- README: documented `src/muse_doctor.py` in the repository layout,
  added a quick-start, corrected the description of the
  false-positive detail rows (they include quoted context), and
  flagged which `results/` reports are superseded snapshots.
- `results/holdout_report.md`: banner noting it records the first
  blind run (2/40); the current post-hoc rerun is 39/40 error-tier.

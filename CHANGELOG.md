# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
No release has been tagged yet; the version in `pyproject.toml` /
`src/muse_doctor.py` (`VERSION`) is the development version.

## [Unreleased]

### Added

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

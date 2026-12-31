#!/usr/bin/env python3
"""Generate src/score_distribution.json from retained real-repo clones.

Whole-repo audit of each clone under REAL_REPOS_DIR (default
~/workspace/ai-doctor-paper/experiments/real-repos). The result is a
convenience sample for percentile context, not a population claim;
provenance is recorded in the JSON itself.
"""
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
import cross_harness  # noqa: E402

REAL_REPOS = os.environ.get(
    "REAL_REPOS_DIR",
    os.path.expanduser("~/workspace/ai-doctor-paper/experiments/real-repos"))


def _audit(path):
    r = cross_harness.audit(path)
    return {"repo": os.path.basename(path), "total": r["total"],
            "grade": r["grade"]}


if __name__ == "__main__":
    repos = sorted(os.path.join(REAL_REPOS, n)
                   for n in os.listdir(REAL_REPOS)
                   if os.path.isdir(os.path.join(REAL_REPOS, n)))
    rows = []
    with ProcessPoolExecutor(max_workers=2) as pool:
        futures = {pool.submit(_audit, r): r for r in repos}
        for fut in as_completed(futures):
            row = fut.result()
            rows.append(row)
            print("done", row, flush=True)
    rows.sort(key=lambda r: r["repo"])
    out = {
        "scores": sorted(r["total"] for r in rows),
        "sample": (f"convenience sample: whole-repo audit of "
                   f"{len(rows)} retained GitHub clones "
                   f"(real-repos, 2026-12-30 checker); "
                   f"not a population estimate"),
        "repos": rows,
    }
    path = os.path.join(os.path.dirname(HERE), "src",
                        "score_distribution.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1, ensure_ascii=False)
    print(path, len(rows), out["scores"])

#!/usr/bin/env python3
"""A-route freeze: independent recomputation from experiments/real-raw/cell-*.json.

Reads ONLY cell raw files + inventory.json (+ recount of real-repos/ for the
file-count denominator). Does not trust build_final.py / build_final2.py /
build_frozen.py aggregates (those assume all 26 'ours' cells completed;
any missing/error cell makes them crash or silently undercount).
Narrative strings below are generated from the recomputed cell status,
not hard-coded to a particular completion count (2026-12-31 rerun).

Outputs (all numbers below are recomputed here, nothing hand-copied;
written to ../results/ when that directory exists, else experiments/,
override with AI_DOCTOR_RESULTS_DIR; raw cells default to
experiments/real-raw, override with AI_DOCTOR_RAW_DIR; clones default to
experiments/real-repos, override with AI_DOCTOR_REAL_REPOS_DIR):
  frozen_whole_workspace.json        machine-readable freeze (per-repo rows
                                     carry findings/score/grade/files and
                                     upstream head_sha, or "unknown")
  frozen_whole_workspace_report.md   human report
  score_distribution.json            ours per-repo score percentiles
  real_repos_lock.json               pinned upstream head_sha per repo,
                                     read by fetch_real_repos.py; a repo
                                     whose inventory lacks head_sha is
                                     locked as null (unknown -> UNPINNED
                                     clone; re-lock by recording
                                     `git rev-parse HEAD` + file count
                                     excluding .git, then re-running)

Completed-cell definition (explicit, stricter than build_final2.py):
  ours:       cell present (runner records no exit_code/timeout for ours;
              an exception would have written {error, findings: None})
  gitleaks / semgrep / skillspector:
              present, not timeout, no error, findings is not None,
              exit_code in (0, 1)   [1 = findings present for skillspector]
  agentlint:  present, not timeout, exit_code in (0, 1);
              its unit is checks scoring <1 of 51, NOT findings.
Totals for a tool cover its completed repos only, with that subset's own
file denominator. Missing/timeout cells are listed, never imputed.
"""
import collections, hashlib, json, math, os, re, statistics

EXP = os.path.dirname(os.path.abspath(__file__))
RAW = os.environ.get("AI_DOCTOR_RAW_DIR", os.path.join(EXP, "real-raw"))
REPOS_DIR = os.environ.get("AI_DOCTOR_REAL_REPOS_DIR",
                           os.path.join(EXP, "real-repos"))
_results = os.path.join(os.path.dirname(EXP), "results")
OUT = os.environ.get("AI_DOCTOR_RESULTS_DIR",
                     _results if os.path.isdir(_results) else EXP)
TOOLS = ("ours", "gitleaks", "semgrep", "skillspector", "agentlint")

inv = json.load(open(os.path.join(RAW, "inventory.json")))
repos = [x["repo"] for x in inv]
n_files = {x["repo"]: x["n_files"] for x in inv}


def cell_path(tool, repo):
    return os.path.join(RAW, f"cell-{tool}-{repo.replace('/', '_')}.json")


cells, parse_failures = {}, []
for r in repos:
    cells[r] = {}
    for t in TOOLS:
        p = cell_path(t, r)
        if not os.path.exists(p):
            cells[r][t] = None
            continue
        try:
            cells[r][t] = json.load(open(p))
        except Exception as e:  # noqa: BLE001 - recorded, not hidden
            cells[r][t] = None
            parse_failures.append({"repo": r, "tool": t, "error": repr(e)})


def status(tool, repo):
    c = cells[repo][tool]
    if c is None:
        return "missing"
    if c.get("timeout"):
        return "timeout"
    if c.get("error"):
        return "error"
    if tool == "ours":
        return "completed" if c.get("findings") is not None else "error"
    if c.get("exit_code") not in (0, 1):
        return f"exit_code_{c.get('exit_code')}"
    if tool != "agentlint" and c.get("findings") is None:
        return "error"
    return "completed"


def completed(tool):
    return [r for r in repos if status(tool, r) == "completed"]


def agg(tool, field, subset):
    c = collections.Counter()
    for r in subset:
        c.update((cells[r][tool] or {}).get(field) or {})
    return dict(c.most_common())


def per1k(count, files):
    return round(1000 * count / files, 2) if files else None


# ---------- integrity checks (recomputed from detail, not from by_* fields) --
integrity = {"expected_cells": len(repos) * len(TOOLS), "parse_failures": parse_failures,
             "per_tool": {}, "detail_vs_by_field_mismatches": [],
             "duplicate_rule_file_line": {}, "null_file_or_line": {}}
for t in TOOLS:
    present = [r for r in repos if cells[r][t] is not None]
    integrity["per_tool"][t] = {
        "present": len(present), "completed": len(completed(t)),
        "missing": [r for r in repos if status(t, r) == "missing"],
        "incomplete_present": [{"repo": r, "status": status(t, r),
                                "seconds": cells[r][t].get("seconds"),
                                "exit_code": cells[r][t].get("exit_code")}
                               for r in present if status(t, r) != "completed"]}
    for r in present:
        c, det = cells[r][t], cells[r][t].get("detail") or []
        if t != "agentlint" and c.get("findings") is not None and len(det) != c["findings"]:
            integrity["detail_vs_by_field_mismatches"].append(
                {"repo": r, "tool": t, "field": "findings", "detail_len": len(det),
                 "recorded": c["findings"]})
        for field, key in (("by_rule", "rule"), ("by_category", "category"),
                           ("by_severity", "severity")):
            if isinstance(c.get(field), dict):
                recomputed = dict(collections.Counter(str(d.get(key)) for d in det))
                recorded = {str(k): v for k, v in c[field].items()}
                if recomputed != recorded:
                    integrity["detail_vs_by_field_mismatches"].append(
                        {"repo": r, "tool": t, "field": field})
        keys = [(d.get("rule"), d.get("file"), d.get("line")) for d in det]
        dups = len(keys) - len(set(keys))
        if dups:
            integrity["duplicate_rule_file_line"].setdefault(t, {})[r] = dups
        nulls = sum(1 for d in det if not d.get("file") or d.get("line") is None)
        if nulls:
            integrity["null_file_or_line"].setdefault(t, {})[r] = nulls
        if t == "agentlint":  # recompute check counts from all_checks
            allc = c.get("all_checks") or []
            below = [x for x in allc if isinstance(x.get("score"), (int, float)) and x["score"] < 1]
            zero = [x for x in allc if x.get("score") == 0]
            if (len(below), len(zero), len(allc)) != (c.get("checks_below_1"),
                                                      c.get("checks_zero"), c.get("checks_total")):
                integrity["detail_vs_by_field_mismatches"].append(
                    {"repo": r, "tool": t, "field": "agentlint_check_counts"})
integrity["present_cells"] = sum(v["present"] for v in integrity["per_tool"].values())

# inventory denominator: recount files under real-repos/ excluding .git
recount_mismatch = []
for x in inv:
    d, n = os.path.join(REPOS_DIR, x["dir"]), 0
    for dp, dns, fns in os.walk(d):
        dns[:] = [y for y in dns if y != ".git"]
        n += len(fns)
    if n != x["n_files"]:
        recount_mismatch.append({"repo": x["repo"], "inventory": x["n_files"], "recount": n})
integrity["inventory_recount_mismatches"] = recount_mismatch

# stale artefacts that must NOT be used as the freeze
def archive_total(dirname):
    d = os.path.join(RAW, dirname)
    if not os.path.isdir(d):
        return None
    total, count = 0, 0
    for fn in sorted(os.listdir(d)):
        if fn.endswith(".json"):
            c = json.load(open(os.path.join(d, fn)))
            total += c.get("findings") or 0
            count += 1
    return {"files": count, "sum_findings_field": total}


all_cells_note = None
ac_path = os.path.join(RAW, "all_cells.json")
if os.path.exists(ac_path):
    ac = json.load(open(ac_path))
    all_cells_note = {
        "repos": len(ac),
        "tools_per_repo": sorted({t for r in ac for t in ac[r]}),
        "ours_sum_findings": sum((ac[r].get("ours") or {}).get("findings") or 0 for r in ac),
        "verdict": "stale ours-only snapshot from an earlier checker version; "
                   "values differ from current cell-ours-*.json, do not cite"}

# ---------- frozen numbers ---------------------------------------------------
total_files_26 = sum(n_files.values())
done = {t: completed(t) for t in TOOLS}
files_done = {t: sum(n_files[r] for r in done[t]) for t in TOOLS}

ours_repos, ours_files = done["ours"], files_done["ours"]
ours_total = sum(cells[r]["ours"]["findings"] for r in ours_repos)
by_sev, by_cat, by_rule = (agg("ours", "by_severity", ours_repos),
                           agg("ours", "by_category", ours_repos),
                           agg("ours", "by_rule", ours_repos))
err_warn = by_sev.get("error", 0) + by_sev.get("warning", 0)


def fclass(f):
    b = os.path.basename(f or "")
    if b in ("SOUL.md", "IDENTITY.md", "USER.md", "MEMORY.md", "TOOLS.md"):
        return "context_missing_virtual"
    if b in ("AGENTS.md", "CLAUDE.md", "CLAUDE.local.md", "SKILL.md", "GEMINI.md",
             ".cursorrules") or (f or "").endswith(".mdc") \
            or b in (".mcp.json", "mcp.json", "claude_desktop_config.json") \
            or "/.claude/" in (f or "") or (f or "").startswith(".claude/"):
        return "harness_instruction"
    if re.search(r"(^|/)(tests?|__tests__|fixtures?|test-data|cassettes?|snapshots?)(/|$)", f or "") \
            or re.search(r"\.(test|spec)\.[tj]sx?$", f or "") or b.startswith("test_"):
        return "test_fixture"
    if (f or "").endswith((".md", ".mdx", ".rst", ".txt")):
        return "docs_md"
    return "code_config_other"


fc, sec_fc = collections.Counter(), collections.Counter()
for r in ours_repos:
    for d in cells[r]["ours"]["detail"]:
        fc[fclass(d["file"])] += 1
        if d["category"] == "security":
            sec_fc[fclass(d["file"])] += 1

scores = sorted(cells[r]["ours"]["score"] for r in ours_repos
                if cells[r]["ours"].get("score") is not None)


def nearest_rank(sorted_vals, q):
    if not sorted_vals:
        return None
    if q == 0:
        return sorted_vals[0]
    return sorted_vals[max(1, math.ceil(q / 100 * len(sorted_vals))) - 1]


score_dist = {
    "n_repos_with_score": len(scores),
    "of_corpus_repos": len(repos),
    "missing_repos": integrity["per_tool"]["ours"]["missing"],
    "incomplete_repos": integrity["per_tool"]["ours"]["incomplete_present"],
    "scores_sorted": scores,
    "per_repo": {r: {"score": cells[r]["ours"].get("score"),
                     "grade": cells[r]["ours"].get("grade"),
                     "findings": cells[r]["ours"]["findings"],
                     "n_files": n_files[r]} for r in ours_repos},
    "grades": dict(collections.Counter(cells[r]["ours"].get("grade") for r in ours_repos)),
    "mean": round(statistics.mean(scores), 2) if scores else None,
    "median": statistics.median(scores) if scores else None,
    "percentiles_nearest_rank": {f"p{q}": nearest_rank(scores, q)
                                 for q in (0, 10, 25, 50, 75, 90, 100)},
    "percentile_method": "nearest-rank: value at rank ceil(q/100*n) in sorted scores "
                         "(p0 = min). Median is the usual middle average and may "
                         "differ from p50. Convenience sample of public repos, "
                         f"not a population norm; n={len(scores)} of {len(repos)} "
                         "(see missing_repos/incomplete_repos).",
    "source": "experiments/real-raw/cell-ours-*.json score/grade fields "
              "(cross_harness.audit total/grade), recomputed by "
              "experiments/freeze_whole_workspace.py",
}

tool_summary = {}
for t in TOOLS:
    if t == "agentlint":
        tool_summary[t] = {
            "unit": "checks scoring <1 of 51 harness-quality checks (not findings)",
            "repos_completed": len(done[t]), "files_in_completed_repos": files_done[t],
            "checks_below_1": sum(cells[r][t]["checks_below_1"] for r in done[t]),
            "checks_zero": sum(cells[r][t]["checks_zero"] for r in done[t]),
            "checks_total": sum(cells[r][t]["checks_total"] for r in done[t]),
            "seconds_sum_completed": round(sum(cells[r][t]["seconds"] or 0 for r in done[t]), 1)}
    else:
        tot = sum(cells[r][t]["findings"] for r in done[t])
        tool_summary[t] = {
            "unit": "findings",
            "repos_completed": len(done[t]), "files_in_completed_repos": files_done[t],
            "findings_completed_repos": tot,
            "findings_per_1000_files_completed_repos": per1k(tot, files_done[t]),
            "by_rule": agg(t, "by_rule", done[t]),
            "seconds_sum_completed": round(sum(cells[r][t]["seconds"] or 0 for r in done[t]), 1)}
        if t == "skillspector":
            tool_summary[t]["by_category"] = agg(t, "by_category", done[t])
            tool_summary[t]["by_severity"] = agg(t, "by_severity", done[t])


def secret_keys(tool, subset, pred):
    s = set()
    for r in subset:
        for d in cells[r][tool].get("detail") or []:
            if pred(d):
                s.add((r, d.get("file"), d.get("line")))
    return s


overlap = {}
for t, pred in (("gitleaks", lambda d: True),
                ("semgrep", lambda d: any(k in (d.get("rule") or "").lower() for k in
                                          ("secret", "api-key", "apikey", "password", "credential")))):
    both = [r for r in ours_repos if r in done[t]]
    ours_sec = secret_keys("ours", both, lambda d: (d.get("rule") or "").startswith("secret-"))
    other = secret_keys(t, both, pred)
    overlap[t] = {"repos_both_completed": len(both),
                  "ours_secret_rule_file_line_keys": len(ours_sec),
                  f"{t}_secret_file_line_keys": len(other),
                  "intersection_file_line": len(ours_sec & other),
                  "note": "keys are (repo,file,line) sets; duplicate rule/file/line "
                          "rows in raw detail collapse, so key counts can be "
                          "below raw finding counts for competitor tools"}

# disposal-cost denominator update (constants imported from disposal_cost_report.md)
old_rate = 107.3            # 1765 findings / 16448 files, 21-repo partial snapshot
new_rate = per1k(ours_total, ours_files)
disposal = {
    "superseded_partial_snapshot": {"repos": 21, "findings": 1765, "files": 16448,
                                    "findings_per_1000_files": old_rate},
    "frozen_ours_subset": {"repos": len(ours_repos), "findings": ours_total,
                           "files": ours_files, "findings_per_1000_files": new_rate,
                           "error_warning_per_1000_files": per1k(err_warn, ours_files),
                           "security_per_1000_files": per1k(by_cat.get("security", 0), ours_files)},
    "human_minutes_per_1000_files_scenario": {
        "at_15s_per_finding": round(new_rate * 15 / 60, 1),
        "at_30s_per_finding": round(new_rate * 30 / 60, 1),
        "at_60s_per_finding": round(new_rate * 60 / 60, 1)},
    "model_proxy_minutes_scaled_linearly": {
        "scale_factor_vs_partial": round(new_rate / old_rate, 3),
        "deepseek_from_10.2": round(10.2 * new_rate / old_rate, 1),
        "qwen_from_16.5": round(16.5 * new_rate / old_rate, 1),
        "note": "linear rescaling of disposal_cost_report.md rule-weighted "
                "seconds/item; the 59-item labels came from the partial "
                "snapshot population, not re-sampled from this freeze"},
}

per_repo = []
for x in inv:
    r = x["repo"]
    row = {"repo": r, "primary_type": x["primary_type"], "n_files": x["n_files"],
           "head_sha": x.get("head_sha") or "unknown", "harness_files": x["harness_files"], "tools": {}}
    for t in TOOLS:
        c = cells[r][t]
        if c is None:
            row["tools"][t] = {"status": "missing"}
        elif t == "agentlint":
            row["tools"][t] = {"status": status(t, r), "checks_below_1": c.get("checks_below_1"),
                               "checks_total": c.get("checks_total"), "seconds": c.get("seconds")}
        elif t == "ours":
            row["tools"][t] = {"status": status(t, r), "findings": c.get("findings"),
                               "error": c.get("error"),
                               "findings_per_1000_files": (per1k(c["findings"], x["n_files"])
                                                           if c.get("findings") is not None else None),
                               "by_severity": c.get("by_severity"), "by_category": c.get("by_category"),
                               "score": c.get("score"), "grade": c.get("grade"),
                               "seconds": c.get("seconds")}
        else:
            row["tools"][t] = {"status": status(t, r), "findings": c.get("findings"),
                               "exit_code": c.get("exit_code"), "timeout": c.get("timeout"),
                               "seconds": c.get("seconds")}
    per_repo.append(row)

harness_26, harness_ours = collections.Counter(), collections.Counter()
for x in inv:
    harness_26.update(x["harness_files"])
    if x["repo"] in ours_repos:
        harness_ours.update(x["harness_files"])

_checker_src = os.environ.get(
    "AI_DOCTOR_SRC",
    os.path.join(os.path.dirname(EXP), "src"))
checker_sha256 = {}
for _name in ("cross_harness.py", "doctor.py", "extension_checks.py", "muse_doctor.py"):
    _path = os.path.join(_checker_src, _name)
    checker_sha256[_name] = (hashlib.sha256(open(_path, "rb").read()).hexdigest()
                             if os.path.exists(_path) else None)
ours_incomplete = integrity["per_tool"]["ours"]["missing"] + \
    [x["repo"] for x in integrity["per_tool"]["ours"]["incomplete_present"]]
comp_counts = ", ".join(f"{t} {len(done[t])}/{len(repos)}" for t in TOOLS)

frozen = {
    "experiment": "A-route freeze of whole-repository audit cells (real-raw)",
    "checker_src_sha256_at_freeze": checker_sha256,
    "frozen_on": "2026-12-31",
    "recompute_script": "experiments/freeze_whole_workspace.py",
    "corpus": {"repos_cloned": len(repos), "total_files_excl_git": total_files_26,
               "repo_list": repos, "harness_files_all_26": dict(harness_26),
               "primary_type_counts": dict(collections.Counter(x["primary_type"] for x in inv))},
    "integrity": integrity,
    "stale_artefacts_not_used": {
        "all_cells.json": all_cells_note,
        "prev-ours-preopt/": archive_total("prev-ours-preopt"),
        "ours-stale-20261230-preB/": archive_total("ours-stale-20261230-preB"),
        "manual_review.json+sample.json": "sampled FP review of the superseded "
            "3771-finding pre-optimisation population (prev-ours-preopt total); "
            "NOT a false-positive rate for the frozen ours subset below",
        "build_final.py/build_final2.py/build_frozen.py": "aggregate builders that "
            "assume 26/26 ours cells completed; with any missing/error they crash or silently "
            "undercount (tot() treats missing as 0 while denominators stay "
            "26-repo). Their hard-coded checker/method strings were used only "
            "as provenance clues, not as numbers."},
    "field_semantics": {
        "ours": "cross_harness.audit(repo_dir) findings; detail=[rule,category,"
                "severity,file,line]; score=report total, grade=report grade; "
                "no exit_code/timeout recorded by runner",
        "gitleaks": "gitleaks 8.30.1 detect --no-git --redact, exit-code forced 0; "
                    "detail=[rule,file,line]",
        "semgrep": "Semgrep 1.190.0 scan --config p/default --metrics=off, 900s cap; "
                   "detail=[rule,severity,file,line]; timeout cells record findings=0 "
                   "with timeout=true and must not be read as zero findings",
        "skillspector": "SkillSpector 2.14.0 scan --no-llm, 900s cap; exit 1 = issues "
                        "found; exit 2 = execution_successful false / error "
                        "(report may still be written, e.g. D4Vinci/Scrapling "
                        "542 findings, excluded here); negative exit_code = "
                        "killed, incomplete; "
                        "timeout cells record findings=0, not a true zero",
        "agentlint": "AgentLint 1.1.13, 51 checks/repo; checks_below_1 is a quality "
                     "score count, not defect findings; no findings field",
        "n_files": "all files under the shallow clone excluding .git (inventory.json; "
                   "recount verified in integrity.inventory_recount_mismatches)"},
    "ours_frozen_subset": {
        "repos_completed": len(ours_repos), "of_corpus_repos": len(repos),
        "missing_repos": integrity["per_tool"]["ours"]["missing"],
        "incomplete_repos": integrity["per_tool"]["ours"]["incomplete_present"],
        "files_in_completed_repos": ours_files,
        "files_in_missing_repos": total_files_26 - ours_files,
        "total_findings": ours_total,
        "findings_per_1000_files": new_rate,
        "by_severity": by_sev, "by_category": by_cat, "by_rule": by_rule,
        "error_warning_findings": err_warn,
        "error_warning_per_1000_files": per1k(err_warn, ours_files),
        "security_findings": by_cat.get("security", 0),
        "security_per_1000_files": per1k(by_cat.get("security", 0), ours_files),
        "secret_rule_findings": sum(v for k, v in by_rule.items() if k.startswith("secret-")),
        "excluding_context_missing": ours_total - by_rule.get("context-missing", 0),
        "excluding_context_missing_and_skill_no_provenance":
            ours_total - by_rule.get("context-missing", 0) - by_rule.get("skill-no-provenance", 0),
        "findings_by_file_class": dict(fc.most_common()),
        "security_by_file_class": dict(sec_fc.most_common()),
        "harness_files_in_completed_repos": dict(harness_ours),
        "median_findings_per_repo": statistics.median(
            [cells[r]["ours"]["findings"] for r in ours_repos]),
        "median_findings_per_1000_files": round(statistics.median(
            [1000 * cells[r]["ours"]["findings"] / n_files[r] for r in ours_repos]), 2),
        "repos_with_zero_findings": [r for r in ours_repos if cells[r]["ours"]["findings"] == 0],
        "seconds_sum_parallel_load": round(sum(cells[r]["ours"]["seconds"] or 0
                                               for r in ours_repos), 1)},
    "tools_completed_subsets": tool_summary,
    "secret_overlap_file_line": overlap,
    "score_distribution": score_dist,
    "disposal_cost_denominator_update": disposal,
    "per_repo": per_repo,
    "caveats": [
        (f"ours completed {len(ours_repos)}/{len(repos)} repos "
         f"({ours_files} of {total_files_26} files); incomplete/missing: "
         f"{ours_incomplete or 'none'}. Every ours rate uses the completed-subset "
         "denominator; do not quote it as a 26-repo rate unless "
         f"{len(ours_repos)} == {len(repos)}." if ours_incomplete else
         f"ours completed all {len(repos)}/{len(repos)} repos "
         f"({ours_files} files); ours rates use the full-corpus denominator."),
        f"Competitor totals cover different completed subsets ({comp_counts}). "
        "Semgrep and especially SkillSpector completed subsets may be biased "
        "toward smaller repos (timeouts/missing concentrate in large repos), "
        "so their per-1000-files rates are not comparable to ours or gitleaks.",
        "Scopes differ: gitleaks=secrets only, semgrep p/default=code SAST, "
        "skillspector=skill security (static), agentlint=quality checks, "
        "ours=instruction-file checker applied whole-repo. No ground truth "
        "exists on real repos; totals are magnitude/throughput evidence, "
        "not recall. Competitor per-finding TP/FP was not adjudicated.",
        "No sampled FP rate exists for this frozen ours population: "
        "manual_review.json judged the superseded 3771-finding "
        "pre-optimisation population. A new sample from the "
        f"{ours_total} frozen findings is required before any "
        "whole-workspace FP claim.",
        "Timeout/error cells are excluded from completed subsets here; "
        "rerun timeout cells record findings=None (older timeout cells "
        "record findings=0 as a placeholder). Reading raw findings fields "
        "without the timeout/exit_code/error fields (as build_final.py "
        "tot() does) undercounts.",
        "Runtimes were measured under varying (parallel/sequential) load "
        "on a shared VM; order-of-magnitude only.",
        "Detail rows are sanitised (rule/category/severity/file/line); no "
        "secret values are recorded in cells or in this freeze.",
    ],
}

os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, "frozen_whole_workspace.json"), "w") as f:
    json.dump(frozen, f, indent=1, ensure_ascii=False)
with open(os.path.join(OUT, "score_distribution.json"), "w") as f:
    json.dump(score_dist, f, indent=1, ensure_ascii=False)
_lock = {
    "experiment": "Pinned upstream revisions for the whole-repo audit targets",
    "source": "inventory.json head_sha at freeze time (unknown where absent)",
    "locking_method": "experiments/fetch_real_repos.py reads this file and "
                      "fetches/checks out head_sha (detached) per repo; a "
                      "repo with head_sha=null is cloned at upstream HEAD "
                      "and reported UNPINNED. To re-lock after a deliberate "
                      "corpus refresh: clone, record `git rev-parse HEAD` "
                      "and the file count excluding .git here, and re-run "
                      "the audit; never edit a sha to match a newer HEAD "
                      "without re-running.",
    "repos": [{"repo": x["repo"],
               "url": x.get("url") or f"https://github.com/{x['repo']}.git",
               "branch_at_clone": x.get("branch"),
               "head_sha": x.get("head_sha") or None,
               "n_files_excl_git": x["n_files"]} for x in inv]}
with open(os.path.join(OUT, "real_repos_lock.json"), "w") as f:
    json.dump(_lock, f, indent=1, ensure_ascii=False)


def table(rows, header):
    out = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    out += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return "\n".join(out)


o = frozen["ours_frozen_subset"]
md = [
    "# A路冻结报告 — 整仓审计 cell 核查与独立重算（2026-12-31）",
    "",
    "复算脚本：`experiments/freeze_whole_workspace.py`（只读 `real-raw/cell-*.json` + "
    "`inventory.json`，并对 `real-repos/` 复数文件数）。机器可读版："
    "`experiments/frozen_whole_workspace.json`；分数分布：`experiments/score_distribution.json`。",
    "",
    "## 结论先行",
    "",
    f"- 语料 {len(repos)} 仓、{total_files_26} 文件（除 .git，复数一致）。期望 cell "
    f"{integrity['expected_cells']} 个，在盘 {integrity['present_cells']} 个，"
    f"JSON 解析失败 {len(parse_failures)} 个，detail 与 by_rule/by_category/"
    f"by_severity 复算不一致 {len(integrity['detail_vs_by_field_mismatches'])} 处。",
    f"- **ours {len(ours_repos)}/{len(repos)} 仓完成**"
    + (f"，未完成/缺 {ours_incomplete}，合计 {o['files_in_missing_repos']} 文件"
       f"（占语料 {round(100 * o['files_in_missing_repos'] / total_files_26, 1)}%）。"
       f"本冻结是 {len(ours_repos)} 仓子集冻结，论文占位只能按此口径填。"
       if ours_incomplete else "，全语料完成。"),
    f"- checker 源码 sha256（冻结时）："
    + "，".join(f"{k} {(v or '—')[:8]}" for k, v in checker_sha256.items()) + "。",
    f"- ours（{len(ours_repos)} 仓 / {ours_files} 文件）：**{ours_total} findings，{new_rate}/千文件**；"
    f"error+warning {err_warn}（{o['error_warning_per_1000_files']}/千文件），"
    f"security {o['security_findings']}（{o['security_per_1000_files']}/千文件），"
    f"secret-* 规则 {o['secret_rule_findings']}。",
    f"- 分数分布（n={len(scores)}）：中位 {score_dist['median']}，均值 {score_dist['mean']}，"
    f"nearest-rank 百分位 {score_dist['percentiles_nearest_rank']}，等级 {score_dist['grades']}。",
    "- 本冻结总体**没有**抽样 FP 率：`manual_review.json` 评的是已被取代的 3771 条"
    "优化前总体，不能挪用。竞品 finding 也未做 TP/FP 裁定。",
    "",
    "## Cell 完整性",
    "",
    table([[t, integrity["per_tool"][t]["present"], integrity["per_tool"][t]["completed"],
            ", ".join(integrity["per_tool"][t]["missing"]) or "—",
            ", ".join(f"{x['repo']}({x['status']})"
                      for x in integrity["per_tool"][t]["incomplete_present"]) or "—"]
           for t in TOOLS],
          ["工具", "在盘/26", "完成/26", "缺 cell", "在盘但未完成"]),
    "",
    "完成口径：ours 须 findings 非 null 且无 error/timeout（runner 异常写 "
    "error+findings=null）；gitleaks/semgrep/skillspector 须非 timeout、无 error、"
    "exit_code∈{0,1}（skillspector exit 1=有 issue，exit 2=execution_successful "
    "为假/出错、报告虽写出也不算完成，负 exit_code=被杀）；"
    "agentlint 须非 timeout、exit_code∈{0,1}，其单位是 51 项检查中得分<1 的项数，不是 findings。"
    "timeout/error cell 汇总时剔除；补跑 timeout cell findings=null（旧 timeout cell "
    "findings=0 是占位，不是真零）。",
    "",
    "字段口径（据 `run_real_workspace.py`，非盲信 build_*）：ours detail=[rule,category,severity,"
    "file,line]，score/grade 为 audit 报告 total/grade；gitleaks 8.30.1 `--no-git --redact`；"
    "semgrep 1.190.0 `p/default` 900s 上限；skillspector 2.14.0 `--no-llm` 900s 上限；"
    "agentlint 1.1.13。`build_final.py` 的 tot() 把缺 cell 当 0 却用 26 仓分母；"
    "`build_frozen.py`/`build_final2.py` 假设 ours 全部完成，有未完成 cell 时会崩或误算，"
    "其数字一律未采用。`all_cells.json` 是旧版 checker 的 ours-only 快照（合计 "
    f"{all_cells_note['ours_sum_findings'] if all_cells_note else '—'}），已作废；"
    "`prev-ours-preopt/`（3771）与 `ours-stale-20261230-preB/` 为归档旧总体，不入冻结。",
    "",
    "## 各工具完成子集（分母各算各的，不可直接比召回）",
    "",
    table([[t, tool_summary[t]["repos_completed"], tool_summary[t]["files_in_completed_repos"],
            tool_summary[t].get("findings_completed_repos",
                                tool_summary[t].get("checks_below_1")),
            tool_summary[t].get("findings_per_1000_files_completed_repos", "—（检查项）"),
            tool_summary[t]["seconds_sum_completed"]] for t in TOOLS],
          ["工具", "完成仓", "完成子集文件", "findings（agentlint 为 checks<1）",
           "每千文件", "秒数合计（负载不一）"]),
    "",
    f"各工具完成数：{comp_counts}。skillspector 未完成集中在大仓，"
    "完成子集偏向小仓，其每千文件率与 ours/gitleaks 不可比。",
    "",
    f"## ours {len(ours_repos)} 仓明细",
    "",
    f"by_severity {by_sev}；by_category {by_cat}。",
    f"剔除 context-missing 后 {o['excluding_context_missing']}；再剔除 skill-no-provenance 后 "
    f"{o['excluding_context_missing_and_skill_no_provenance']}。"
    f"按文件类 {o['findings_by_file_class']}；security 按文件类 {o['security_by_file_class']}。",
    "",
    table([[k, v] for k, v in by_rule.items()], ["rule", "findings"]),
    "",
    table([[row["repo"], row["n_files"],
            row["tools"]["ours"]["findings"]
            if row["tools"]["ours"]["status"] == "completed" else row["tools"]["ours"]["status"],
            row["tools"]["ours"].get("findings_per_1000_files") or "—",
            row["tools"]["ours"].get("score") or "—", row["tools"]["ours"].get("grade") or "—",
            row["tools"]["gitleaks"].get("findings", "缺"),
            row["tools"]["semgrep"].get("findings", "缺")
            if row["tools"]["semgrep"]["status"] == "completed" else row["tools"]["semgrep"]["status"],
            row["tools"]["skillspector"].get("findings", "缺")
            if row["tools"]["skillspector"]["status"] == "completed"
            else row["tools"]["skillspector"]["status"],
            row["tools"]["agentlint"]["checks_below_1"]
            if row["tools"]["agentlint"]["status"] == "completed"
            else row["tools"]["agentlint"]["status"]]
           for row in per_repo],
          ["repo", "files", "ours", "ours/千文件", "score", "grade", "gitleaks",
           "semgrep", "skillspector", "agentlint checks<1"]),
    "",
    "## 分数分布（§5.2 百分位占位）",
    "",
    f"n={len(scores)}（{len(scores)}/{len(repos)}，未完成仓见上）。排序分数 {scores}。",
    f"中位 {score_dist['median']}，均值 {score_dist['mean']}，等级 {score_dist['grades']}，"
    f"nearest-rank 百分位 {score_dist['percentiles_nearest_rank']}"
    "（p50 与中位定义不同：p50 取排序第 ceil(0.5n) 个，中位取中间两数均值）。",
    "便利样本（公开仓、按 harness 类型分层），不是总体常模。",
    "",
    "## Secret 重叠（file:line，两工具都完成的仓内）",
    "",
    f"```json\n{json.dumps(overlap, indent=1, ensure_ascii=False)}\n```",
    "",
    "## 处置成本分母更新（§7.12 占位）",
    "",
    f"旧分母（21 仓部分快照）107.3/千文件 → 冻结子集 **{new_rate}/千文件**"
    f"（{ours_total}/{ours_files}，{len(ours_repos)} 仓）。error+warning {o['error_warning_per_1000_files']}/千文件，"
    f"security {o['security_per_1000_files']}/千文件。",
    f"人工情景分钟/千文件：15s/条 {disposal['human_minutes_per_1000_files_scenario']['at_15s_per_finding']}，"
    f"30s/条 {disposal['human_minutes_per_1000_files_scenario']['at_30s_per_finding']}，"
    f"60s/条 {disposal['human_minutes_per_1000_files_scenario']['at_60s_per_finding']}。"
    f"模型 proxy 按率线性缩放（×{disposal['model_proxy_minutes_scaled_linearly']['scale_factor_vs_partial']}）："
    f"DeepSeek {disposal['model_proxy_minutes_scaled_linearly']['deepseek_from_10.2']} 分钟，"
    f"Qwen {disposal['model_proxy_minutes_scaled_linearly']['qwen_from_16.5']} 分钟"
    "（59 条标签来自旧快照总体，未从本冻结重抽）。",
    "",
    "## Caveats",
    "",
] + [f"- {c}" for c in frozen["caveats"]] + [""]
with open(os.path.join(OUT, "frozen_whole_workspace_report.md"), "w") as f:
    f.write("\n".join(md))

print("present", integrity["present_cells"], "/130  parse_failures", len(parse_failures),
      " mismatches", len(integrity["detail_vs_by_field_mismatches"]),
      " recount_mismatches", len(recount_mismatch))
print("ours", len(ours_repos), "repos", ours_files, "files", ours_total, "findings", new_rate, "/1k")
print({t: (tool_summary[t]["repos_completed"],
           tool_summary[t].get("findings_completed_repos", tool_summary[t].get("checks_below_1")))
       for t in TOOLS})
print("scores n", len(scores), "median", score_dist["median"],
      score_dist["percentiles_nearest_rank"], score_dist["grades"])

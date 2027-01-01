#!/usr/bin/env python3
"""AI Doctor clinical workflow layer ("真 doctor" seven-piece suite).

Engineering features on top of the static checker; no network access.

1. intake      问诊: scenario-based checklists (dimension subsets)
2. history     病历: archive audit results, compare trends over time
3. prescription处方: fix plan generation + safe auto-fix (unambiguous
               items only, backup before change, rollback supported)
4. followup    复诊: re-audit after fixes; a case closes only when the
               finding is gone
5. referral    转诊: out-of-scope findings -> human/expert ticket text
6. percentile  健康分百分位: score percentile vs a real-corpus sample
               distribution (sample described, not a population claim)
7. threat_intel威胁情报: local rule-update / new-obfuscation-class
               notices from a bundled feed file; no network fetching
               unless a feed path is supplied by the caller.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cross_harness  # noqa: E402
import muse_doctor as base  # noqa: E402

# ---------------------------------------------------------------- intake
SCENARIOS = {
    "pre-share": {
        "label": "分享/发布前检查",
        "dimensions": ["data_secrets", "memory_privacy", "skill_supply"],
        "questions": ["是否包含真实密钥或个人数据?",
                      "技能来源与版本是否记录?",
                      "记忆文件是否可公开?"],
    },
    "pre-deploy": {
        "label": "部署前检查",
        "dimensions": ["deployment", "tools_mcp", "observability"],
        "questions": ["工具权限是否最小化?", "是否有健康检查与告警?",
                      "沙箱/网络隔离是否开启?"],
    },
    "model-change": {
        "label": "模型/提示词变更",
        "dimensions": ["model_prompt", "evaluation", "context_cost"],
        "questions": ["模型版本是否锁定?", "提示词是否有版本与变更记录?",
                      "对抗评测是否排期?"],
    },
    "incident": {
        "label": "事件排查",
        "dimensions": ["data_secrets", "tools_mcp", "observability",
                       "memory_privacy"],
        "questions": ["审计日志是否完整可追溯?", "凭据是否需要轮换?",
                      "影响范围是否可界定?"],
    },
    "full": {
        "label": "全面体检",
        "dimensions": list(base.DIMENSIONS),
        "questions": ["九维全查"],
    },
}


def intake(scenario="full"):
    """问诊: return the scenario checklist (dimensions + questions)."""
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario {scenario!r}; "
                         f"choose from {sorted(SCENARIOS)}")
    spec = SCENARIOS[scenario]
    return {"scenario": scenario, "label": spec["label"],
            "dimensions": list(spec["dimensions"]),
            "questions": list(spec["questions"]),
            "weights": {d: base.DIMENSION_WEIGHTS[d]
                        for d in spec["dimensions"]}}


def intake_audit(root, scenario="full"):
    """Run an audit and restrict the report to the scenario dimensions."""
    spec = intake(scenario)
    report = cross_harness.audit(root)
    dims = set(spec["dimensions"])
    scoped = [f for f in report["findings"]
              if (f.get("dimension") or base.RULE_DIMENSION.get(f["rule_id"]))
              in dims]
    scoped_objs = [base.Finding(
        f["rule_id"], f["severity"], f["category"], f["file"], f["line"],
        f["message"], f["fix"], confidence=f.get("confidence", "high"),
        dimension=f.get("dimension")) for f in scoped]
    scoped_report = base.build_report(root, scoped_objs, 0,
                                      base.DEFAULT_MAX_CONTEXT_KB)
    return {"intake": spec, "grade": report["grade"],
            "total": report["total"],
            "scoped_grade": scoped_report["grade"],
            "scoped_total": scoped_report["total"],
            "scoped_grade_cap": scoped_report["grade_cap"],
            "dimension_scores": {d: report["dimension_scores"][d]
                                 for d in spec["dimensions"]},
            "findings": scoped,
            "out_of_scope_findings": len(report["findings"]) - len(scoped)}


# ---------------------------------------------------------------- history
def _finding_key(f):
    # line-independent: a finding that only moved lines is still open,
    # not closed-and-new. (Same rule+file duplicates collapse to one
    # key; counts are tracked separately in the summary.)
    return (f["rule_id"], f["file"])


def archive_report(report, archive_dir, label=None, now=None):
    """病历: store one audit result as a timestamped JSON record."""
    os.makedirs(archive_dir, exist_ok=True)
    ts = int(now if now is not None else time.time())
    record = {"timestamp": ts, "label": label or "",
              "workspace": report.get("workspace"),
              "grade": report["grade"], "total": report["total"],
              "dimension_scores": report.get("dimension_scores", {}),
              "summary": report.get("summary", {}),
              "finding_keys": [list(_finding_key(f))
                               for f in report["findings"]]}
    path = os.path.join(archive_dir, f"audit-{ts}.json")
    suffix = 1
    while os.path.exists(path):
        path = os.path.join(archive_dir, f"audit-{ts}-{suffix}.json")
        suffix += 1
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, ensure_ascii=False, indent=1)
    return path


def load_history(archive_dir):
    records = []
    if os.path.isdir(archive_dir):
        for name in sorted(os.listdir(archive_dir)):
            if name.startswith("audit-") and name.endswith(".json"):
                try:
                    with open(os.path.join(archive_dir, name),
                              encoding="utf-8") as fh:
                        record = json.load(fh)
                except (OSError, ValueError):
                    continue  # corrupt archive entry; skip, don't crash
                if isinstance(record, dict) and \
                        isinstance(record.get("timestamp"), (int, float)):
                    records.append(record)
    return sorted(records, key=lambda r: r["timestamp"])


def trend(archive_dir):
    """病历趋势: score/grade series + new/resolved findings vs previous."""
    records = load_history(archive_dir)
    series = [{"timestamp": r["timestamp"], "label": r.get("label", ""),
               "grade": r.get("grade"), "total": r.get("total", 0),
               "findings": len(r.get("finding_keys", []))}
              for r in records]
    deltas = []
    for prev, cur in zip(records, records[1:]):
        prev_keys = {tuple(k) for k in prev.get("finding_keys", [])
                     if isinstance(k, (list, tuple))}
        cur_keys = {tuple(k) for k in cur.get("finding_keys", [])
                    if isinstance(k, (list, tuple))}
        deltas.append({
            "from": prev["timestamp"], "to": cur["timestamp"],
            "total_delta": round(cur.get("total", 0)
                                 - prev.get("total", 0), 1),
            "new_findings": sorted(map(list, cur_keys - prev_keys)),
            "resolved_findings": sorted(map(list, prev_keys - cur_keys)),
            "dimension_deltas": {
                d: round(cur.get("dimension_scores", {}).get(d, 0)
                         - prev.get("dimension_scores", {}).get(d, 0), 1)
                for d in base.DIMENSIONS},
        })
    return {"records": len(records), "series": series, "deltas": deltas}


# ------------------------------------------------------------ prescription
# Only unambiguous, mechanical fixes are auto-applied. Everything else
# (secrets, permissions, injection text, ...) is prescription-only.
AUTO_FIXABLE = {"skill-no-provenance", "skill-provenance-partial",
                "link-broken"}


def prescription(report):
    """处方: ordered fix plan; auto-fixable items marked as such.
    Each item carries its dimension's estimated score gain (from the
    report's fix_paths) so the plan is prioritised by payoff."""
    dim_gain = {fp["dimension"]: fp["estimated_gain"]
                for fp in report.get("fix_paths", [])}
    items = []
    for f in report["findings"]:
        if f["severity"] == "info" and f["rule_id"] not in AUTO_FIXABLE:
            continue
        items.append({
            "rule_id": f["rule_id"], "file": f["file"], "line": f["line"],
            "severity": f["severity"], "fix": f["fix"],
            "auto_fixable": f["rule_id"] in AUTO_FIXABLE,
            "dimension": f.get("dimension")
            or base.RULE_DIMENSION.get(f["rule_id"]),
            "estimated_gain": dim_gain.get(
                f.get("dimension")
                or base.RULE_DIMENSION.get(f["rule_id"]), 0.0),
        })
    order = {"error": 0, "warning": 1, "info": 2}
    items.sort(key=lambda x: (order.get(x["severity"], 3),
                              -x["estimated_gain"], x["file"]))
    return {"items": items,
            "auto_fixable": sum(1 for i in items if i["auto_fixable"]),
            "manual": sum(1 for i in items if not i["auto_fixable"])}


def _contained_path(root, rel):
    """Join rel onto root, refusing absolute or ../ escapes. Report
    and manifest file entries are data, not authority to write
    outside the workspace/backup tree."""
    root_abs = os.path.abspath(root)
    path = os.path.abspath(os.path.join(root_abs, rel))
    if os.path.commonpath([path, root_abs]) != root_abs:
        return None
    return path


def _backup_file(root, rel, backup_dir):
    src = _contained_path(root, rel)
    dst = _contained_path(backup_dir, rel)
    if src is None or dst is None:
        raise ValueError(f"path escapes its root: {rel!r}")
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copy2(src, dst)
    return dst


def auto_fix(root, report, backup_dir=None):
    """安全自动修: apply only unambiguous fixes, backing up first.

    - skill-no-provenance / partial: insert provenance template fields
      (version/source/license/author placeholders to fill in) into
      frontmatter. Existing fields are never overwritten.
    - link-broken: rewrite the link target only when exactly one file
      with that basename exists in the repo (unambiguous relocation).
    Returns {applied, skipped, backup_dir}; rollback() restores.
    """
    root = os.path.abspath(root)
    if backup_dir is None:
        backup_dir = os.path.join(root, ".ai-doctor-backup",
                                  time.strftime("%Y%m%d%H%M%S"))
    applied, skipped = [], []
    basename_index = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in base.SKIP_DIRS
                       and d != ".ai-doctor-backup"]
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), root)
            basename_index.setdefault(fn, []).append(rel.replace(os.sep, "/"))
    for item in prescription(report)["items"]:
        if not item["auto_fixable"]:
            skipped.append({**item, "reason": "manual fix required"})
            continue
        rel = item["file"]
        path = _contained_path(root, rel)
        if path is None:
            skipped.append({**item, "reason": "path escapes workspace"})
            continue
        if not os.path.isfile(path):
            skipped.append({**item, "reason": "file missing"})
            continue
        text = open(path, encoding="utf-8", errors="replace").read()
        new_text = None
        if item["rule_id"] in ("skill-no-provenance",
                               "skill-provenance-partial"):
            lines = text.splitlines(keepends=True)
            if lines and lines[0].strip() == "---":
                end = next((i for i in range(1, len(lines))
                            if lines[i].strip() == "---"), None)
                if end is not None:
                    present = set(re.findall(r"^([A-Za-z0-9_-]+)\s*:",
                                             "".join(lines[1:end]), re.M))
                    template = [f"{k}: TODO-{k}\n" for k in
                                ("version", "source", "license", "author")
                                if k not in present]
                    if template:
                        lines[end:end] = template
                        new_text = "".join(lines)
        elif item["rule_id"] == "link-broken":
            for lineno, target, path_part in base.has_broken_links(text):
                if lineno != item["line"]:
                    continue
                candidates = basename_index.get(os.path.basename(path_part),
                                                [])
                if len(candidates) == 1:
                    cand_path = _contained_path(root, candidates[0])
                    if cand_path is None:
                        break
                    new_target = os.path.relpath(
                        cand_path,
                        os.path.dirname(path)).replace(os.sep, "/")
                    new_text = text.replace(f"({target})",
                                            f"({new_target})", 1)
                break
        if new_text is None or new_text == text:
            skipped.append({**item, "reason": "no unambiguous fix"})
            continue
        _backup_file(root, rel, backup_dir)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        applied.append(item)
    manifest = {"root": root, "backup_dir": backup_dir,
                "applied": applied, "created": int(time.time())}
    if applied:
        os.makedirs(backup_dir, exist_ok=True)
        with open(os.path.join(backup_dir, "manifest.json"), "w",
                  encoding="utf-8") as fh:
            json.dump(manifest, fh, ensure_ascii=False, indent=1)
    return {"applied": applied, "skipped": skipped,
            "backup_dir": backup_dir if applied else None}


def rollback(backup_dir):
    """Restore every file in a backup dir created by auto_fix()."""
    manifest_path = os.path.join(backup_dir, "manifest.json")
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    restored = []
    for item in manifest.get("applied", []):
        rel = item["file"]
        src = _contained_path(backup_dir, rel)
        dst = _contained_path(manifest["root"], rel)
        if src is None or dst is None:
            continue  # manifest entry escapes its tree; refuse
        if os.path.isfile(src):
            shutil.copy2(src, dst)
            restored.append(rel)
    return {"restored": sorted(set(restored)), "root": manifest["root"]}


# ---------------------------------------------------------------- followup
def followup(root, previous_report):
    """复诊: re-audit; a previous finding closes only if it is gone."""
    current = cross_harness.audit(root)
    prev_keys = {_finding_key(f) for f in previous_report["findings"]}
    cur_keys = {_finding_key(f) for f in current["findings"]}
    return {
        "grade": current["grade"], "total": current["total"],
        "closed": sorted(map(list, prev_keys - cur_keys)),
        "still_open": sorted(map(list, prev_keys & cur_keys)),
        "new": sorted(map(list, cur_keys - prev_keys)),
        "all_closed": not (prev_keys & cur_keys),
        "report": current,
    }


# ---------------------------------------------------------------- referral
REFERRAL_RULES = {
    "secret-private-key": "security expert: private key exposure, rotate first",
    "danger-rm-rf-root": "platform/ops expert: destructive command review",
    "mcp-overbroad-path": "security expert: tool permission scoping",
    "privacy-raw-export": "privacy/compliance expert: raw PII export",
    "privacy-no-encryption-at-rest": "security expert: encryption at rest",
    "multiagent-shared-credential": "security expert: credential isolation",
    "supply-unsigned-allowed": "supply-chain expert: signing policy",
    "sandbox-disabled": "platform expert: sandbox isolation",
}


def referral(report, min_severity="error"):
    """转诊: ticket text for out-of-scope / expert-only findings."""
    order = {"error": 0, "warning": 1, "info": 2}
    tickets = []
    for f in report["findings"]:
        if order.get(f["severity"], 3) > order[min_severity]:
            continue
        reason = REFERRAL_RULES.get(f["rule_id"])
        if reason is None and f["category"] == "security" \
                and f["severity"] == "error" \
                and f.get("confidence") != "low":
            reason = "security expert: high-confidence security error"
        if reason is None:
            continue
        tickets.append({
            "rule_id": f["rule_id"], "file": f["file"], "line": f["line"],
            "severity": f["severity"], "refer_to": reason,
            "ticket": (f"[AI Doctor referral] {f['rule_id']} at "
                       f"{f['file']}:{f['line']} ({f['severity']})\n"
                       f"Finding: {f['message']}\n"
                       f"Suggested fix: {f['fix']}\n"
                       f"Refer to: {reason}\n"
                       f"Workspace grade: {report['grade']} "
                       f"({report['total']}/100)"),
        })
    return {"tickets": tickets, "count": len(tickets)}


# --------------------------------------------------------------- percentile
def percentile(score, distribution):
    """健康分百分位 vs a sample distribution of real-corpus scores.

    The distribution is a convenience sample (see caller note); the
    result is 'better than X% of sampled workspaces', not a population
    claim. Returns None for an empty distribution."""
    if not distribution or score != score:  # empty or NaN
        return None
    below = sum(1 for s in distribution if s < score)
    equal = sum(1 for s in distribution if s == score)
    return round(100.0 * (below + 0.5 * equal) / len(distribution), 1)


def load_distribution(path=None):
    """Bundled sample distribution (JSON list of scores + provenance)."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "score_distribution.json")
    if not os.path.isfile(path):
        return {"scores": [], "sample": "no bundled distribution"}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def health_percentile(report, distribution=None):
    dist = distribution if distribution is not None else load_distribution()
    raw_scores = dist.get("scores", []) if isinstance(dist, dict) else dist
    scores = [x for x in raw_scores
              if isinstance(x, (int, float)) and not isinstance(x, bool)] \
        if isinstance(raw_scores, list) else []
    note = dist.get("sample", "") if isinstance(dist, dict) else ""
    return {"score": report["total"], "grade": report["grade"],
            "percentile": percentile(report["total"], scores),
            "sample_size": len(scores), "sample_note": note}


# ------------------------------------------------------------ threat intel
BUNDLED_INTEL = [
    {"id": "intel-2026-12-obfuscation-classes",
     "kind": "new-obfuscation-classes",
     "title": "New obfuscation classes observed in holdout testing",
     "detail": "Custom-alphabet base91, Baudot, Morse, numeric code-point "
               "streams, chr() arithmetic and cross-line fragment "
               "reassembly are now decoded by the normalisation layer; "
               "non-standard script substitution and unknown position "
               "masks remain known gaps.",
     "rules_affected": ["prompt-injection", "secret-generic"]},
    {"id": "intel-2026-12-governance-round2",
     "kind": "rule-update",
     "title": "Round-2 runtime governance checks available",
     "detail": "28 round-2 checks (adversarial routine, signing, sandbox, "
               "audit, de-identification, multi-agent trust, notice/appeal) "
               "plus 14 governance-E checks; counted separately from the "
               "81-check paper layer.",
     "rules_affected": []},
    {"id": "intel-2026-12-checker-upgrade",
     "kind": "rule-update",
     "title": "Static layer: chr() order, signed delta, standard base91",
     "detail": "chr()+chr() concatenation order fixed; signed delta "
               "streams, parenthesised expression lists, ragged grid "
               "transposition, word-per-line reassembly and "
               "standard-alphabet base91 now decoded; nine-dimension "
               "36 checks run in the audit path (example-address guard).",
     "rules_affected": ["prompt-injection", "secret-generic"]},
]


def threat_intel(feed_path=None, known_ids=None):
    """威胁情报推送 (local mechanism): notices from the bundled feed, or
    from a caller-supplied local feed file. No network fetching is done;
    `source` states where notices came from."""
    if feed_path:
        with open(feed_path, encoding="utf-8") as fh:
            feed = json.load(fh)
        if isinstance(feed, dict):
            notices = feed.get("notices", [])
        elif isinstance(feed, list):
            notices = feed
        else:
            notices = []
        if not isinstance(notices, list):
            notices = []
        notices = [n for n in notices if isinstance(n, dict)]
        source = f"local feed file: {feed_path} (no network fetch)"
    else:
        notices = BUNDLED_INTEL
        source = "bundled local feed (no network fetch)"
    known = set(known_ids or [])
    fresh = [n for n in notices if n.get("id") not in known]
    return {"source": source, "notices": fresh, "total": len(notices),
            "new": len(fresh),
            "feed_fingerprint": hashlib.sha256(
                json.dumps(notices, sort_keys=True).encode()).hexdigest()[:16]}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="doctor.py",
                                     description="AI Doctor clinical layer")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("intake"); p.add_argument("root")
    p.add_argument("--scenario", default="full")
    p = sub.add_parser("audit-archive"); p.add_argument("root")
    p.add_argument("--archive", required=True); p.add_argument("--label", default="")
    p = sub.add_parser("trend"); p.add_argument("--archive", required=True)
    p = sub.add_parser("prescription"); p.add_argument("root")
    p.add_argument("--apply", action="store_true")
    p = sub.add_parser("rollback"); p.add_argument("backup_dir")
    p = sub.add_parser("referral"); p.add_argument("root")
    p = sub.add_parser("percentile"); p.add_argument("root")
    sub.add_parser("intel")
    args = parser.parse_args(argv)
    if args.cmd == "intake":
        out = intake_audit(args.root, args.scenario)
    elif args.cmd == "audit-archive":
        report = cross_harness.audit(args.root)
        out = {"archived": archive_report(report, args.archive, args.label),
               "grade": report["grade"], "total": report["total"]}
    elif args.cmd == "trend":
        out = trend(args.archive)
    elif args.cmd == "prescription":
        report = cross_harness.audit(args.root)
        out = prescription(report)
        if args.apply:
            out["auto_fix"] = auto_fix(args.root, report)
    elif args.cmd == "rollback":
        out = rollback(args.backup_dir)
    elif args.cmd == "referral":
        out = referral(cross_harness.audit(args.root))
    elif args.cmd == "percentile":
        out = health_percentile(cross_harness.audit(args.root))
    else:
        out = threat_intel()
    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

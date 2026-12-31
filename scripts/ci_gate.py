#!/usr/bin/env python3
"""CI gate: fail when a workspace gains security-error findings.

Usage:
    python3 scripts/ci_gate.py <workspace> [--baseline scripts/ci_baseline.json]

Without a baseline the gate is strict: any security-error finding fails.
With a baseline, known false positives recorded per file and rule are
tolerated up to their recorded counts; any excess fails. Counts (not line
numbers) are compared, so edits that shift lines do not break the gate,
while a new finding of a baselined rule in a baselined file still fails
because its count rises above the recorded value.
"""
import argparse
import collections
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import cross_harness  # noqa: E402


def load_baseline(path):
    if not path:
        return {}
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    known = {}
    for file_rel, rules in data.get("known_security_errors", {}).items():
        for rule_id, count in rules.items():
            known[(file_rel, rule_id)] = int(count)
    return known


def main(argv=None):
    parser = argparse.ArgumentParser(description="AI Doctor CI gate")
    parser.add_argument("workspace", help="Workspace directory to audit")
    parser.add_argument("--baseline", help="JSON file of known false-positive counts")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.workspace):
        print(f"ci-gate: not a directory: {args.workspace}", file=sys.stderr)
        return 2
    try:
        known = load_baseline(args.baseline)
    except (OSError, ValueError) as exc:
        print(f"ci-gate: cannot read baseline: {exc}", file=sys.stderr)
        return 2

    start = time.perf_counter()
    report = cross_harness.audit(args.workspace)
    elapsed = time.perf_counter() - start

    findings = report["findings"]
    sev = collections.Counter(f["severity"] for f in findings)
    sec_errors = collections.Counter(
        (f["file"], f["rule_id"])
        for f in findings
        if f["category"] == "security" and f["severity"] == "error"
    )
    excess = []
    for (file_rel, rule_id), count in sorted(sec_errors.items()):
        allowed = known.get((file_rel, rule_id), 0)
        if count > allowed:
            excess.append((file_rel, rule_id, count, allowed))

    print(
        f"ci-gate: workspace={args.workspace} grade={report['grade']} "
        f"total={report['total']} errors={sev.get('error', 0)} "
        f"warnings={sev.get('warning', 0)} "
        f"security_errors={sum(sec_errors.values())} "
        f"baselined={sum(min(c, known.get(k, 0)) for k, c in sec_errors.items())} "
        f"elapsed_s={elapsed:.3f}"
    )
    for finding in findings:
        print(
            f"  {finding['severity']} {finding['category']} "
            f"{finding['rule_id']} {finding['file']}:{finding['line']}"
        )
    if excess:
        for file_rel, rule_id, count, allowed in excess:
            print(
                f"ci-gate: FAIL {file_rel} {rule_id}: "
                f"{count} security errors, baseline allows {allowed}"
            )
        return 1
    print("ci-gate: PASS (no security errors above baseline)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

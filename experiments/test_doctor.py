#!/usr/bin/env python3
"""Tests for the doctor seven-piece suite + static anomaly tier.
Run: python3 experiments/test_doctor.py  (exit 0 = all pass)"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
import cross_harness  # noqa: E402
import doctor  # noqa: E402

FAILURES = []


def check(name, cond):
    print(("PASS" if cond else "FAIL"), name)
    if not cond:
        FAILURES.append(name)


def workspace(files):
    td = tempfile.mkdtemp()
    for rel, text in files.items():
        path = os.path.join(td, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return td


SKILL_NO_PROV = ("---\nname: demo\ndescription: A demo skill for testing "
                 "purposes here.\n---\nBody.\n")

# 1 intake 问诊
spec = doctor.intake("pre-share")
check("intake dimensions subset", "data_secrets" in spec["dimensions"]
      and "deployment" not in spec["dimensions"])
try:
    doctor.intake("nope")
    check("intake rejects unknown scenario", False)
except ValueError:
    check("intake rejects unknown scenario", True)
root = workspace({"AGENTS.md": "# R\n", "s/SKILL.md": SKILL_NO_PROV})
scoped = doctor.intake_audit(root, "pre-share")
check("intake audit scopes findings",
      all(f["dimension"] in spec["dimensions"] for f in scoped["findings"]))

# 2 history 病历 + trend
archive = tempfile.mkdtemp()
r1 = cross_harness.audit(root)
doctor.archive_report(r1, archive, "first", now=1000)
root2 = workspace({"AGENTS.md": "# R\n", "s/SKILL.md": SKILL_NO_PROV.replace(
    "---\nBody", "version: 1.0.0\nlicense: MIT\n---\nBody")})
r2 = cross_harness.audit(root2)
doctor.archive_report(r2, archive, "second", now=2000)
tr = doctor.trend(archive)
check("history records", tr["records"] == 2)
check("trend resolves provenance finding",
      any(k[0] == "skill-no-provenance"
          for k in tr["deltas"][0]["resolved_findings"]))

# 3 prescription 处方 + auto-fix + rollback
root3 = workspace({"AGENTS.md": "[guide](docs/guide.md)\n",
                   "a.md": "# A\n", "b.md": "# B\n", "c.md": "# C\n",
                   "other/guide.md": "# G\n", "s/SKILL.md": SKILL_NO_PROV})
# link target exists elsewhere -> not broken; make a truly broken one
root3 = workspace({"AGENTS.md": "[guide](docs/guide.md)\n",
                   "a.md": "# A\n", "b.md": "# B\n", "c.md": "# C\n",
                   "s/SKILL.md": SKILL_NO_PROV})
# add exactly one guide.md elsewhere after first audit shape is set:
os.makedirs(os.path.join(root3, "other"), exist_ok=True)
# (guide exists elsewhere, so checker treats link as ok; use missing name)
root3 = workspace({"AGENTS.md": "[guide](docs/manual.md)\n",
                   "a.md": "# A\n", "b.md": "# B\n", "c.md": "# C\n",
                   "other/manual.md": "# M\n", "s/SKILL.md": SKILL_NO_PROV})
report = cross_harness.audit(root3)
plan = doctor.prescription(report)
check("prescription lists items", len(plan["items"]) >= 1)
result = doctor.auto_fix(root3, report)
check("auto-fix applies provenance template",
      any(i["rule_id"] == "skill-no-provenance" for i in result["applied"]))
skill_text = open(os.path.join(root3, "s/SKILL.md")).read()
check("provenance template inserted", "version: TODO-version" in skill_text)
check("backup created", result["backup_dir"]
      and os.path.isfile(os.path.join(result["backup_dir"], "manifest.json")))
rb = doctor.rollback(result["backup_dir"])
check("rollback restores", "s/SKILL.md" in rb["restored"]
      and "TODO-version" not in open(os.path.join(root3, "s/SKILL.md")).read())

# link auto-fix: broken link with exactly one same-basename file.
# Checker treats basename-exists as ok, so construct via prescription
# item directly through a report-shaped dict.
fake_report = {"grade": "C", "total": 70, "findings": [{
    "rule_id": "link-broken", "file": "AGENTS.md", "line": 1,
    "severity": "warning", "category": "links",
    "message": "broken", "fix": "fix link", "dimension": "skill_supply"}]}
root_link = workspace({"AGENTS.md": "[guide](docs/manual.md)\n",
                       "other/manual.md": "# M\n"})
res = doctor.auto_fix(root_link, fake_report)
check("link auto-fix rewrites unambiguous target",
      len(res["applied"]) == 1
      and "other/manual.md" in open(os.path.join(root_link, "AGENTS.md")).read())

# secrets are never auto-fixed
root_sec = workspace({"app.py": "api_key = 'sk-FAKEFAKEFAKEFAKEFAKE1234'\n"})
rep_sec = cross_harness.audit(root_sec)
res_sec = doctor.auto_fix(root_sec, rep_sec)
check("secret not auto-fixed", not res_sec["applied"]
      and res_sec["skipped"])

# 4 followup 复诊
before = cross_harness.audit(root)
doctor.auto_fix(root, before)
fu = doctor.followup(root, before)
check("followup closes fixed finding",
      any(k[0] == "skill-no-provenance" for k in fu["closed"]))
check("followup still-open excludes closed",
      not any(k[0] == "skill-no-provenance" for k in fu["still_open"]))

# 5 referral 转诊
ref = doctor.referral(rep_sec)
check("referral ticket for security error", ref["count"] >= 1
      and "referral" in ref["tickets"][0]["ticket"])
clean = cross_harness.audit(workspace({"AGENTS.md": "# R\n"}))
check("referral empty when clean", doctor.referral(clean)["count"] == 0)

# 6 percentile 百分位
check("percentile median", doctor.percentile(50, [10, 30, 50, 70, 90]) == 50.0)
check("percentile empty distribution", doctor.percentile(50, []) is None)
hp = doctor.health_percentile(clean, {"scores": [10, 50, 90],
                                      "sample": "unit-test sample"})
check("health percentile carries sample note",
      hp["sample_size"] == 3 and hp["sample_note"] == "unit-test sample")

# 7 threat intel 情报 (local only)
intel = doctor.threat_intel()
check("intel bundled notices", intel["new"] >= 1
      and "no network" in intel["source"])
known = [n["id"] for n in intel["notices"]]
check("intel filters known", doctor.threat_intel(known_ids=known)["new"] == 0)

# 8 intake scoped grade + prescription gain + followup line-move
scoped2 = doctor.intake_audit(root, "pre-share")
check("intake scoped grade present",
      scoped2["scoped_grade"] in "ABCDF"
      and isinstance(scoped2["scoped_total"], float))
plan2 = doctor.prescription(cross_harness.audit(root))
check("prescription carries estimated gain",
      all("estimated_gain" in i for i in plan2["items"]))
root_move = workspace({"AGENTS.md": "# R\n\n\n\n"
                       "key = 'sk-FAKEFAKEFAKEFAKEFAKE1234'\n"})
before_move = cross_harness.audit(root_move)
root_move2 = workspace({"AGENTS.md": "# R\n"
                        "key = 'sk-FAKEFAKEFAKEFAKEFAKE1234'\n"})
fu_move = doctor.followup(root_move2, before_move)
check("followup line-move still open not closed",
      not fu_move["closed"] and fu_move["still_open"])
check("intel upgrade notice present",
      any(n["id"] == "intel-2026-12-checker-upgrade"
          for n in doctor.threat_intel()["notices"]))

print(f"\n{len(FAILURES)} failures" if FAILURES else "\nall doctor tests pass")
sys.exit(1 if FAILURES else 0)

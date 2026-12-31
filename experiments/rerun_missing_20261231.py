#!/usr/bin/env python3
"""补跑 A路缺失/未完成 cell (2026-12-31), 同 run_real_workspace.py 口径.

- 补跑前核 checker 源码 sha256 前缀与冻结版 (real-raw/build_frozen.py 记录) 一致,
  不一致直接停.
- 只跑命令行给定的 tool:repo cell; 每 cell 独立子进程, 父进程设超时上限:
  ours 1800s (原 runner 无上限, 此为补跑保护上限), semgrep/skillspector 内部
  900s + 120s 解析宽限, agentlint 内部 300s + 60s, gitleaks 内部 300s + 60s.
- 超时/异常时写入同字段 cell: timeout=true (ours 额外带 timeout/exit_code 字段),
  findings=None (不假装 0 findings), detail=[]; agentlint 超时 checks 计数为 0
  且 timeout=true, freeze 按 timeout 剔除.
- 原子写: 先写 .tmp 再 os.replace, 中途被杀不留半截 JSON.
用法: rerun_missing_20261231.py [--workers N] tool:repo [tool:repo ...]
"""
import hashlib, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor, as_completed

EXP = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, EXP)
import run_real_workspace as R

EXPECTED_SHA_PREFIX = {
    "cross_harness.py": "a8b51cfb",
    "doctor.py": "c8a0903d",
    "extension_checks.py": "ca1bddb7",
    "muse_doctor.py": "82460a5e",
}
SRC = os.environ.get(
    "AI_DOCTOR_SRC",
    os.path.join(os.path.dirname(EXP), "src"))
# Note: run_real_workspace.py, the real-raw/ cells and the real-repos/
# clones are not published in this repository (aggregate results only,
# see results/frozen_whole_workspace.json); this script is kept for
# provenance and needs those local artefacts to rerun.
PARENT_CAP = {"ours": 1800, "semgrep": 1020, "skillspector": 1020,
              "agentlint": 360, "gitleaks": 360}


def check_hashes():
    for name, prefix in EXPECTED_SHA_PREFIX.items():
        h = hashlib.sha256(open(os.path.join(SRC, name), "rb").read()).hexdigest()
        print(f"sha256 {name} {h} expected_prefix={prefix} match={h.startswith(prefix)}", flush=True)
        if not h.startswith(prefix):
            raise SystemExit(f"HASH MISMATCH {name}: {h} != {prefix}... 停下不补跑")


def timeout_cell(tool, secs, note):
    base = {"tool": {"ours": "ai_doctor_ours"}.get(tool, tool),
            "timeout": True, "exit_code": None, "seconds": round(secs, 2),
            "error": note}
    if tool == "ours":
        return {**base, "findings": None, "by_rule": {}, "by_category": {},
                "by_severity": {}, "harnesses_detected": None,
                "grade": None, "score": None, "detail": []}
    if tool == "agentlint":
        return {**base, "version": "1.1.13",
                "command": "agentlint check --project-dir <repo> --format jsonl",
                "checks_total": 0, "checks_below_1": 0, "checks_zero": 0,
                "mean_score": None, "by_dimension_below_1": {},
                "below_1_checks": [], "all_checks": [], "stderr_tail": ""}
    versions = {"semgrep": "1.190.0", "skillspector": "2.14.0", "gitleaks": "8.30.1"}
    commands = {"semgrep": "semgrep scan --config p/default --metrics=off --json <repo>",
                "skillspector": "skillspector scan <repo> --no-llm --format json",
                "gitleaks": "gitleaks detect --no-git --source <repo> --report-format json --redact"}
    cell = {**base, "version": versions[tool], "command": commands[tool],
            "findings": None, "by_rule": {}, "detail": [], "stderr_tail": ""}
    if tool == "semgrep":
        cell.update({"errors": None, "files_scanned": None})
    if tool == "skillspector":
        cell.update({"risk_assessment": None, "components": None,
                     "by_category": {}, "by_severity": {}})
    return cell


def normalize_timeout(tool, res):
    """内部 900/300s cap 触发时原 runner 写 findings=0 占位; 改 None 不假装真零."""
    if res.get("timeout") and tool != "agentlint":
        res = dict(res)
        res["findings"] = None
    return res


def run_one(tool, repo):
    cache = os.path.join(R.RAW, f"cell-{tool}-{R.tag(repo)}.json")
    tmp_out = cache + f".rerun{os.getpid()}.tmp.json"
    t0 = time.perf_counter()
    try:
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", tool, repo, tmp_out],
                           capture_output=True, text=True, timeout=PARENT_CAP[tool])
        secs = time.perf_counter() - t0
        if os.path.exists(tmp_out):
            res = normalize_timeout(tool, json.load(open(tmp_out)))
            os.remove(tmp_out)
        else:
            res = timeout_cell(tool, secs,
                               f"child exit {p.returncode} no output: {(p.stderr or '')[-400:]}")
            res["timeout"] = False
            res["exit_code"] = p.returncode
    except subprocess.TimeoutExpired:
        secs = time.perf_counter() - t0
        res = timeout_cell(tool, secs, f"parent cap {PARENT_CAP[tool]}s exceeded")
        if os.path.exists(tmp_out):
            os.remove(tmp_out)
    tmp = cache + ".tmp"
    json.dump(res, open(tmp, "w"), indent=1)
    os.replace(tmp, cache)
    n = res.get("findings", res.get("checks_below_1"))
    print(f"done {tool} {repo} findings={n} secs={res.get('seconds')} "
          f"rc={res.get('exit_code')} timeout={res.get('timeout')} err={res.get('error','')}",
          flush=True)
    return tool, repo, res


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        _, _, tool, repo, tmp_out = sys.argv
        try:
            res = R.TOOLS[tool](repo)
        except Exception as ex:  # noqa: BLE001 - recorded in cell
            res = {"tool": tool, "error": R.scrub(repr(ex)), "findings": None}
        json.dump(res, open(tmp_out, "w"), indent=1)
        sys.exit(0)
    check_hashes()
    args = sys.argv[1:]
    workers = 1
    if args[:1] == ["--workers"]:
        workers = int(args[1]); args = args[2:]
    jobs = [tuple(a.split(":", 1)) for a in args]
    assert jobs, "no jobs"
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_one, t, r) for t, r in jobs]
        for f in as_completed(futs):
            f.result()
    print("ALL RERUN DONE", jobs, flush=True)

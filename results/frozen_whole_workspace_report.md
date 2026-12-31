# A路冻结报告 — 整仓审计 cell 核查与独立重算（2026-12-31）

复算脚本：`experiments/freeze_whole_workspace.py`（只读 `real-raw/cell-*.json` + `inventory.json`，并对 `real-repos/` 复数文件数）。机器可读版：`experiments/frozen_whole_workspace.json`；分数分布：`experiments/score_distribution.json`。

## 结论先行

- 语料 26 仓、28743 文件（除 .git，复数一致）。期望 cell 130 个，在盘 130 个，JSON 解析失败 0 个，detail 与 by_rule/by_category/by_severity 复算不一致 0 处。
- **ours 25/26 仓完成**，未完成/缺 ['pydantic/pydantic-ai']，合计 8614 文件（占语料 30.0%）。本冻结是 25 仓子集冻结，论文占位只能按此口径填。
- checker 源码 sha256（冻结时）：cross_harness.py a8b51cfb，doctor.py c8a0903d，extension_checks.py ca1bddb7，muse_doctor.py 82460a5e。
- ours（25 仓 / 20129 文件）：**2287 findings，113.62/千文件**；error+warning 1477（73.38/千文件），security 1616（80.28/千文件），secret-* 规则 1171。
- 分数分布（n=25）：中位 64.0，均值 62.54，nearest-rank 百分位 {'p0': 28.4, 'p10': 35.4, 'p25': 45.5, 'p50': 64.0, 'p75': 72.4, 'p90': 97.0, 'p100': 100.0}，等级 {'A': 4, 'D': 1, 'F': 20}。
- 本冻结总体**没有**抽样 FP 率：`manual_review.json` 评的是已被取代的 3771 条优化前总体，不能挪用。竞品 finding 也未做 TP/FP 裁定。

## Cell 完整性

| 工具 | 在盘/26 | 完成/26 | 缺 cell | 在盘但未完成 |
|---|---|---|---|---|
| ours | 26 | 25 | — | pydantic/pydantic-ai(error) |
| gitleaks | 26 | 26 | — | — |
| semgrep | 26 | 26 | — | — |
| skillspector | 26 | 19 | — | cloudflare/agents(timeout), mem0ai/mem0(timeout), google-gemini/gemini-cli(timeout), Graphify-Labs/graphify(timeout), D4Vinci/Scrapling(exit_code_2), openai/openai-agents-python(timeout), pydantic/pydantic-ai(timeout) |
| agentlint | 26 | 26 | — | — |

完成口径：ours 须 findings 非 null 且无 error/timeout（runner 异常写 error+findings=null）；gitleaks/semgrep/skillspector 须非 timeout、无 error、exit_code∈{0,1}（skillspector exit 1=有 issue，exit 2=execution_successful 为假/出错、报告虽写出也不算完成，负 exit_code=被杀）；agentlint 须非 timeout、exit_code∈{0,1}，其单位是 51 项检查中得分<1 的项数，不是 findings。timeout/error cell 汇总时剔除；补跑 timeout cell findings=null（旧 timeout cell findings=0 是占位，不是真零）。

字段口径（据 `run_real_workspace.py`，非盲信 build_*）：ours detail=[rule,category,severity,file,line]，score/grade 为 audit 报告 total/grade；gitleaks 8.30.1 `--no-git --redact`；semgrep 1.190.0 `p/default` 900s 上限；skillspector 2.14.0 `--no-llm` 900s 上限；agentlint 1.1.13。`build_final.py` 的 tot() 把缺 cell 当 0 却用 26 仓分母；`build_frozen.py`/`build_final2.py` 假设 ours 全部完成，有未完成 cell 时会崩或误算，其数字一律未采用。`all_cells.json` 是旧版 checker 的 ours-only 快照（合计 5646），已作废；`prev-ours-preopt/`（3771）与 `ours-stale-20261230-preB/` 为归档旧总体，不入冻结。

## 各工具完成子集（分母各算各的，不可直接比召回）

| 工具 | 完成仓 | 完成子集文件 | findings（agentlint 为 checks<1） | 每千文件 | 秒数合计（负载不一） |
|---|---|---|---|---|---|
| ours | 25 | 20129 | 2287 | 113.62 | 1325.0 |
| gitleaks | 26 | 28743 | 327 | 11.38 | 577.0 |
| semgrep | 26 | 28743 | 1531 | 53.27 | 6296.5 |
| skillspector | 19 | 7782 | 4561 | 586.1 | 7336.2 |
| agentlint | 26 | 28743 | 533 | —（检查项） | 1176.8 |

各工具完成数：ours 25/26, gitleaks 26/26, semgrep 26/26, skillspector 19/26, agentlint 26/26。skillspector 未完成集中在大仓，完成子集偏向小仓，其每千文件率与 ours/gitleaks 不可比。

## ours 25 仓明细

by_severity {'error': 892, 'info': 810, 'warning': 585}；by_category {'security': 1616, 'structure': 476, 'context': 111, 'links': 84}。
剔除 context-missing 后 2201；再剔除 skill-no-provenance 后 1850。按文件类 {'test_fixture': 737, 'harness_instruction': 586, 'docs_md': 463, 'code_config_other': 416, 'context_missing_virtual': 85}；security 按文件类 {'test_fixture': 736, 'code_config_other': 415, 'docs_md': 387, 'harness_instruction': 78}。

| rule | findings |
|---|---|
| secret-in-test-fixture | 607 |
| skill-no-provenance | 351 |
| secret-url-password | 299 |
| secret-generic | 249 |
| prompt-injection | 135 |
| anomaly-high-entropy | 124 |
| context-missing | 86 |
| link-broken | 84 |
| danger-remote-exec | 84 |
| skill-provenance-partial | 69 |
| skill-duplicate-name | 51 |
| danger-rm-rf-root | 32 |
| obs-log-secrets | 14 |
| context-duplicate-block | 14 |
| tool-shell-true | 12 |
| skill-unpinned-dep | 11 |
| secret-openai-key | 10 |
| context-oversized-instruction | 10 |
| sandbox-disabled | 9 |
| deploy-debug-on | 6 |
| secret-bearer-token | 4 |
| deploy-cors-wildcard | 2 |
| audit-trail-disabled | 2 |
| danger-base64-exec | 2 |
| privacy-redaction-off | 2 |
| memory-pii-email | 2 |
| sandbox-host-network | 2 |
| skill-name-invalid | 2 |
| danger-chmod-777 | 2 |
| supply-verify-disabled | 1 |
| notice-ai-disclosure-off | 1 |
| obs-no-alerting | 1 |
| skill-description-too-long | 1 |
| context-too-large | 1 |
| mcp-unpinned-package | 1 |
| secret-google-key | 1 |
| multiagent-unsigned-messages | 1 |
| secret-jwt | 1 |
| supply-image-no-digest | 1 |

| repo | files | ours | ours/千文件 | score | grade | gitleaks | semgrep | skillspector | agentlint checks<1 |
|---|---|---|---|---|---|---|---|---|---|
| agentsmd/agents.md | 62 | 5 | 80.65 | 97.0 | A | 0 | 0 | 6 | 18 |
| Blazity/next-enterprise | 98 | 8 | 81.63 | 91.7 | D | 0 | 18 | 63 | 19 |
| cloudflare/agents | 3254 | 148 | 45.48 | 42.1 | F | 3 | 175 | timeout | 21 |
| DietrichGebert/ponytail | 234 | 34 | 145.3 | 75.5 | F | 0 | 33 | 150 | 22 |
| wshobson/agents | 1254 | 252 | 200.96 | 34.2 | F | 3 | 4 | 498 | 15 |
| anthropics/skills | 484 | 42 | 86.78 | 64.9 | F | 0 | 5 | 223 | 28 |
| obra/superpowers | 239 | 31 | 129.71 | 64.0 | F | 1 | 11 | 211 | 20 |
| PatrickJS/awesome-cursorrules | 295 | 17 | 57.63 | 60.7 | F | 0 | 14 | 129 | 28 |
| sanjeed5/awesome-cursor-rules-mdc | 1150 | 67 | 58.26 | 53.3 | F | 1 | 0 | 242 | 19 |
| flyeric0212/cursor-rules | 44 | 1 | 22.73 | 99.4 | A | 0 | 0 | 0 | 28 |
| modelcontextprotocol/servers | 533 | 70 | 131.33 | 51.8 | F | 5 | 120 | 430 | 17 |
| ChromeDevTools/chrome-devtools-mcp | 450 | 35 | 77.78 | 72.4 | F | 2 | 32 | 200 | 13 |
| upstash/context7 | 689 | 89 | 129.17 | 52.9 | F | 44 | 89 | 513 | 26 |
| browser-use/browser-use | 144 | 49 | 340.28 | 45.5 | F | 7 | 26 | 412 | 17 |
| mem0ai/mem0 | 1843 | 275 | 149.21 | 28.4 | F | 45 | 274 | timeout | 22 |
| google-gemini/gemini-cli | 3089 | 303 | 98.09 | 35.4 | F | 15 | 99 | timeout | 20 |
| ciembor/agent-rules-books | 215 | 15 | 69.77 | 100.0 | A | 0 | 0 | 18 | 28 |
| dustinlyons/nixos-config | 36 | 9 | 250.0 | 91.4 | A | 0 | 10 | 52 | 20 |
| hoangnb24/repository-harness | 121 | 17 | 140.5 | 68.0 | F | 0 | 14 | 123 | 18 |
| Graphify-Labs/graphify | 1510 | 90 | 59.6 | 65.8 | F | 3 | 31 | timeout | 19 |
| D4Vinci/Scrapling | 704 | 260 | 369.32 | 56.0 | F | 13 | 53 | exit_code_2 | 29 |
| openai/openai-agents-python | 1947 | 285 | 146.38 | 36.0 | F | 10 | 87 | timeout | 13 |
| pydantic/pydantic-ai | 8614 | error | — | — | — | 131 | 298 | timeout | 17 |
| huggingface/smolagents | 136 | 73 | 536.76 | 67.8 | F | 0 | 14 | 155 | 19 |
| langchain-ai/langgraph | 714 | 66 | 92.44 | 67.6 | F | 43 | 63 | 389 | 17 |
| anthropics/claude-quickstarts | 884 | 46 | 52.04 | 41.6 | F | 1 | 61 | 747 | 20 |

## 分数分布（§5.2 百分位占位）

n=25（25/26，未完成仓见上）。排序分数 [28.4, 34.2, 35.4, 36.0, 41.6, 42.1, 45.5, 51.8, 52.9, 53.3, 56.0, 60.7, 64.0, 64.9, 65.8, 67.6, 67.8, 68.0, 72.4, 75.5, 91.4, 91.7, 97.0, 99.4, 100.0]。
中位 64.0，均值 62.54，等级 {'A': 4, 'D': 1, 'F': 20}，nearest-rank 百分位 {'p0': 28.4, 'p10': 35.4, 'p25': 45.5, 'p50': 64.0, 'p75': 72.4, 'p90': 97.0, 'p100': 100.0}（p50 与中位定义不同：p50 取排序第 ceil(0.5n) 个，中位取中间两数均值）。
便利样本（公开仓、按 harness 类型分层），不是总体常模。

## Secret 重叠（file:line，两工具都完成的仓内）

```json
{
 "gitleaks": {
  "repos_both_completed": 25,
  "ours_secret_rule_file_line_keys": 1171,
  "gitleaks_secret_file_line_keys": 165,
  "intersection_file_line": 67,
  "note": "keys are (repo,file,line) sets; duplicate rule/file/line rows in raw detail collapse, so key counts can be below raw finding counts for competitor tools"
 },
 "semgrep": {
  "repos_both_completed": 25,
  "ours_secret_rule_file_line_keys": 1171,
  "semgrep_secret_file_line_keys": 32,
  "intersection_file_line": 1,
  "note": "keys are (repo,file,line) sets; duplicate rule/file/line rows in raw detail collapse, so key counts can be below raw finding counts for competitor tools"
 }
}
```

## 处置成本分母更新（§7.12 占位）

旧分母（21 仓部分快照）107.3/千文件 → 冻结子集 **113.62/千文件**（2287/20129，25 仓）。error+warning 73.38/千文件，security 80.28/千文件。
人工情景分钟/千文件：15s/条 28.4，30s/条 56.8，60s/条 113.6。模型 proxy 按率线性缩放（×1.059）：DeepSeek 10.8 分钟，Qwen 17.5 分钟（59 条标签来自旧快照总体，未从本冻结重抽）。

## Caveats

- ours completed 25/26 repos (20129 of 28743 files); incomplete/missing: ['pydantic/pydantic-ai']. Every ours rate uses the completed-subset denominator; do not quote it as a 26-repo rate unless 25 == 26.
- Competitor totals cover different completed subsets (ours 25/26, gitleaks 26/26, semgrep 26/26, skillspector 19/26, agentlint 26/26). Semgrep and especially SkillSpector completed subsets may be biased toward smaller repos (timeouts/missing concentrate in large repos), so their per-1000-files rates are not comparable to ours or gitleaks.
- Scopes differ: gitleaks=secrets only, semgrep p/default=code SAST, skillspector=skill security (static), agentlint=quality checks, ours=instruction-file checker applied whole-repo. No ground truth exists on real repos; totals are magnitude/throughput evidence, not recall. Competitor per-finding TP/FP was not adjudicated.
- No sampled FP rate exists for this frozen ours population: manual_review.json judged the superseded 3771-finding pre-optimisation population. A new sample from the 2287 frozen findings is required before any whole-workspace FP claim.
- Timeout/error cells are excluded from completed subsets here; rerun timeout cells record findings=None (older timeout cells record findings=0 as a placeholder). Reading raw findings fields without the timeout/exit_code/error fields (as build_final.py tot() does) undercounts.
- Runtimes were measured under varying (parallel/sequential) load on a shared VM; order-of-magnitude only.
- Detail rows are sanitised (rule/category/severity/file/line); no secret values are recorded in cells or in this freeze.

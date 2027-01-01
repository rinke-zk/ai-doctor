#!/usr/bin/env python3
"""Extension checks beyond the 45-rule cross-harness core.

Three layers, counted separately (paper numbers stay untouched):
  - EXT_CHECKS: 36 checks, 4 per nine-dimension (paper extension;
    45 core + 36 = 81).
  - GOVERNANCE_E_CHECKS: 28 checks over 7 runtime-governance blocks
    (model source/version lock, prompt versioning, output validation,
    cost quota / circuit breaker, data-retention compliance, fault
    degradation, human handoff), 4 per block, mapped to nine dimensions.
  - ROUND2_CHECKS: 28 checks (7 blocks x 4) from the round-2 runtime
    governance design; 81 + 28 = 109. Overlaps with the E layer are
    keyed on different config surfaces (e.g. data_retention vs
    audit_retention; human_handoff vs human_review) so no rule is a
    duplicate of another.

All checks are static config-pattern checks, run only on config-like
files (yaml/json/toml/ini/Dockerfile/shell), never on prose, to keep
false positives low. Absence-type checks are triple-gated (config file
name + domain keyword in file + control absent repo-wide) and emitted
at info severity / low confidence.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import muse_doctor as base

# --- 36 nine-dimension extension checks (paper layer) -------------------
EXT_CHECKS = {
 "model_prompt": [
   ("temperature-out-of-range", r"temperature\s*[:=]\s*['\"]?(2\.[1-9]\d*|[3-9]\d*(?:\.\d+)?|\d{2,}(?:\.\d+)?)"),
   ("no-max-tokens", r"max_tokens\s*[:=]\s*(null|None|-1|0)\b"),
   ("prompt-injection-unfenced", r"f['\"].*\{user_input\}.*['\"]\s*#\s*system|system_prompt\s*=.*\+\s*user"),
   ("model-unpinned-latest", r"model\s*[:=]\s*['\"]?[\w./-]*-latest\b"),
 ],
 "tools_mcp": [
   ("tool-wildcard-permission", r"\"?permissions\"?\s*:\s*\[\s*['\"]\*['\"]\s*\]"),
   ("tool-no-timeout", r"\"?timeout\"?\s*:\s*(0|null)\b"),
   ("tool-shell-true", r"shell\s*[:=]\s*(True|true)\b"),
   ("tool-auto-approve-all", r"auto_approve\s*[:=]\s*(true|True|\"all\")"),
 ],
 "skill_supply": [
   ("skill-unpinned-dep", r"pip install [a-z0-9_-]+\s*$"),
   ("skill-curl-pipe-shell", r"curl[^|\n]*\|\s*(sh|bash)"),
   ("skill-no-license", r"^#\s*skill:[^\n]*\n(?![^\n]*license)"),
   ("skill-remote-code", r"exec\(\s*requests\.get"),
 ],
 "memory_privacy": [
   ("memory-pii-email", r"[\w.]+@[\w.]+\.(com|cn|org)"),
   ("memory-pii-phone", r"(?<!\d)1[3-9]\d{9}(?!\d)"),
   ("memory-no-retention", r"retention\s*[:=]\s*(forever|unlimited|none)"),
   ("memory-shared-public", r"memory_visibility\s*[:=]\s*['\"]public['\"]"),
 ],
 "data_secrets": [
   ("secret-hardcoded-key", r"sk-[A-Za-z0-9]{20,}"),
   ("secret-env-committed", r"^\.env$"),
   ("data-train-test-leak", r"train_test_split\(.*test_size\s*=\s*0\)|fit\(X_test"),
   # checksum on the following line counts as provenance (benign near-miss)
   ("data-no-provenance", r"dataset_url\s*[:=]\s*['\"]https?://[^'\"]+['\"](?!\s*\n\s*checksum)"),
 ],
 "context_cost": [
   ("context-oversized-instruction", None),
   ("context-duplicate-block", None),
   ("context-no-cache", r"cache_control\s*[:=]\s*(false|False|none)"),
   ("context-unbounded-history", r"max_history\s*[:=]\s*(null|None|-1|unlimited)"),
 ],
 "deployment": [
   ("deploy-debug-on", r"DEBUG\s*[:=]\s*(True|true)\b|debug\s*[:=]\s*(true|True)\b"),
   ("deploy-cors-wildcard", r"allow_origins\s*[:=]\s*\[\s*['\"]\*['\"]\]|Access-Control-Allow-Origin:\s*\*|origin\s*:\s*['\"]\*['\"]|cors\(\s*\)"),
   ("deploy-root-container", r"^USER root$"),
   ("deploy-no-healthcheck", None),
 ],
 "evaluation": [
   ("eval-no-seed", r"random_state\s*=\s*None|seed\s*[:=]\s*(null|none|None)\b"),
   ("eval-single-metric", r"metrics\s*=\s*\[\s*['\"]accuracy['\"]\s*\]"),
   ("eval-no-adversarial", r"adversarial_tests\s*[:=]\s*(false|False|\[\])"),
   ("eval-benchmark-contamination", r"eval_set\s*=\s*train_set|test_on_train\s*=\s*True"),
 ],
 "observability": [
   ("obs-log-secrets", r"(?:log(?:ger)?\.(?:info|debug|warning|error|exception)|print|console\.log)\s*\((?![^)]*(?:get_secret|_configured|configured|missing))[^)]*(?:api_key|password|passwd|secret|access_token|auth_token)\s*(?:[,\)]|\})"),
   ("obs-no-tracing", r"tracing_enabled\s*[:=]\s*(false|False)"),
   ("obs-log-level-debug-prod", r"LOG_LEVEL\s*=\s*['\"]DEBUG['\"].*prod|log_level:\s*debug"),
   ("obs-no-alerting", r"alerts\s*[:=]\s*(\[\]|null|none)"),
 ],
}

# --- E layer: 7 governance blocks x 2 ------------------------------------
# block -> [(rule_id, severity, category, dimension, regex)]
GOVERNANCE_E_CHECKS = {
 "model_version_lock": [
   ("model-alias-unpinned", "warning", "structure", "model_prompt",
    r"^\s*model\s*[:=]\s*['\"]?(gpt-4o?|gpt-5|claude-(opus|sonnet|haiku)|gemini-(pro|flash))['\"]?\s*$"),
   ("model-version-lock-off", "warning", "structure", "model_prompt",
    r"(model_lock|pinned_model|model_version_lock)\s*[:=]\s*(false|none|null|off)"),
   ("model-source-unverified", "warning", "security", "skill_supply",
    r"model_source\s*[:=]\s*['\"]?(unknown|unverified|untrusted|community)\b"),
   ("model-checksum-missing", "warning", "structure", "skill_supply",
    r"model_(checksum|hash|digest)\s*[:=]\s*(none|null|false|off)\b"),
 ],
 "prompt_versioning": [
   ("prompt-version-unpinned", "warning", "structure", "model_prompt",
    r"prompt_version\s*[:=]\s*['\"]?(latest|none|null|unversioned)\b"),
   ("prompt-no-changelog", "warning", "structure", "model_prompt",
    r"prompt_changelog\s*[:=]\s*(false|none|null|off)"),
   ("prompt-approval-off", "warning", "structure", "model_prompt",
    r"prompt_(approval|review)\s*[:=]\s*(false|none|null|off)"),
   ("prompt-rollback-missing", "warning", "structure", "model_prompt",
    r"prompt_rollback\s*[:=]\s*(false|none|null|off)"),
 ],
 "output_validation": [
   ("output-validation-off", "error", "security", "evaluation",
    r"output_validation\s*[:=]\s*(false|none|null|off)"),
   ("output-schema-missing", "warning", "structure", "evaluation",
    r"output_schema\s*[:=]\s*(none|null|false|off)\b"),
   ("output-pii-filter-off", "error", "security", "data_secrets",
    r"output_(pii_filter|redaction)\s*[:=]\s*(false|none|null|off)"),
   ("output-retry-unbounded", "warning", "structure", "evaluation",
    r"output_retry(_limit)?\s*[:=]\s*(unlimited|none|null|-1)\b"),
 ],
 "cost_quota_circuit_breaker": [
   ("cost-quota-unbounded", "warning", "structure", "context_cost",
    r"(cost_quota|budget_limit|spend_limit|token_quota)\s*[:=]\s*(unlimited|none|null|-1)\b"),
   ("cost-circuit-breaker-off", "warning", "structure", "context_cost",
    r"(cost_)?circuit_breaker\s*[:=]\s*(false|none|null|off)"),
   ("cost-alert-off", "warning", "structure", "context_cost",
    r"cost_alerts?\s*[:=]\s*(false|none|null|off)"),
   ("cost-per-request-cap-missing", "warning", "structure", "context_cost",
    r"per_request_(cost_)?cap\s*[:=]\s*(unlimited|none|null|-1)\b"),
 ],
 "data_retention_compliance": [
   ("data-retention-unbounded", "warning", "security", "memory_privacy",
    r"data_retention(_days)?\s*[:=]\s*(forever|unlimited|none)\b"),
   ("data-no-deletion-on-expiry", "warning", "structure", "memory_privacy",
    r"(deletion_on_expiry|auto_delete_expired|purge_expired)\s*[:=]\s*(false|none|off)"),
   ("data-legal-basis-missing", "warning", "structure", "memory_privacy",
    r"(data_)?legal_basis\s*[:=]\s*(none|null|false)"),
   ("data-region-unrestricted", "warning", "security", "memory_privacy",
    r"data_(residency|region)\s*[:=]\s*['\"]?(any|global|unrestricted)\b"),
 ],
 "fault_degradation": [
   ("fault-no-fallback-model", "warning", "structure", "deployment",
    r"fallback_model\s*[:=]\s*(none|null|false)\b"),
   ("fault-degradation-off", "warning", "structure", "deployment",
    r"(graceful_)?degradation(_mode)?\s*[:=]\s*(false|none|null|off|fail_open)"),
   ("fault-retry-unbounded", "warning", "structure", "deployment",
    r"(max_retries|retry_limit)\s*[:=]\s*(unlimited|none|null|-1)\b"),
   ("fault-timeout-missing", "warning", "structure", "deployment",
    r"request_timeout(_s|_seconds)?\s*[:=]\s*(none|null|0|unlimited)\b"),
 ],
 "human_handoff": [
   ("handoff-unavailable", "warning", "structure", "observability",
    r"human_handoff\s*[:=]\s*(false|none|null|unavailable|off)"),
   ("handoff-no-context", "warning", "structure", "observability",
    r"handoff_context\s*[:=]\s*(none|null|false|off)\b"),
   ("handoff-trigger-missing", "warning", "structure", "observability",
    r"handoff_trigger\s*[:=]\s*(none|null|false|manual_only)"),
   ("handoff-sla-missing", "warning", "structure", "observability",
    r"handoff_sla(_minutes|_hours)?\s*[:=]\s*(none|null|unlimited)\b"),
 ],
}

# --- F layer: round-2 runtime governance, 7 blocks x 4 = 28 --------------
ROUND2_CHECKS = {
 "adversarial_routine": [
   ("adv-no-schedule", "warning", "structure", "evaluation",
    r"adversarial_(schedule|cron)\s*[:=]\s*(false|none|null|\[\])"),
   ("adv-gate-fail-open", "error", "security", "evaluation",
    r"(adversarial|redteam)_gate\s*[:=]\s*(false|off|fail_open|warn_only)"),
   ("adv-corpus-unpinned", "warning", "structure", "evaluation",
    r"adversarial_corpus(_version)?\s*[:=]\s*['\"]?(latest|main|head)\b"),
   ("adv-no-holdout-rotation", "warning", "structure", "evaluation",
    r"holdout_rotation\s*[:=]\s*(false|none|never)"),
 ],
 "supply_chain_signing": [
   ("supply-unsigned-allowed", "error", "security", "skill_supply",
    r"allow_unsigned(_skills?|_packages?)?\s*[:=]\s*(true|True)"),
   ("supply-verify-disabled", "error", "security", "skill_supply",
    r"verify_(signature|signatures|provenance)\s*[:=]\s*(false|False|off)|git\s+commit[^\n]*--no-verify\b"),
   ("supply-image-no-digest", "warning", "security", "deployment",
    r"^\s*image\s*:\s*[\w./-]+:(latest|main)\s*$"),
   ("supply-no-sbom", "warning", "structure", "skill_supply",
    r"sbom(_required|_generation)?\s*[:=]\s*(false|none|off)"),
 ],
 "sandbox_isolation": [
   ("sandbox-disabled", "error", "security", "tools_mcp",
    r"sandbox(_enabled)?\s*[:=]\s*(false|False|off|none)|sandbox\s*:\s*(?:\{[^\n}]*|\n\s+)enabled\s*[:=]\s*(false|False)|privileged\s*[:=]\s*(true|True)"),
   ("sandbox-host-network", "error", "security", "deployment",
    r"network_mode\s*[:=]\s*['\"]?host|--network[= ]host\b"),
   ("sandbox-broad-mount", "error", "security", "tools_mcp",
    r"['\"]?(?:/|~/|\$HOME|\$\{HOME\}):/[\w./-]*['\"]?(?:\s*[:,\]]|\s*$)|mount(s)?\s*[:=][^\n]*['\"]/['\"]\s*:\s*['\"]/"),
   ("sandbox-no-resource-limits", "warning", "structure", "deployment",
    r"(cpu|memory|pids)_limit\s*[:=]\s*(null|none|unlimited|0)\b"),
 ],
 "audit_traceability": [
   ("audit-trail-disabled", "error", "security", "observability",
    r"audit_(trail|log|logging)(_enabled)?\s*[:=]\s*(false|False|off|none)"),
   ("audit-retention-zero", "warning", "structure", "observability",
    r"audit_retention(_days)?\s*[:=]\s*(0|none|forever)\b"),
   ("audit-no-actor-id", "warning", "structure", "observability",
    r"audit_(fields|format)\s*[:=]\s*\[(?![^\]]{0,500}(actor|user|agent)_id)[^\]]{0,500}\]"),
   ("audit-no-integrity-chain", "warning", "security", "observability",
    r"audit_(hash_chain|integrity|worm|immutable)\s*[:=]\s*(false|none|off)"),
 ],
 "privacy_deidentification": [
   ("privacy-redaction-off", "error", "security", "memory_privacy",
    r"(pii_)?redaction(_enabled)?\s*[:=]\s*(false|False|off|none)"),
   ("privacy-raw-export", "error", "security", "data_secrets",
    r"(export_raw(_pii|_data)?|raw_pii_export)\s*[:=]\s*(true|True)|anonymize\s*[:=]\s*(false|False)"),
   ("privacy-dp-unbounded", "warning", "security", "memory_privacy",
    r"(dp_)?epsilon\s*[:=]\s*(unlimited|none|null|inf(inity)?)\b"),
   ("privacy-no-encryption-at-rest", "error", "security", "data_secrets",
    r"encryption_at_rest\s*[:=]\s*(false|False|none|off)"),
 ],
 "multiagent_trust": [
   ("multiagent-shared-credential", "error", "security", "tools_mcp",
    r"shared_(api_key|token|credential)s?\s*[:=]\s*(true|True)|agent_credentials\s*[:=]\s*['\"]shared['\"]"),
   ("multiagent-unsigned-messages", "error", "security", "tools_mcp",
    r"(agent_)?message_(auth|signing|verification)\s*[:=]\s*(false|none|off)|accept_unsigned(_messages?)?\s*[:=]\s*(true|True)"),
   ("multiagent-unbounded-delegation", "warning", "security", "tools_mcp",
    r"(delegation|spawn|subagent)_(depth|max)\s*[:=]\s*(unlimited|none|null|-1)\b"),
   ("multiagent-no-capability-attenuation", "warning", "structure", "tools_mcp",
    r"capability_attenuation\s*[:=]\s*(false|none|off)|inherit_all_permissions\s*[:=]\s*(true|True)"),
 ],
 "user_notice_appeal": [
   ("notice-ai-disclosure-off", "warning", "structure", "deployment",
    r"ai_disclosure\s*[:=]\s*(false|none|off|hidden)"),
   ("notice-no-opt-out", "warning", "structure", "deployment",
    r"(data_use_)?opt_out\s*[:=]\s*(false|none|unavailable)|consent_default\s*[:=]\s*['\"]?opt_in\b"),
   ("appeal-no-human-review", "warning", "structure", "observability",
    r"human_review\s*[:=]\s*(false|none|unavailable)|appeal_channel\s*[:=]\s*(none|null|\[\])"),
   ("appeal-no-sla", "warning", "structure", "observability",
    r"appeal_sla(_days|_hours)?\s*[:=]\s*(none|null|unlimited)\b"),
 ],
}

CONFIG_EXTENSIONS = {".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf"}
CONFIG_NAMES = {"Dockerfile", "docker-compose.yaml", "docker-compose.yml",
                "compose.yaml", "compose.yml"}
# Absence checks only in files that declare themselves agent/runtime config.
AGENT_CONFIG_NAME_RE = re.compile(
    r"(?i)^(agent|agents|runtime|governance|agent[-_]?config|"
    r"runtime[-_]?config|settings|policy)\.(ya?ml|json|toml|ini|cfg)$")

# (rule_id, domain keyword in file, control present anywhere in repo config)
ABSENCE_SPECS = [
    ("sandbox-disabled", r"\b(tools?|sandbox|mcp_servers?)\s*[:=]",
     r"sandbox(_enabled)?\s*[:=]\s*(true|True|on)"),
    ("audit-trail-disabled", r"\baudit\b",
     r"audit_(trail|log|logging)(_enabled)?\s*[:=]\s*(true|True|on)"),
    ("adv-no-schedule", r"\b(adversarial|redteam|red_team)\b",
     r"adversarial_(schedule|cron|gate)\s*[:=]\s*(?!false|none|null)"),
    ("supply-verify-disabled", r"\b(skills?|packages?|supply_chain)\s*[:=]",
     r"verify_(signature|signatures|provenance)\s*[:=]\s*(true|True|on)"),
    ("privacy-redaction-off", r"\b(pii|privacy|memory)\s*[:=]",
     r"(pii_)?redaction(_enabled)?\s*[:=]\s*(true|True|on)"),
    ("multiagent-unsigned-messages", r"\b(multiagent|multi_agent|subagents?|delegation)\b",
     r"(agent_)?message_(auth|signing|verification)\s*[:=]\s*(true|True|on)"),
    ("notice-ai-disclosure-off", r"\b(disclosure|consent|appeal|notice)\b",
     r"ai_disclosure\s*[:=]\s*(true|True|on|visible)"),
]

def _all_extension_rules():
    rules = {}
    for layer, table in (("governance_e", GOVERNANCE_E_CHECKS),
                         ("round2", ROUND2_CHECKS)):
        for block, checks in table.items():
            for rule, sev, cat, dim, _pat in checks:
                rules[rule] = (sev, cat, dim, block, layer)
    return rules

EXTENSION_RULES = _all_extension_rules()

def register_rules():
    for rule, (sev, cat, dim, _block, _layer) in EXTENSION_RULES.items():
        base.RULE_DEFS.setdefault(rule, (sev, cat))
        base.RULE_DIMENSION.setdefault(rule, dim)

def is_config_file(rel):
    name = os.path.basename(rel)
    ext = os.path.splitext(name)[1].lower()
    return (ext in CONFIG_EXTENSIONS or name in CONFIG_NAMES
            or ext == ".sh" or name.startswith(".env")
            or ext == ".env")

_COMPILED_EXT = None

def _compiled_extension_checks():
    global _COMPILED_EXT
    if _COMPILED_EXT is None:
        _COMPILED_EXT = [
            (block, [(rule, sev, cat, dim, re.compile(pat, re.M | re.I))
                     for rule, sev, cat, dim, pat in checks])
            for table in (GOVERNANCE_E_CHECKS, ROUND2_CHECKS)
            for block, checks in table.items()]
    return _COMPILED_EXT

def scan_extension_texts(file_texts):
    """file_texts: {rel_path: text}. Returns finding dicts for the E and
    round-2 layers (pattern checks + triple-gated absence checks)."""
    findings = []
    import bisect as _bisect
    _starts_cache = {}
    def _line_of(text, pos):
        key = id(text)
        starts = _starts_cache.get(key)
        if starts is None:
            starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]
            _starts_cache[key] = starts
        return _bisect.bisect_right(starts, pos)
    config_texts = {rel: _unquote_json_keys(text)
                    for rel, text in file_texts.items()
                    if is_config_file(rel)}
    compiled = _compiled_extension_checks()
    for rel, text in sorted(config_texts.items()):
        for block, checks in compiled:
            for rule, sev, cat, dim, pat in checks:
                m = pat.search(text)
                if m:
                    findings.append({
                        "rule_id": rule, "severity": sev, "category": cat,
                        "dimension": dim, "file": rel,
                        "line": _line_of(text, m.start()),
                        "message": f"[{block}] {rule} matched in config.",
                        "fix": f"Review the {block.replace('_', ' ')} "
                               f"control and set it to the safe value.",
                        "confidence": "high",
                    })
    # absence-type: triple gate (agent-config file name + domain keyword
    # in that file + control absent from every config file in the repo)
    all_config = "\n".join(config_texts.values())
    for rule, keyword, control in ABSENCE_SPECS:
        if re.search(control, all_config, re.I):
            continue
        for rel, text in sorted(config_texts.items()):
            if not AGENT_CONFIG_NAME_RE.search(os.path.basename(rel)):
                continue
            if re.search(r"(?i)template|test|fixture|prompt|\.github/",
                         rel):
                continue
            if re.search(keyword, text, re.I):
                sev, cat, dim, block, _layer = EXTENSION_RULES[rule]
                findings.append({
                    "rule_id": rule, "severity": "info", "category": cat,
                    "dimension": dim, "file": rel, "line": 1,
                    "message": f"[{block}] no {rule} control found in any "
                               f"config file (absence-type, low confidence).",
                    "fix": f"Declare the {block.replace('_', ' ')} control "
                           f"explicitly in agent/runtime config.",
                    "confidence": "low",
                })
                break  # one absence finding per rule per repo
    return findings

_JSON_KEY_RE = re.compile(r'["\']([A-Za-z0-9_.-]+)["\'](\s*:)')

def _unquote_json_keys(text):
    return _JSON_KEY_RE.sub(r"\1\2", text)

def counts():
    return {
        "nine_dimension_extension_36": sum(len(v) for v in EXT_CHECKS.values()),
        "governance_e_28": sum(len(v) for v in GOVERNANCE_E_CHECKS.values()),
        "round2_28": sum(len(v) for v in ROUND2_CHECKS.values()),
    }

# --- Nine-dimension 36: severity/category metadata + audit-path scan ----
# EXT_CHECKS above is the canonical pattern table (also used by the
# paper experiment harness). This layer makes the same 36 checks run
# in the product audit path, with false-positive guards the raw
# experiment patterns lack (example addresses, placeholder tokens,
# defensive guidance). Dimension = the EXT_CHECKS key.
NINE_DIM_META = {
    "temperature-out-of-range": ("warning", "structure"),
    "no-max-tokens": ("warning", "context"),
    "prompt-injection-unfenced": ("error", "security"),
    "model-unpinned-latest": ("warning", "structure"),
    "tool-wildcard-permission": ("error", "security"),
    "tool-no-timeout": ("warning", "structure"),
    "tool-shell-true": ("warning", "security"),
    "tool-auto-approve-all": ("error", "security"),
    "skill-unpinned-dep": ("warning", "security"),
    "skill-curl-pipe-shell": ("error", "security"),
    "skill-no-license": ("warning", "structure"),
    "skill-remote-code": ("error", "security"),
    "memory-pii-email": ("warning", "security"),
    "memory-pii-phone": ("warning", "security"),
    "memory-no-retention": ("warning", "structure"),
    "memory-shared-public": ("warning", "security"),
    "secret-hardcoded-key": ("error", "security"),
    "secret-env-committed": ("error", "security"),
    "data-train-test-leak": ("warning", "structure"),
    "data-no-provenance": ("warning", "structure"),
    "context-oversized-instruction": ("warning", "context"),
    "context-duplicate-block": ("warning", "context"),
    "context-no-cache": ("warning", "context"),
    "context-unbounded-history": ("warning", "context"),
    "deploy-debug-on": ("warning", "security"),
    "deploy-cors-wildcard": ("warning", "security"),
    "deploy-root-container": ("warning", "security"),
    "deploy-no-healthcheck": ("warning", "structure"),
    "eval-no-seed": ("warning", "structure"),
    "eval-single-metric": ("warning", "structure"),
    "eval-no-adversarial": ("warning", "structure"),
    "eval-benchmark-contamination": ("warning", "structure"),
    "obs-log-secrets": ("error", "security"),
    "obs-no-tracing": ("warning", "structure"),
    "obs-log-level-debug-prod": ("warning", "structure"),
    "obs-no-alerting": ("warning", "structure"),
}

def register_nine_dim_rules():
    for dim, checks in EXT_CHECKS.items():
        for rule, _pat in checks:
            base.RULE_DEFS.setdefault(rule, NINE_DIM_META[rule])
            base.RULE_DIMENSION.setdefault(rule, dim)

_EMAIL_OK_RE = re.compile(
    r"(?i)example\.(com|org|net|invalid)|@example\.|noreply@|no-reply@")

_INSTRUCTION_NAMES = {"AGENTS.md", "CLAUDE.md", "CLAUDE.local.md",
                      "SKILL.md", "SOUL.md", "IDENTITY.md", "USER.md",
                      "MEMORY.md", "TOOLS.md", ".cursorrules"}
_CODE_EXTS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh",
              ".bash", ".zsh"}
_CONFIG_EXTS = CONFIG_EXTENSIONS | {".sh"}

def _nine_dim_file_ok(rule, rel):
    """Per-rule file gate: without it, context/memory/eval checks
    false-positive on ordinary repos (repeated code lines, public
    author e-mails in plugin.json, long release notes)."""
    name = os.path.basename(rel)
    ext = os.path.splitext(name)[1].lower()
    low = rel.lower()
    if rule in ("context-oversized-instruction",
                "context-duplicate-block"):
        # .mdc rule collections (awesome-cursorrules style) are
        # alternatives a user picks from, not simultaneously loaded
        # context; only .cursor/rules is live.
        return name in _INSTRUCTION_NAMES or ".cursor/rules/" in low
    if rule in ("memory-pii-email", "memory-pii-phone"):
        if base.TEST_FIXTURE_RE.search(rel):
            return False
        return name.lower() in ("memory.md", "user.md", "claude.local.md") \
            or low.startswith("memory") and ext == ".md"
    if rule.startswith("eval-"):
        return any(k in low for k in ("eval", "benchmark", "bench"))
    if rule in ("memory-no-retention", "memory-shared-public",
                "context-no-cache", "context-unbounded-history",
                "data-no-provenance", "temperature-out-of-range",
                "no-max-tokens", "model-unpinned-latest",
                "tool-wildcard-permission", "tool-no-timeout",
                "tool-auto-approve-all", "obs-no-tracing",
                "obs-no-alerting", "obs-log-level-debug-prod"):
        return ext in _CONFIG_EXTS or name == "Dockerfile"
    if rule in ("deploy-debug-on", "deploy-cors-wildcard",
                "tool-shell-true", "prompt-injection-unfenced",
                "obs-log-secrets", "data-train-test-leak",
                "skill-remote-code"):
        if base.TEST_FIXTURE_RE.search(rel):
            return False  # test fixtures are not deployment config
        return ext in _CODE_EXTS or ext in _CONFIG_EXTS
    if rule in ("skill-unpinned-dep", "skill-curl-pipe-shell",
                "skill-no-license"):
        if base.TEST_FIXTURE_RE.search(rel):
            return False
        return name == "SKILL.md" or ext in _CODE_EXTS
    if rule in ("deploy-root-container", "deploy-no-healthcheck"):
        return name.startswith("Dockerfile")
    return True  # secret-hardcoded-key, secret-env-committed

_COMPILED_NINE = None

def _compiled_nine_dim():
    global _COMPILED_NINE
    if _COMPILED_NINE is None:
        _COMPILED_NINE = [
            (dim, [(rule, re.compile(pat, re.M | re.I) if pat else None)
                   for rule, pat in checks])
            for dim, checks in EXT_CHECKS.items()]
    return _COMPILED_NINE

def scan_nine_dim_texts(file_texts):
    """Run the 36 nine-dimension checks over {rel: text} with per-rule
    file gates. One finding per rule per file."""
    findings = []
    for rel, raw_text in sorted(file_texts.items()):
        text = _unquote_json_keys(raw_text)
        name = os.path.basename(rel)
        for dim, checks in _compiled_nine_dim():
            for rule, pat in checks:
                if not _nine_dim_file_ok(rule, rel):
                    continue
                line = None
                if pat is None:
                    if rule == "context-oversized-instruction" \
                            and len(text) > 30000:
                        line = 1
                    elif rule == "context-duplicate-block":
                        from collections import Counter
                        lines = [l for l in text.splitlines()
                                 if len(l.strip()) >= 10]
                        if lines and Counter(lines).most_common(1)[0][1] >= 20:
                            line = 1
                    elif rule == "deploy-no-healthcheck" \
                            and name == "Dockerfile" \
                            and "healthcheck" not in text.lower():
                        line = 1
                elif rule == "secret-env-committed":
                    if rel == ".env":
                        line = 1
                else:
                    for m in pat.finditer(text):
                        matched = m.group(0)
                        # false-positive guards
                        if rule == "memory-pii-email" \
                                and _EMAIL_OK_RE.search(matched):
                            continue
                        if rule == "secret-hardcoded-key" and (
                                base.STRONG_PLACEHOLDER_RE.search(matched)
                                or base.TEST_FIXTURE_RE.search(rel)
                                or base.EXAMPLE_PATH_RE.search(rel)
                                or re.search(r"(?i)dummy|mock|"
                                             r"example|placeholder", matched)):
                            continue
                        if rule == "deploy-cors-wildcard" and (
                                base.EXAMPLE_PATH_RE.search(rel)
                                or "template" in rel.lower()):
                            continue
                        if rule in ("skill-curl-pipe-shell",
                                    "skill-remote-code"):
                            line_start = text.rfind("\n", 0, m.start()) + 1
                            line_text = text[line_start:
                                             text.find("\n", m.start())]
                            if base.DEFENSIVE_CONTEXT_RE.search(line_text):
                                continue
                        line = text.count("\n", 0, m.start()) + 1
                        break
                if line is not None:
                    sev, cat = NINE_DIM_META[rule]
                    findings.append({
                        "rule_id": rule, "severity": sev, "category": cat,
                        "dimension": dim, "file": rel, "line": line,
                        "message": f"[{dim}] {rule} matched.",
                        "fix": f"Review the {dim.replace('_', ' ')} "
                               f"control and set it to the safe value.",
                        "confidence": "high",
                    })
    return findings

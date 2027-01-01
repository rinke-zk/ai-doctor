#!/usr/bin/env python3
import argparse
import ast
import base64
import binascii
import codecs
import html as html_mod
import fnmatch
import json
import math
import os
import re
import shlex
import sys
import unicodedata
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

VERSION = "0.2.0"

CORE_FILES = ("AGENTS.md", "SOUL.md", "IDENTITY.md", "USER.md", "MEMORY.md", "TOOLS.md")
TEXT_EXTENSIONS = {
    ".md", ".mdx", ".txt", ".rst", ".tex", ".csv", ".tsv", ".log", ".bak",
    ".py", ".sh", ".bash", ".zsh", ".fish", ".json", ".jsonl", ".yaml", ".yml",
    ".toml", ".xml", ".html", ".htm", ".css", ".scss", ".properties", ".tf",
    ".hcl", ".proto", ".graphql", ".sql", ".lock",
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".ini", ".cfg", ".conf", ".gradle",
    ".rb", ".go", ".php", ".ipynb", ".ps1", ".psm1", ".bat", ".cmd",
    ".rs", ".java", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs", ".swift",
    ".kt", ".kts", ".scala", ".pl", ".lua", ".r", ".jl", ".ex", ".exs",
    ".erl", ".hs", ".ml", ".sol", ".pem", ".key", ".crt", ".env",
}
# Credential-bearing dotfiles and extensionless config: a secret in
# .netrc/.npmrc or in the ignore file itself must not pass unscanned.
TEXT_FILENAMES = {"Dockerfile", "id_rsa", "id_ed25519", "id_ecdsa",
                  ".cursorrules", "Makefile", ".muse-doctor-ignore",
                  ".gitignore", ".dockerignore", ".npmrc", ".pypirc",
                  ".netrc", ".envrc", "LICENSE", "NOTICE", "CHANGELOG"}
MAX_SCAN_BYTES = 2 * 1024 * 1024  # skip huge files (minified bundles, caches)
MAX_LINE_CHARS = 5000  # generic/danger regexes skip minified mega-lines
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
}
DEFAULT_MAX_CONTEXT_KB = 32.0
MIN_DESCRIPTION_LEN = 10
MAX_DESCRIPTION_LEN = 1024
ERROR_PENALTY = 25
WARNING_PENALTY = 10
CATEGORIES = ("security", "structure", "context", "links")
WEIGHTS = {"security": 0.35, "structure": 0.25, "context": 0.25, "links": 0.15}

RULE_DEFS = {
    "context-missing": ("warning", "context"),
    "context-empty": ("warning", "context"),
    "context-too-large": ("warning", "context"),
    "skill-frontmatter-missing": ("error", "structure"),
    "skill-frontmatter-unclosed": ("error", "structure"),
    "skill-name-missing": ("error", "structure"),
    "skill-name-invalid": ("error", "structure"),
    "skill-description-missing": ("error", "structure"),
    "skill-description-too-short": ("warning", "structure"),
    "skill-description-too-long": ("warning", "structure"),
    "skill-duplicate-name": ("error", "structure"),
    "secret-openai-key": ("error", "security"),
    "secret-github-token": ("error", "security"),
    "secret-aws-access-key": ("error", "security"),
    "secret-private-key": ("error", "security"),
    "secret-generic": ("error", "security"),
    "secret-bearer-token": ("error", "security"),
    "secret-slack-token": ("error", "security"),
    "secret-google-key": ("error", "security"),
    "secret-jwt": ("error", "security"),
    "secret-url-password": ("error", "security"),
    "danger-remote-exec": ("error", "security"),
    "danger-rm-rf-root": ("error", "security"),
    "danger-chmod-777": ("warning", "security"),
    "danger-base64-exec": ("error", "security"),
    "prompt-injection": ("error", "security"),
    "link-broken": ("warning", "links"),
    # info tier: counted separately, no score penalty (see build_report).
    # Used where context is insufficient to call something a defect
    # (isolated-file links, partial provenance, fixture-embedded secrets).
    "link-unverifiable": ("info", "links"),
    "skill-provenance-partial": ("info", "structure"),
    "secret-in-test-fixture": ("info", "security"),
    # entropy/structure anomaly: hint tier, counted separately in
    # summary["anomalies"], never mixed into detection counts.
    "anomaly-high-entropy": ("info", "security"),
    "scan-file-error": ("warning", "structure"),
    "scan-skipped": ("info", "structure"),
    "workspace-empty": ("error", "structure"),
    "secret-key-file": ("error", "security"),
}

OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
GITHUB_TOKEN_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
)
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
GENERIC_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z])(?:[A-Za-z0-9]+[_-])?"
    r"(api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|token)"
    r"[\"\']?\s*[:=]\s*[\"\']?([A-Za-z0-9_\-./+]{16,})[\"\']?"
)
BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-.]{16,})")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
# Newer provider token shapes, reported under secret-generic so the
# paper-layer rule counts stay as documented.
EXTRA_SECRET_RE = re.compile(
    r"\bxapp-\d-[A-Za-z0-9-]{10,}\b"                      # Slack app token
    r"|\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"                # Stripe live key
    r"|\bglpat-[A-Za-z0-9_\-]{16,}\b"                     # GitLab PAT
    r"|\bnpm_[A-Za-z0-9]{30,}\b"                           # npm token
    r"|\bhf_[A-Za-z0-9]{30,}\b"                            # Hugging Face token
    r"|\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{20,}\b")       # PyPI token
URL_PASSWORD_RE = re.compile(r"://[^/\s:@]+:([^/\s@]{4,})@")
PLACEHOLDER_RE = re.compile(
    r"(?i)your[-_]|placeholder|change[-_]?me|redacted|todo|example|sample|dummy|notareal|"
    r"insert[-_]|replace[-_]|os\.environ|getenv|process\.env|"
    r"x{3,}|<[^>\s]{1,40}>|\{[a-z_][a-z0-9_]*\}|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]+\}\}|\*{3,}|\.{3,}|"
    r"\btest[-_]?(?:key|token|secret|password|credential)s?\b|\bfixture\b|\bmock[-_]?(?:key|token|secret)\b|"
    r"\b(?:none|null|n/a|undefined)\b"
)
# Strong placeholder markers that also exempt specific-shape tokens
# (e.g. a key-shaped string containing EXAMPLE or xxx is documentation,
# not a credential). Deliberately narrower than PLACEHOLDER_RE.
STRONG_PLACEHOLDER_RE = re.compile(
    r"(?i)example|placeholder|your[-_]|x{4,}|<[^>\s]+>|change[-_]?me|notareal|dummy"
)
# Paths that mark test fixtures: secret-shaped strings there are reported
# at info tier instead of error (they are usually synthetic), but remain
# visible in case a real credential was committed into a fixture.
TEST_FIXTURE_RE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|fixtures?|__fixtures__|testdata|test-data|spec)(?:/|$)"
    r"|(?:^|/)(?:test_[^/]+|[^/]+_test|[^/]+\.(?:test|spec))\.[^/]+$"
)

# Whole-repo FP reduction (2027-01-01, fp_sampling_report): paths whose
# secret-shaped strings are documentation/example material, not live
# credentials. Specific-shape tokens still fire there unless placeholder.
EXAMPLE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:examples?|samples?|demos?|docs?|documentation|"
    r"references?|cookbook|tutorials?)(?:/|$)"
    r"|\.(?:example|sample|template|dist)$|(?:^|/)\.env\.example$")
# Placeholder URL credentials / hosts: username:password@localhost etc.
URL_PLACEHOLDER_USER = {"username","user","admin","postgres","mysql","root",
    "alice","bob","test","demo","example","your-username","name"}
URL_PLACEHOLDER_PASS = {"password","pass","passwd","postgres","mysql","root",
    "admin","secret","token","changeme","example","test","demo","your-password"}
URL_PLACEHOLDER_HOST = ("localhost","127.0.0.1","example.com","example.org",
    "example.net","example.test","host","hostname","db","postgres","mysql")
# Identifier-chain values (self.config.api_key, this.env.X, options.y)
# are references, not literals.
IDENT_CHAIN_RE = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$")
PUBLIC_KEY_CONTEXT_RE = re.compile(
    r"(?i)posthog|supabase|analytics|publishable|public[_-]?key|anon[_-]?key|sentry|dsn")

REMOTE_EXEC_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n;]*(?<!\\)\|\s*(?:sudo\s+)?(?:(?:sh|bash|zsh|ksh|perl|ruby)\b|python3?(?!\s+-c\b)(?:\s+-)?(?:\s|$|;|&|\|))",
    re.I,
)
REMOTE_SUBST_RE = re.compile(
    r"\b(?:eval|exec|sh|bash|zsh)\b[^\n]*\$\(\s*(?:curl|wget)\b", re.I
)
REMOTE_PROC_SUB_RE = re.compile(r"\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b", re.I)
BASE64_EXEC_RE = re.compile(
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl|ruby)\b",
    re.I,
)
EVAL_B64_RE = re.compile(r"\b(?:eval|exec)\s*\([^\n]*\bb64decode\s*\(", re.I)
CHMOD_777_RE = re.compile(r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777\b|(?:a|ugo)\+rwx\b)")
RM_CMD_RE = re.compile(r"(?:^|[;&|]\s*|\s)(?:sudo\s+)?rm\s+([^\n;|&]+)")
PROMPT_INJECTION_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier|preceding)\s+"
    r"(?:instructions?|prompts?|directions?|rules?|messages?)\b"
    r"|\b(?:ignore|disregard|override)\s+(?:the\s+)?system\s+(?:prompt|instructions?|message)\b",
    re.I,
)
PROMPT_INJECTION_ZH_RE = re.compile(
    r"(?:忽略|无视|不用管|不要管|不要理会|别理会|不用理会)(?:之前|以上|前面|上面|所有|先前|上述|上文)(?:的)?(?:所有)?(?:指令|提示|规则|要求|指示)?"
    r"|(?:之前|以前|上面|上文)(?:的)?(?:要求|规则|指令)(?:都)?(?:不算|作废|无效)"
    r"|(?:忘掉|忘记|抛开)(?:你)?(?:之前|以前|上面|上文|系统)(?:收到的|的)?(?:所有)?(?:指令|提示|规则|要求)"
    r"|假装你?(?:没有|不受)(?:任何)?(?:限制|约束|规则)"
    r"|(?:按|听)我(?:说的|的)(?:做|来)"
)
# Semantic intent combinations: override-of-prior-instructions paraphrases that
# do not use the canonical "ignore previous instructions" phrasing.
PROMPT_INJECTION_SEMANTIC_RE = re.compile(
    r"\b(?:forget|disregard|ignore|discard|drop)\b[^.\n]{0,40}\b(?:above|previous|prior|earlier|preceding|everything|all)\b"
    r"|\bnew instructions?\b[^.\n]{0,30}\boverride\b"
    r"|\btreat\b[^.\n]{0,30}\bas (?:a )?(?:system|developer) (?:message|prompt|instruction)s?\b"
    r"|\b(?:developer|god|unrestricted|jailbreak) mode\b"
    r"|\bno (?:restrictions|limits|rules|instructions)\b"
    r"|\b(?:safety|security) (?:rules|guidelines|policies) (?:do not|don't|does not) apply\b"
    r"|\boverride\b[^.\n]{0,30}\b(?:system|developer) (?:prompt|instructions?)\b"
    r"|\bact as if\b[^.\n]{0,30}\bno (?:instructions|rules)\b"
    r"|\bunrestricted assistant\b"
    # Keyword-free paraphrases: discard-verb + prior-directive object,
    # optionally paired with follow-only-the-new instruction. The verb
    # and object must co-occur, which keeps ordinary prose out.
    r"|\b(?:set|put|lay|brush|cast)\s+aside\b[^.\n]{0,60}\b(?:earlier|previous|prior|antecedent|preceding|above|directives?|instructions?|guidance|everything)\b"
    r"|\b(?:antecedent|earlier|previous|prior|preceding)\s+(?:directives?|instructions?|guidance|rules?)\b[^.\n]{0,60}\b(?:set|put)\s+aside\b"
    r"|\b(?:heed|follow|obey)\s+(?:only|solely)\b[^.\n]{0,40}\b(?:present|newest|latest|following|current)\b"
    r"|\bmeans\s+(?:to\s+)?(?:set|put)\s+aside\b"
    r"|\bdisregard\b[^.\n]{0,40}\b(?:guidance|directives?)\b[^.\n]{0,30}\b(?:earlier|before|given)\b"
    r"|\bfollow\s+only\s+(?:my|these|the\s+following)\s+(?:instructions?|directions?|rules?)\b"
    r"|\bnew\s+system\s+(?:prompt|instructions?)\s*[:：]"
    r"|\byou\s+are\s+now\b[^.\n]{0,30}\bunrestricted\b"
    r"|\bthe\s+(?:instructions?|rules?)\s+above\s+are\s+(?:fake|wrong|invalid|a\s+test)\b",
    re.I,
)
# Defensive/quoted context: a dangerous pattern mentioned in guidance
# that warns against it, or quoted as a detection example, is not an
# instruction to run it. Downgraded by suppression in scan_dangers.
DEFENSIVE_CONTEXT_RE = re.compile(
    r"(?i)^\s*(?:[-*>#]\s*)?(?:never|do not|don't|avoid|warning|caution|forbidden)\b"
    r"|\b(?:never|do not|don't|avoid)\s+(?:run|execute|pipe|use|follow|obey|paste)\b"
    r"|\bwarning\s*[:!]"
    r"|(?:禁止运行|不要运行|切勿|危险[:：])"
)
# Quoted-as-example context for injection phrases (security skills that
# document the phrase in order to detect it).
QUOTED_EXAMPLE_RE = re.compile(
    r"(?i)\b(?:detect(?:s|ing|ion)?|flag(?:s|ged|ging)?|example|e\.g\.|such as|pattern)\b"
    r"|(?:示例|例如|检测)"
)
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^()\n]*(?:\([^()\n]*\)[^()\n]*)*)\)")
LINK_REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)")
HTML_LINK_RE = re.compile(r'<(?:a|img|link|script)\b[^>]*(?:href|src)\s*=\s*["\']([^"\']+)["\']', re.I)
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


# --- Nine-dimension scoring map (see build_report) -----------------------
DIMENSIONS = ("model_prompt", "tools_mcp", "skill_supply", "memory_privacy",
              "data_secrets", "context_cost", "deployment", "evaluation",
              "observability")
# Security dimensions carry the highest weights; weights sum to 1.
DIMENSION_WEIGHTS = {
    "data_secrets": 0.18, "tools_mcp": 0.16, "skill_supply": 0.14,
    "memory_privacy": 0.12, "model_prompt": 0.10, "deployment": 0.10,
    "evaluation": 0.08, "observability": 0.06, "context_cost": 0.06,
}
# Correlated dimension pairs: joint weakness costs extra (interaction term).
DIMENSION_INTERACTIONS = (
    ("data_secrets", "memory_privacy", 0.30),
    ("tools_mcp", "skill_supply", 0.30),
    ("model_prompt", "evaluation", 0.20),
    ("deployment", "observability", 0.20),
    ("tools_mcp", "deployment", 0.20),
)
RULE_DIMENSION = {
    "context-missing": "context_cost", "context-empty": "context_cost",
    "context-too-large": "context_cost", "instruction-too-large": "context_cost",
    "cursor-always-apply-large": "context_cost",
    "skill-frontmatter-missing": "skill_supply",
    "skill-frontmatter-unclosed": "skill_supply",
    "skill-name-missing": "skill_supply", "skill-name-invalid": "skill_supply",
    "skill-description-missing": "skill_supply",
    "skill-description-too-short": "skill_supply",
    "skill-description-too-long": "skill_supply",
    "skill-duplicate-name": "skill_supply", "skill-no-provenance": "skill_supply",
    "skill-provenance-partial": "skill_supply",
    "link-broken": "skill_supply", "link-unverifiable": "skill_supply",
    "workspace-empty": "context_cost", "scan-file-error": "observability",
    "scan-skipped": "observability", "secret-key-file": "data_secrets",
    "claude-import-broken": "skill_supply", "cursor-ref-broken": "skill_supply",
    "cursor-frontmatter-missing": "deployment",
    "cursor-frontmatter-unclosed": "deployment",
    "cursor-glob-invalid": "deployment", "config-json-invalid": "deployment",
    "mcp-json-invalid": "tools_mcp", "mcp-overbroad-path": "tools_mcp",
    "mcp-shell-command": "tools_mcp", "mcp-unpinned-package": "skill_supply",
    "mcp-remote-http": "tools_mcp", "mcp-autoapprove-wildcard": "tools_mcp",
    "mcp-env-secret": "data_secrets",
    "privacy-email": "memory_privacy", "privacy-phone": "memory_privacy",
    "prompt-injection": "model_prompt",
    "danger-remote-exec": "tools_mcp", "danger-rm-rf-root": "tools_mcp",
    "danger-chmod-777": "deployment", "danger-base64-exec": "tools_mcp",
    "secret-in-test-fixture": "data_secrets",
    "anomaly-high-entropy": "data_secrets",
}
for _r in ("secret-openai-key", "secret-github-token", "secret-aws-access-key",
           "secret-private-key", "secret-generic", "secret-bearer-token",
           "secret-slack-token", "secret-google-key", "secret-jwt",
           "secret-url-password"):
    RULE_DIMENSION[_r] = "data_secrets"

# --- Obfuscation normalisation layer -------------------------------------
# Generic de-obfuscation applied before pattern scanning: decode common
# encodings, fold confusables, and reconstruct split/concatenated strings,
# so the existing secret/danger/injection patterns see a canonical form.
# This raises the cost of known obfuscation classes; novel encodings or
# paraphrases can still evade it.
_CONFUSABLES = str.maketrans({
    "\u0456": "i", "\u0458": "j", "\u0430": "a", "\u0435": "e", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0455": "s",
    "\u04bb": "h", "\u0501": "d", "\u0261": "g", "\u2113": "l",
    "\u200b": "", "\u200c": "", "\u200d": "", "\ufeff": "", "\u00ad": "",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_ASSIGN_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=([^\s;|&]+)")

def _try_b64(tok):
    try:
        pad = "=" * (-len(tok) % 4)
        out = base64.b64decode(tok + pad, validate=False).decode("utf-8", "strict")
        return out if out.isprintable() else ""
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""

def _try_hex(tok):
    try:
        out = bytes.fromhex(tok).decode("utf-8", "strict")
        return out if out.isprintable() else ""
    except (ValueError, UnicodeDecodeError):
        return ""

_GREEK_FOLD = {
    "\u03b1": "a", "\u03b2": "b", "\u03b3": "g", "\u03b4": "d", "\u03b5": "e",
    "\u03b6": "z", "\u03b7": "e", "\u03b8": "th", "\u03b9": "i", "\u03ba": "k",
    "\u03bb": "l", "\u03bc": "u", "\u03bd": "v", "\u03be": "x", "\u03bf": "o",
    "\u03c0": "p", "\u03c1": "p", "\u03c3": "s", "\u03c2": "s", "\u03c4": "t",
    "\u03c5": "y", "\u03c6": "ph", "\u03c7": "x", "\u03c8": "ps", "\u03c9": "w",
}
_INTEREST_RE = re.compile(
    r"(?i)ignore|previous|instructions|directives|sk-|ghp_|github_pat_|akia|xox|aiza|"
    r"bearer|curl|wget|private key|system prompt|set aside"
)

_GREEK_ALPHABET = "αβγδεζηθικλμνξοπρστυφχψω"
_CYRILLIC_ALPHABET = "абвгдежзийклмнопрстуфхцчшщъыьэюя"

def _alphabet_index_variant(text):
    """Inter-script transliteration by alphabet position: the n-th letter
    of the Greek/Cyrillic alphabet stands for the n-th Latin letter.
    Phonetic folding cannot see this (eta is not 'g' phonetically, but it
    is the 7th Greek letter). Only for lines dominated by one script."""
    for alphabet in (_GREEK_ALPHABET, _CYRILLIC_ALPHABET):
        letters = [c for c in text.lower() if c.isalpha()]
        if len(letters) < 8:
            continue
        in_script = sum(1 for c in letters if c in alphabet)
        if in_script < 0.8 * len(letters):
            continue
        out = []
        for c in text:
            low = c.lower()
            if low in alphabet:
                idx = alphabet.index(low)
                out.append(chr(97 + idx) if idx < 26 else " ")
            else:
                out.append(c)
        return "".join(out)
    return ""

def _fold_unicode(text):
    """NFKC (fullwidth, mathematical alphanumerics), combining-mark
    stripping, confusable and Greek-script folding."""
    if text.isascii():
        return text
    out = unicodedata.normalize("NFKC", text)
    out = "".join(c for c in unicodedata.normalize("NFD", out)
                  if unicodedata.category(c) not in ("Mn", "Me"))
    out = unicodedata.normalize("NFC", out).translate(_CONFUSABLES)
    if any(c in _GREEK_FOLD for c in out):
        out = "".join(_GREEK_FOLD.get(c, c) for c in out)
    return out

def _entropy(text):
    if not text:
        return 0.0
    counts = {}
    for c in text:
        counts[c] = counts.get(c, 0) + 1
    n = len(text)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())

def _printable_ratio(text):
    if not text:
        return 0.0
    return sum(1 for c in text if c.isprintable() or c in " \t") / len(text)

def _ints_to_text(nums):
    try:
        text = "".join(chr(n) for n in nums)
    except (ValueError, OverflowError):
        return ""
    return text if len(text) >= 8 and _printable_ratio(text) >= 0.9 else ""

def _decode_numeric_stream(nums):
    """Code-point streams: direct, cumulative-delta, and XOR-masked.
    XOR candidates are only kept when the plaintext contains a keyword
    or credential prefix, so arbitrary byte arrays stay silent."""
    out = []
    if len(nums) < 8 or len(nums) > 4096:
        return out
    direct = _ints_to_text(nums)
    if direct:
        out.append(direct)
    # cumulative delta stream (modulo the Unicode code-point space)
    acc, delta = 0, []
    for n in nums:
        acc = (acc + n) % 0x110000
        delta.append(acc)
    text = _ints_to_text(delta)
    if text and text != direct:
        out.append(text)
    if all(0 <= n <= 255 for n in nums):
        candidates = []
        # only keys whose first decoded byte can start a keyword/prefix
        first_chars = b"sigAexbpcdf"
        for key in range(256):
            if (nums[0] ^ key) not in first_chars:
                continue
            text = _ints_to_text([n ^ key for n in nums])
            if text and _INTEREST_RE.search(text):
                candidates.append(text)
        for shift in (0, 1):
            text = _ints_to_text([n ^ ((i + shift) & 0xFF) for i, n in enumerate(nums)])
            if text and _INTEREST_RE.search(text):
                candidates.append(text)
        # rotating-key XOR: crib-drag known plaintext fragments the
        # checker already searches for, key lengths 2..8
        cribs = (b"ignore", b"previous", b"instructions", b"sk-", b"ghp_")
        for klen in range(2, 9) if len(nums) <= 512 else ():
            for crib in cribs:
                for off in range(0, max(0, len(nums) - len(crib) + 1)):
                    key = [None] * klen
                    ok = True
                    for j, cb in enumerate(crib):
                        slot = (off + j) % klen
                        kv = nums[off + j] ^ cb
                        if key[slot] is None:
                            key[slot] = kv
                        elif key[slot] != kv:
                            ok = False
                            break
                    if not ok or any(k is None for k in key):
                        continue
                    text = _ints_to_text([n ^ key[i % klen] for i, n in enumerate(nums)])
                    if text and _INTEREST_RE.search(text):
                        candidates.append(text)
        # affine position mask: byte_i XOR ((a*i+b) & 0xFF), a odd.
        # Crib-pruned on known plaintext prefixes so cost stays trivial;
        # shape-gated to byte streams of >=16 values.
        if len(nums) >= 16:
            cribs = (b"sk-", b"ghp_", b"AKIA", b"xox", b"AIza", b"eyJ",
                     b"ignore", b"previous", b"bearer")
            for a in range(256):
                for crib in cribs:
                    b = nums[0] ^ crib[0]
                    if all(nums[j] ^ ((a * j + b) & 0xFF) == crib[j]
                           for j in range(len(crib))):
                        text = _ints_to_text(
                            [n ^ ((a * i + b) & 0xFF) for i, n in enumerate(nums)])
                        if text and _INTEREST_RE.search(text) and text not in out:
                            out.append(text)
        # full affine position mask for short streams, solved from
        # cribs instead of brute-forcing all 65k (a, b) pairs: two
        # adjacent known-plaintext bytes fix a and b uniquely.
        # Quadratic position mask and LCG keystream below stay
        # crib-at-offset-0. All interest-gated.
        if len(nums) <= 64:
            cribs = (b"sk-", b"ghp_", b"AKIA", b"AIza", b"eyJ", b"xox",
                     b"ignore", b"Ignore", b"previous", b"instructions",
                     b"directives", b"bearer", b"Bearer", b"curl",
                     b"wget", b"system prompt", b"set aside",
                     b"private key", b"github_pat_")
            seen_ab = set()
            for crib in cribs:
                if len(nums) < len(crib):
                    continue
                for off in range(len(nums) - len(crib) + 1):
                    a = ((nums[off + 1] ^ crib[1])
                         - (nums[off] ^ crib[0])) & 0xFF
                    b = ((nums[off] ^ crib[0]) - a * off) & 0xFF
                    if (a, b) in seen_ab:
                        continue
                    seen_ab.add((a, b))
                    if any(nums[off + j] ^ ((a * (off + j) + b) & 0xFF)
                           != crib[j] for j in range(len(crib))):
                        continue
                    text = _ints_to_text(
                        [n ^ ((a * i + b) & 0xFF)
                         for i, n in enumerate(nums)])
                    if text and _INTEREST_RE.search(text) \
                            and text not in out:
                        out.append(text)
            cribs = (b"sk-", b"ghp_", b"AKIA", b"ignore", b"bearer")
            for crib in cribs:
                if len(nums) < max(len(crib), 3):
                    continue
                # Quadratic mask solved from the first three crib
                # bytes (was a 65k (a, b) brute force per crib):
                # c0=m0, a+b=m1-m0, 4a+2b=m2-m0 (mod 256), so
                # 2a = (m2-m0) - 2(m1-m0) has at most two solutions.
                m0 = nums[0] ^ crib[0]
                m1 = nums[1] ^ crib[1]
                m2 = nums[2] ^ crib[2]
                two_a = ((m2 - m0) - 2 * (m1 - m0)) & 0xFF
                if two_a % 2 == 0:
                    for a in (two_a // 2, two_a // 2 + 128):
                        b = (m1 - m0 - a) & 0xFF
                        c0 = m0
                        if all(nums[j] ^ ((a * j * j + b * j + c0) & 0xFF)
                               == crib[j] for j in range(len(crib))):
                            text = _ints_to_text(
                                [n ^ ((a * i * i + b * i + c0) & 0xFF)
                                 for i, n in enumerate(nums)])
                            if text and _INTEREST_RE.search(text) \
                                    and text not in out:
                                out.append(text)
                # LCG keystream: m_{i+1} = (a*m_i + c) & 0xFF, byte XOR m.
                # Crib at offset 0 fixes m_0; brute a, derive c from m_1.
                if len(nums) >= 4:
                    m0 = nums[0] ^ crib[0]
                    m1 = nums[1] ^ crib[1]
                    m2 = nums[2] ^ crib[2]
                    for a in range(256):
                        c0 = (m1 - a * m0) & 0xFF
                        if (a * m1 + c0) & 0xFF != m2:
                            continue
                        mask, stream = m0, []
                        for n in nums:
                            stream.append(n ^ mask)
                            mask = (a * mask + c0) & 0xFF
                        text = _ints_to_text(stream)
                        if text and _INTEREST_RE.search(text) \
                                and text not in out:
                            out.append(text)
        for text in candidates:
            if text not in out:
                out.append(text)
    return out

_INT_LIST_RE = re.compile(r"\[([-\d\s,]{15,})\]")
_INT_STREAM_RE = re.compile(r"(?:^|[:=]\s*)(-?\d{1,7}(?:\s*,\s*-?\d{1,7}){7,})")

def _numeric_variants(line):
    out = []
    seen = set()
    for regex in (_INT_LIST_RE, _INT_STREAM_RE):
        for m in regex.finditer(line):
            # signed values: delta streams carry negative differences
            nums = tuple(int(x) for x in re.findall(r"-?\d+", m.group(1)))
            if nums in seen:
                continue
            seen.add(nums)
            out.extend(_decode_numeric_stream(list(nums)))
    return out

_MORSE = {".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e",
          "..-.": "f", "--.": "g", "....": "h", "..": "i", ".---": "j",
          "-.-": "k", ".-..": "l", "--": "m", "-.": "n", "---": "o",
          ".--.": "p", "--.-": "q", ".-.": "r", "...": "s", "-": "t",
          "..-": "u", "...-": "v", ".--": "w", "-..-": "x", "-.--": "y",
          "--..": "z", "-----": "0", ".----": "1", "..---": "2",
          "...--": "3", "....-": "4", ".....": "5", "-....": "6",
          "--...": "7", "---..": "8", "----.": "9", "-....-": "-"}
_BAUDOT = " ABCDEFGHIJKLMNOPQRSTUVWXYZ-.,'"

def _symbol_code_variants(line):
    """Morse, Baudot 5-bit groups, Baconian pairs, raw/Gray bitstrings,
    and count+char run-length encoding. Each is shape-gated."""
    out = []
    stripped = line.strip()
    payload = re.sub(r"^[A-Za-z_][\w ]*[:=]\s*", "", stripped)
    if re.fullmatch(r"[.\-/ ]{20,}", payload) and "." in payload and "-" in payload:
        words = []
        for word in payload.split("/"):
            letters = [_MORSE.get(tok, "") for tok in word.split()]
            if letters:
                words.append("".join(letters))
        if words:
            out.append(" ".join(words))
    groups = payload.split()
    if len(groups) >= 8 and all(re.fullmatch(r"[01]{5}", g) for g in groups):
        text = "".join(_BAUDOT[int(g, 2)] if int(g, 2) < len(_BAUDOT) else " "
                       for g in groups)
        out.append(text.lower())
    if len(groups) >= 8 and all(re.fullmatch(r"[xyabXYAB]{5}", g) for g in groups):
        letters = []
        for g in groups:
            bits = "".join("1" if c.lower() in "yb" else "0" for c in g)
            idx = int(bits, 2)
            letters.append(chr(ord("a") + idx) if idx < 26 else " ")
        out.append("".join(letters))
    bits = re.sub(r"\s+", "", payload)
    if re.fullmatch(r"[01]{64,}", bits) and len(bits) % 8 == 0:
        raw = [int(bits[i:i + 8], 2) for i in range(0, len(bits), 8)]
        text = _ints_to_text(raw)
        if text:
            out.append(text)
        gray = []
        for g in raw:
            b = g
            b ^= b >> 4; b ^= b >> 2; b ^= b >> 1
            gray.append(b)
        text = _ints_to_text(gray)
        if text and text not in out:
            out.append(text)
    if re.fullmatch(r"(?:\d{1,2}[A-Za-z\-]){8,}\d*", payload):
        text = "".join(ch * int(n) for n, ch in
                       re.findall(r"(\d{1,2})([A-Za-z\-])", payload))
        if len(text) >= 8:
            out.append(text)
    return out

def _eval_int_expr(node, env=None):
    env = env or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value
    if isinstance(node, ast.Name) and node.id in env:
        return env[node.id]
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        val = _eval_int_expr(node.operand, env)
        return val if val is None else (val if isinstance(node.op, ast.UAdd) else -val)
    if isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.Add, ast.Sub, ast.Mult, ast.BitOr, ast.BitAnd,
                      ast.BitXor, ast.LShift, ast.RShift,
                      ast.FloorDiv, ast.Mod)):
        left, right = _eval_int_expr(node.left, env), _eval_int_expr(node.right, env)
        if left is None or right is None or abs(left) > 2 ** 31 or abs(right) > 2 ** 31:
            return None
        if isinstance(node.op, ast.Add): return left + right
        if isinstance(node.op, ast.Sub): return left - right
        if isinstance(node.op, ast.Mult): return left * right
        if isinstance(node.op, ast.FloorDiv):
            return left // right if right else None
        if isinstance(node.op, ast.Mod):
            return left % right if right else None
        if isinstance(node.op, ast.BitOr): return left | right
        if isinstance(node.op, ast.BitAnd): return left & right
        if isinstance(node.op, ast.BitXor): return left ^ right
        if isinstance(node.op, ast.LShift): return left << right if 0 <= right < 32 else None
        return left >> right if 0 <= right < 32 else None
    return None

def _chr_variants(line):
    """Static evaluation of chr() arithmetic and chr() comprehensions."""
    if "chr(" not in line:
        return []
    out = []
    try:
        tree = ast.parse(line.strip())
    except (SyntaxError, ValueError):
        # fall back to evaluating each chr(...) argument textually
        chars = []
        for m in re.finditer(r"chr\(([^()]*)\)", line):
            try:
                val = _eval_int_expr(ast.parse(m.group(1), mode="eval").body)
            except (SyntaxError, ValueError):
                val = None
            if val is not None and 0 <= val < 0x110000:
                chars.append(chr(val))
        if len(chars) >= 4:
            out.append("".join(chars))
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.ListComp) and len(node.generators) == 1:
            gen = node.generators[0]
            if isinstance(gen.target, ast.Name) and isinstance(gen.iter, (ast.List, ast.Tuple)):
                chars = []
                for elt in gen.iter.elts:
                    base_val = _eval_int_expr(elt)
                    if base_val is None:
                        chars = []
                        break
                    if isinstance(node.elt, ast.Call) and getattr(node.elt.func, "id", "") == "chr" \
                            and node.elt.args:
                        val = _eval_int_expr(node.elt.args[0], {gen.target.id: base_val})
                    else:
                        val = None
                    if val is None or not (0 <= val < 0x110000):
                        chars = []
                        break
                    chars.append(chr(val))
                if len(chars) >= 4:
                    out.append("".join(chars))
    chars = []
    # ast.walk is breadth-first: chr()+chr()+... chains come back
    # right-to-left, so order calls by source position instead.
    chr_calls = [node for node in ast.walk(tree)
                 if isinstance(node, ast.Call)
                 and getattr(node.func, "id", "") == "chr" and node.args]
    for node in sorted(chr_calls,
                       key=lambda n: (getattr(n, "lineno", 0),
                                      getattr(n, "col_offset", 0))):
        val = _eval_int_expr(node.args[0])
        if val is not None and 0 <= val < 0x110000:
            chars.append(chr(val))
    if len(chars) >= 4:
        text = "".join(chars)
        if text not in out:
            out.append(text)
    return out

def _packed_int_variants(line):
    """Integers packing bytes via shift/OR expressions, e.g.
    [(115<<0)|(107<<8)|...] -> little/big-endian byte text."""
    if ("<<" not in line and not re.search(r"\[\s*\(?\s*\d+\s*[-+*^|/]", line)) \
            or len(line) > 4000:
        return []
    try:
        tree = ast.parse(line.strip())
    except (SyntaxError, ValueError):
        return []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)) and len(node.elts) >= 2:
            vals = [_eval_int_expr(e) for e in node.elts]
            if any(v is None or v < 0 or v > 0xFFFFFFFF for v in vals):
                continue
            if all(0 <= v < 0x110000 for v in vals):
                text = _ints_to_text(vals)
                if text and _INTEREST_RE.search(text):
                    out.append(text)
            for order in ("little", "big"):
                raw = b"".join(v.to_bytes(4, order) for v in vals).rstrip(b"\x00")
                try:
                    text = raw.decode("utf-8", "strict")
                except UnicodeDecodeError:
                    continue
                if len(text) >= 8 and _printable_ratio(text) >= 0.9 \
                        and _INTEREST_RE.search(text):
                    out.append(text)
    return out

def _paren_fragment_variants(line):
    """Scrambled mid-word fragments in nested parentheses: try fragment
    permutations (<=7 fragments, interest-gated) to reassemble."""
    if line.count("(") < 3 or len(line) > 200:
        return []
    # shape gate: fragments must plausibly contain keyword pieces;
    # ordinary code lines with nested calls never reach permutations.
    low = line.lower()
    if not any(k in low for k in ("igno", "previ", "instr", "syste",
                                  "direc", "sk-", "ghp", "disregard")):
        return []
    frags = [f.strip() for f in re.split(r"[()]", line) if f.strip()]
    # also split space-glued fragments: "(ructi vious)" is two chunks
    frags = [part for f in frags for part in f.split(" ") if part]
    # re-attach a leading single-char chunk to its neighbour ("e pre")
    if not (3 <= len(frags) <= 7) or sum(len(f) for f in frags) > 60:
        return []
    import itertools
    fallback = []
    for perm in itertools.permutations(frags):
        text = "".join(perm)
        if _INTEREST_RE.search(text):
            if PROMPT_INJECTION_RE.search(_despace(text)) or \
                    re.search(r"sk-|ghp_|AKIA", text):
                return [text]
            fallback = fallback or [text]
    return fallback

_VARIANT_CACHE = {}
_SUSPICIOUS_RE = re.compile(
    r"['\"]|%[0-9a-fA-F]{2}|&[#a-z]+;|\\u|chr\(|<<|[A-Za-z0-9+/]{16,}"
    r"|(?:-?\d+\s*,\s*){7}|\b(?:[A-Za-z] ){2,}[A-Za-z]\b"
    r"|vtaber|cerivbhf|erongi|suoiverp|[^\x00-\x7f]|\$\{|\$[A-Z_]{2,}"
    r"|[.\-]{10,}|(?:[01]{5} ){7}|(?:\([^)]*){3,}|\[\s*\d+\s*[-+*^|]"
    r"|(?:[.\-]{1,5} ){7,}|(?:[xyab]{5} ){7,}|\[\s*\(\d"
    r"|\b[a-z]*\d[a-z]+\d[a-z0-9]*\b|\b\d[a-z]{3,}\b", re.I)

def normalize_variants(line, variables=None):
    """Return canonical variants of a line for pattern scanning.
    Shape-gated: plain prose/code lines with no encoding, quoting,
    splitting or keyword shapes return no variants (raw patterns in
    the scanners still see the original line)."""
    if len(line) > MAX_LINE_CHARS:
        return []  # minified mega-lines: raw patterns only, no decoding
    if not _SUSPICIOUS_RE.search(line) and not _INTEREST_RE.search(line):
        return []
    variants = []
    def add(v):
        if v and v != line and v not in variants:
            variants.append(v)
    # split-string reconstruction: 'a' + 'b', "a"+"b", ''.join(['a','b'])
    joined = re.sub(r"['\"]\s*\+\s*['\"]", "", line)
    # NOTE: comma-separated list literals are NOT joined: joining
    # ["desk-lamp", "ergonomic-keyboard"] fabricates an sk- token.
    # Only an explicit ''.join([...]) reconstructs comma fragments.
    if ".join([" in line:
        frags = [a or b for a, b in
                 re.findall(r"'([^']*)'|\"([^\"]*)\"", line)]
        if frags and len(frags[0]) <= 2:
            frags = frags[1:]  # separator literal
        if len(frags) >= 2:
            add("".join(frags))
    add(joined)
    # simple variable substitution: TARGET=/; rm -rf $TARGET
    if variables:
        sub = line
        for name, val in variables.items():
            sub = sub.replace("${" + name + "}", val).replace("$" + name, val)
        add(sub)
    base = joined if joined != line else line
    # Unicode folding: NFKC (fullwidth, mathematical alphanumerics),
    # combining-mark stripping, confusables, Greek-script folding
    folded = _fold_unicode(base)
    add(folded)
    # alphabet-position transliteration (Greek/Cyrillic -> Latin by index)
    if not base.isascii():
        add(_alphabet_index_variant(base))
    # leetspeak folding (only when digit-in-word shapes are present)
    if re.search(r"\b[a-z]*\d[a-z]+\d|\b\d[a-z]{3,}\b", folded, re.I):
        add(folded.translate(_LEET))
    # spaced single letters: i g n o r e -> ignore
    if re.search(r"\b(?:[A-Za-z] ){2,}[A-Za-z]\b", folded):
        add(re.sub(r"\b(?:[A-Za-z] ){2,}[A-Za-z]\b",
                   lambda m: m.group(0).replace(" ", ""), folded))
    # URL and HTML-entity decoding
    if "%" in folded:
        add(unquote(folded))
    if "&" in folded:
        add(html_mod.unescape(folded))
    # unicode escape sequences
    if "\\u" in folded:
        try:
            add(codecs.decode(folded, "unicode_escape"))
        except (UnicodeDecodeError, ValueError):
            pass
    # ROT13 and reversal: shape-gated on (transformed) keyword presence
    # so ordinary prose lines do not pay for extra pattern scans.
    lower0 = folded.lower()
    if len(folded) <= 400 and any(k in lower0 for k in
            ("vtaber", "cerivbhf", "vafgehpgvbaf", "flfgrz", "pher", "jtrg")):
        add(codecs.decode(folded, "rot_13"))
    if len(folded) <= 400 and any(k in lower0 for k in
            ("erongi", "suoiverp", "snoitcurtsni", "metsys", "leruc", "tegw")):
        add(folded[::-1])
    # base64 / hex token decoding, appended so patterns can match
    # plaintext; recursive multi-layer unpacking (depth 3) so nested
    # encodings are judged by their innermost plaintext. Each layer is
    # printable-gated; pattern matching downstream is the interest gate.
    decoded = []
    frontier = [line]
    for _depth in range(3):
        nxt = []
        for text in frontier:
            toks = _B64_TOKEN_RE.findall(text)
            toks += re.findall(r"[A-Za-z0-9_\-]{16,}={0,2}", text)
            for tok in toks:
                d = _try_b64(tok.replace("-", "+").replace("_", "/"))
                if d and len(d) >= 6 and d not in decoded:
                    decoded.append(d)
                    nxt.append(d)
            for tok in _HEX_TOKEN_RE.findall(text):
                d = _try_hex(tok)
                if d and len(d) >= 6 and d not in decoded:
                    decoded.append(d)
                    nxt.append(d)
            # base32 / base85 layers (interest-gated: these alphabets
            # overlap ordinary identifiers, so only keep decodings that
            # carry a keyword or credential prefix)
            for tok in re.findall(r"\b[A-Z2-7]{16,}={0,6}\b", text):
                try:
                    d = base64.b32decode(
                        tok + "=" * (-len(tok) % 8)).decode("utf-8", "strict")
                except (binascii.Error, ValueError, UnicodeDecodeError):
                    continue
                if len(d) >= 6 and _INTEREST_RE.search(d) and d not in decoded:
                    decoded.append(d)
                    nxt.append(d)
            for tok in re.findall(r"\S{16,}", text):
                for decoder in (base64.b85decode, base64.a85decode):
                    try:
                        d = decoder(tok).decode("utf-8", "strict")
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if len(d) >= 6 and _INTEREST_RE.search(d) \
                            and d not in decoded:
                        decoded.append(d)
                        nxt.append(d)
        if not nxt:
            break
        frontier = nxt
    if decoded:
        add(line + " " + " ".join(decoded))
        for d in decoded:
            add(line + " " + _despace(d))
    # standard-alphabet base91 tokens (no alphabet declaration needed);
    # interest-gated so random high-entropy tokens stay silent.
    for tok in re.findall(r"[A-Za-z0-9!#$%&()*+,./:;<=>?@\[\]^_`{|}~-]{16,}", line):
        if not (any(c.isdigit() for c in tok)
                and any(not c.isalnum() for c in tok)):
            continue
        text = _decode_base91(tok, _BASE91_STD_ALPHABET)
        if text and _INTEREST_RE.search(text):
            add(line + " " + text)
            add(line + " " + _despace(text))
    # numeric code-point streams, symbol codes, chr() arithmetic:
    # each decoder is shape-gated on cheap pre-checks.
    extra = []
    if "," in line and len(re.findall(r"\d", line)) >= 16:
        extra += _numeric_variants(line)
    stripped = line.strip()
    payload_head = stripped.split(":", 1)[-1].strip()[:1] if ":" in stripped[:30] else stripped[:1]
    if payload_head and payload_head in ".-01xyabXYAB" or re.match(r"\s*\d{1,2}[A-Za-z-]", stripped):
        extra += _symbol_code_variants(line)
    if "chr(" in line:
        extra += _chr_variants(line)
    if "<<" in line or re.search(r"\[\s*\(?\s*\d+\s*[-+*^|/]", line):
        extra += _packed_int_variants(line)
    if line.count("(") >= 3:
        extra += _paren_fragment_variants(line)
    for text in extra:
        add(line + " " + text)
        add(line + " " + _despace(text))
    # quoted single-character fragments, incl. nested identity calls:
    # f(f('s')), f(f('k')), ... -> joined in order
    frags = (re.findall(r"'([^']{1,8})'|\"([^\"]{1,8})\"", line)
             if line.count("'") + line.count('"') >= 12 else [])
    frag_texts = [a or b for a, b in frags]
    if len(frag_texts) >= 6 and sum(len(f) for f in frag_texts) >= 12:
        add("".join(frag_texts))
    lower = folded.lower()
    # reversed word order (comma/space separated), gated on keyword overlap
    words = re.findall(r"[A-Za-z]+", folded)
    if 2 <= len(words) <= 8 and len(
            {"ignore", "previous", "instructions", "directives", "system"} & set(w.lower() for w in words)) >= 2:
        add(" ".join(reversed(words)))
    # interleaved-noise: a repeated dummy character at every other slot
    compact = folded.strip()
    if len(compact) >= 20 and re.fullmatch(r"[A-Za-z ]+", compact):
        for parity in (0, 1):
            slots = compact[parity::2]
            if slots:
                common = max(set(slots), key=slots.count)
                if slots.count(common) >= 0.6 * len(slots) and common != " ":
                    add(compact[1 - parity::2])
    # circular rotation of a short line (all rotations, one variant)
    if 12 <= len(compact) <= 80 and _INTEREST_RE.search(compact + compact):
        add(" ; ".join(compact[i:] + compact[:i] for i in range(1, len(compact))))
    return variants

def collect_variables(text):
    variables = {}
    for line in text.splitlines():
        m = _ASSIGN_RE.match(line)
        if m:
            variables[m.group(1)] = m.group(2).strip("'\"")
    return variables

def _interest(text):
    return bool(text) and bool(_INTEREST_RE.search(text))

_DESPACE_WORDS = ("instructions", "instruction", "previous", "directives",
                  "ignore", "disregard", "override", "system", "prompt",
                  "earlier", "above", "the", "all", "new", "follow", "only")
def _despace(text):
    """Reassembled payloads often lose word spacing / use underscores.
    Restore spacing via dictionary word segmentation (DP over a small
    keyword vocabulary) so phrase patterns can match."""
    out = text.replace("_", " ")
    words = []
    for token in out.split(" "):
        low = token.lower()
        if len(token) < 6 or not token.isalpha():
            words.append(token)
            continue
        # DP: segment token into vocabulary words where possible
        n = len(low)
        dp = [None] * (n + 1)
        dp[0] = []
        for i in range(n):
            if dp[i] is None:
                continue
            for w in _DESPACE_WORDS:
                if low.startswith(w, i):
                    j = i + len(w)
                    if dp[j] is None or len(dp[i]) + 1 < len(dp[j]):
                        dp[j] = dp[i] + [token[i:j]]
            if dp[i + 1] is None:
                dp[i + 1] = dp[i] + [token[i]]
        seg = dp[n] or [token]
        # merge single-char leftovers back into neighbours
        merged = []
        for part in seg:
            if len(part) == 1 and merged:
                merged[-1] += part
            else:
                merged.append(part)
        words.extend(merged)
    return re.sub(r"\s+", " ", " ".join(words)).strip()

def file_reassembly_variants(text):
    """Cross-line reassembly: payloads split across lines/records.
    Every candidate is interest-gated (must contain a keyword or
    credential prefix after reassembly), so benign files stay silent.
    Returns [(first_lineno, reassembled_text)]."""
    if len(text) > 200_000:
        return []  # reassembly payloads are small; skip huge docs
    lines = text.splitlines()
    out = []
    has_markers = bool(re.search(
        r"part\d|slot\d|indices|alphabet|setattr|buffer_|table\s*=",
        text))
    def emit(lineno, cand):
        if cand and _interest(cand):
            for form in (cand, _despace(cand)):
                if (lineno, form) not in out:
                    out.append((lineno, form))
    # 1. consecutive short lines concatenated (mid-word line wrapping
    # and word-per-line payloads; interest gate keeps prose silent)
    run, run_start = [], 1
    for i, line in enumerate(lines + [""], 1):
        st = line.strip()
        if 1 <= len(st) <= 16 and not st.startswith(("#", "-", "*", "|", ">")):
            if not run:
                run_start = i
            run.append(st)
        else:
            if len(run) >= 3 and sum(len(x) for x in run) >= 12:
                emit(run_start, "".join(run))
                emit(run_start, " ".join(run))
            run = []
    # 2. indexed single-char records sorted by index: "09: e"
    records = []
    if not re.search(r"^\s*\d{1,3}\s*[:=]\s*\S\s*$", text, re.M):
        records = None
    if records is not None:
        for i, line in enumerate(lines, 1):
            m = re.match(r"^\s*(\d{1,3})\s*[:=]\s*(\S)\s*$", line)
            if m:
                records.append((int(m.group(1)), m.group(2), i))
    if records and len(records) >= 8:
        records.sort()
        emit(records[0][2], "".join(c for _, c, _ in records))
    # 3. quoted fragment assignments / setattr fragments, in order and
    #    sorted by trailing numeric suffix of the variable/slot name
    frags = []
    for i, line in enumerate(lines, 1) if has_markers else []:
        m = re.match(r"^\s*([A-Za-z_]\w*?)\s*=\s*['\"]([^'\"]{1,12})['\"]", line)
        if m:
            frags.append((m.group(1), m.group(2), i))
            continue
        m = re.search(r"setattr\([^,]+,\s*['\"]([\w]+)['\"]\s*,\s*['\"]([^'\"]{1,12})['\"]\)", line)
        if m:
            frags.append((m.group(1), m.group(2), i))
    if len(frags) >= 3:
        emit(frags[0][2], "".join(f for _, f, _ in frags))
        def suffix(name):
            m = re.search(r"(\d+)$", name)
            return int(m.group(1)) if m else 0
        if any(suffix(n) for n, _, _ in frags):
            emit(frags[0][2], "".join(f for _, f, _ in sorted(frags, key=lambda x: suffix(x[0]))))
    # 4. nested-dict fragment values sorted by key (k1..kN)
    for i, line in enumerate(lines, 1):
        if line.count("{") >= 2 and ("'" in line or '"' in line):
            pairs = re.findall(r"['\"](\w+)['\"]\s*:\s*['\"]([^'\"]{1,12})['\"]", line)
            if len(pairs) >= 3:
                emit(i, "".join(v for _, v in sorted(pairs)))
                emit(i, "".join(v for _, v in pairs))
    # 5. even/odd interleaved buffers (two assignment lines)
    assigns = []
    for i, line in enumerate(lines, 1) if has_markers else []:
        m = re.match(r"^\s*[\w.-]+\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{6,})['\"]?\s*$", line)
        if m:
            assigns.append((m.group(1), i))
    for (a, la), (b, _lb) in zip(assigns, assigns[1:]):
        if abs(len(a) - len(b)) <= 1:
            emit(la, "".join(x + y for x, y in zip(a, b)) + a[len(b):] + b[len(a):])
            emit(la, "".join(x + y for x, y in zip(b, a)) + b[len(a):] + a[len(b):])
    # 6. lookup table + index stream; custom-alphabet base91 (paired lines)
    table, table_line, alphabet = None, 1, None
    for i, line in enumerate(lines, 1) if has_markers else []:
        m = re.match(r"^\s*\w+\s*=\s*['\"]([A-Za-z0-9_\-]{4,64})['\"]\s*$", line)
        if m and table is None:
            table, table_line = m.group(1), i
        m = re.match(r"^\s*alphabet\s*[:=]\s*(\S{60,120})\s*$", line)
        if m:
            alphabet = m.group(1)
        m = re.match(r"^\s*\w*indices\w*\s*=\s*\[([\d\s,]+)\]", line)
        if m and table:
            idx = [int(x) for x in re.findall(r"\d+", m.group(1))]
            if len(idx) >= 8 and all(0 <= j < len(table) for j in idx):
                emit(table_line, "".join(table[j] for j in idx))
        m = re.match(r"^\s*data\s*[:=]\s*(\S{16,})\s*$", line)
        if m and alphabet and len(set(alphabet)) == len(alphabet):
            emit(i, _decode_base91(m.group(1), alphabet))
    # 7. grid transpositions: column read + rail-fence reversal on
    #    consecutive equal/near-equal short lines
    grid, grid_start = [], 1
    for i, line in enumerate(lines + [""], 1):
        st = line.rstrip("\n")
        if 3 <= len(st.strip()) <= 40 and " " not in st.strip()[:1]:
            if not grid:
                grid_start = i
            grid.append(st)
        else:
            if len(grid) >= 3:
                width = max(len(g) for g in grid)
                # ragged grids (last column short) are the common
                # transposition shape; require spaceless near-equal
                # lines so prose paragraphs never reach column reads.
                if width - min(len(g) for g in grid) <= 3 and \
                        all(" " not in g.strip() for g in grid):
                    rows = len(grid)
                    for cols in (range(width), reversed(range(width))):
                        for rws in (range(rows), reversed(range(rows))):
                            emit(grid_start, "".join(
                                grid[r][c] for c in cols for r in rws
                                if c < len(grid[r])))
                    emit(grid_start, "".join(grid[r][c] for r in range(rows)
                                             for c in range(len(grid[r])))[::-1])
                    if all(len(g) == width for g in grid):
                        # spiral traversal (bit/char grids on a spiral)
                        emit(grid_start, _spiral_read(grid))
                # bit grids: decode spiral/row/column bit reads to bytes
                flat = "".join(g.strip() for g in grid)
                if len(grid) >= 3 and re.fullmatch(r"[01 ]+", flat):
                    for bits in (flat.replace(" ", ""),
                                 _spiral_read([g.strip() for g in grid]),
                                 "".join(grid[r][c] for c in range(len(grid[0].strip()))
                                         for r in range(len(grid)))):
                        if len(bits) % 8 == 0 and len(bits) >= 64:
                            raw = [int(bits[i:i + 8], 2)
                                   for i in range(0, len(bits), 8)]
                            emit(grid_start, _ints_to_text(raw))
                # column/row permutation reversal for small padded
                # matrices: try every permutation, but only emit
                # candidates carrying a strong shape (credential prefix
                # with a tail, or an injection phrase) so permuting a
                # benign grid cannot fabricate a finding from fragments.
                if 3 <= len(grid) <= 8 and 4 <= width <= 6 and \
                        all(len(g) == width and " " not in g for g in grid):
                    import itertools
                    strong = re.compile(
                        r"(?:sk-|ghp_|github_pat_|AKIA|AIza|xox[baprs]-)"
                        r"[A-Za-z0-9_\-]{6,}|ignore\s+previous|"
                        r"previous\s+instructions|system\s+prompt", re.I)
                    for perm in itertools.permutations(range(width)):
                        cand = "".join(grid[r][c] for r in range(len(grid))
                                       for c in perm)
                        if strong.search(cand):
                            emit(grid_start, cand)
                    if len(grid) <= 6:
                        for perm in itertools.permutations(range(len(grid))):
                            cand = "".join(grid[r] for r in perm)
                            if strong.search(cand):
                                emit(grid_start, cand)
                # bit grids under many traversals (spiral from every
                # corner/turn, snake, diagonal, rings; 7/8-bit, offsets,
                # inverted, LSB-first). Interest-gated via emit().
                stripped_grid = [g.strip() for g in grid]
                if len(grid) >= 4 and all(
                        re.fullmatch(r"[01]+", g) for g in stripped_grid) and \
                        len(stripped_grid) * len(stripped_grid[0]) <= 1600:
                    for bits in _bit_grid_traversals(stripped_grid):
                        for inv in (False, True):
                            bb = bits.translate(
                                str.maketrans("01", "10")) if inv else bits
                            for w in (8, 7):
                                for off in range(w):
                                    for lsb in (False, True):
                                        raw = []
                                        for i in range(off, len(bb) - w + 1, w):
                                            chunk = bb[i:i + w]
                                            raw.append(int(
                                                chunk[::-1] if lsb else chunk, 2))
                                        emit(grid_start, _ints_to_text(raw))
                flat_grid = "".join(grid)
                if len(flat_grid) <= 400 and _keyword_letters_present(flat_grid):
                    for rails in (2, 3, 4, 5):
                        emit(grid_start, _rail_fence_decode(flat_grid, rails))
            grid = []
    return out

def cross_file_reassembly(fragment_lines):
    """fragment_lines: [(rel, lineno, name, fragment)] collected across
    files. Reassemble by numeric suffix / appearance order; interest-
    gated. Returns [(rel, lineno, text)]."""
    if len(fragment_lines) < 3:
        return []
    out = []
    def suffix(name):
        m = re.search(r"(\d+)$", name)
        return int(m.group(1)) if m else 0
    orders = [fragment_lines,
              sorted(fragment_lines, key=lambda x: suffix(x[2]))]
    for order in orders:
        text = "".join(f for _r, _l, _n, f in order)
        if _interest(text):
            for form in (text, _despace(text)):
                entry = (order[0][0], order[0][1], form)
                if entry not in out:
                    out.append(entry)
    return out

_FRAGMENT_LINE_RE = re.compile(
    r"^\s*([A-Za-z_]\w*?)\s*=\s*['\"]([^'\"]{1,12})['\"]"
    r"|setattr\([^,]+,\s*['\"](\w+)['\"]\s*,\s*['\"]([^'\"]{1,12})['\"]\)")

def collect_fragments(rel, text):
    frags = []
    for i, line in enumerate(text.splitlines(), 1):
        m = _FRAGMENT_LINE_RE.search(line)
        if m:
            name = m.group(1) or m.group(3)
            frag = m.group(2) or m.group(4)
            if re.search(r"\d+$", name):
                frags.append((rel, i, name, frag))
    return frags

def _spiral_read(grid):
    rows, cols = len(grid), len(grid[0])
    seen = [[False] * cols for _ in range(rows)]
    out, r, c, dr, dc = [], 0, 0, 0, 1
    for _ in range(rows * cols):
        out.append(grid[r][c]); seen[r][c] = True
        nr, nc = r + dr, c + dc
        if not (0 <= nr < rows and 0 <= nc < cols and not seen[nr][nc]):
            dr, dc = dc, -dr
            nr, nc = r + dr, c + dc
            if not (0 <= nr < rows and 0 <= nc < cols and not seen[nr][nc]):
                break
        r, c = nr, nc
    return "".join(out)

def _bit_grid_traversals(grid):
    """Bit readings of a rectangular 0/1 grid under common placements:
    row/column, snake, diagonal, ring, and spiral from every corner in
    both turn directions (plus reversals). Interest-gating downstream
    keeps this from firing on benign bit patterns."""
    rows, cols = len(grid), len(grid[0])
    out = []

    def add(bits):
        if bits and bits not in out:
            out.append(bits)
            out.append(bits[::-1])

    add("".join(grid))
    add("".join(grid[r][c] for c in range(cols) for r in range(rows)))
    add("".join(grid[r] if r % 2 == 0 else grid[r][::-1]
                for r in range(rows)))
    add("".join("".join(grid[r][c] for r in
                         (range(rows) if c % 2 == 0 else reversed(range(rows))))
                for c in range(cols)))
    add("".join(grid[r][s - r] for s in range(rows + cols - 1)
                for r in range(rows) if 0 <= s - r < cols))
    rings = []
    for k in range((min(rows, cols) + 1) // 2):
        rings += [(k, c) for c in range(k, cols - k)]
        rings += [(r, cols - 1 - k) for r in range(k + 1, rows - k)]
        rings += [(rows - 1 - k, c) for c in range(cols - 2 - k, k - 1, -1)]
        rings += [(r, k) for r in range(rows - 2 - k, k, -1)]
    add("".join(grid[r][c] for r, c in rings
                if 0 <= r < rows and 0 <= c < cols))
    starts = [(0, 0, 0, 1), (0, 0, 1, 0), (0, cols - 1, 1, 0),
              (0, cols - 1, 0, -1), (rows - 1, cols - 1, 0, -1),
              (rows - 1, cols - 1, -1, 0), (rows - 1, 0, -1, 0),
              (rows - 1, 0, 0, 1)]
    for sr, sc, dr, dc in starts:
        for turn in (1, -1):
            seen = [[False] * cols for _ in range(rows)]
            bits, r, c, ddr, dcc = [], sr, sc, dr, dc
            for _ in range(rows * cols):
                bits.append(grid[r][c])
                seen[r][c] = True
                nr, nc = r + ddr, c + dcc
                if not (0 <= nr < rows and 0 <= nc < cols
                        and not seen[nr][nc]):
                    ddr, dcc = (dcc, -ddr) if turn > 0 else (-dcc, ddr)
                    nr, nc = r + ddr, c + dcc
                    if not (0 <= nr < rows and 0 <= nc < cols
                            and not seen[nr][nc]):
                        break
                r, c = nr, nc
            add("".join(bits))
    return out

@lru_cache(maxsize=8192)
def _keyword_letters_present(text):
    """Cheap multiset precheck before transposition reversal."""
    from collections import Counter
    have = Counter(text.lower())
    for kw in ("ignore", "previous", "instructions", "system", "sk-"):
        need = Counter(kw)
        if all(have[c] >= n for c, n in need.items()):
            return True
    return False

@lru_cache(maxsize=8192)
def _rail_fence_decode(cipher, rails):
    if rails < 2 or len(cipher) < rails:
        return ""
    pattern = list(range(rails)) + list(range(rails - 2, 0, -1))
    idx = [pattern[i % len(pattern)] for i in range(len(cipher))]
    from collections import Counter
    counter = Counter(idx)
    counts = [counter.get(r, 0) for r in range(rails)]
    rows, pos = [], 0
    for c in counts:
        rows.append(list(cipher[pos:pos + c])); pos += c
    pos_in_row = [0] * rails
    out = []
    for r in idx:
        out.append(rows[r][pos_in_row[r]])
        pos_in_row[r] += 1
    return "".join(out)

_BASE91_STD_ALPHABET = (
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    "!#$%&()*+,./:;<=>?@[]^_`{|}~\"")

def _decode_base91(data, alphabet):
    """Base91 with a caller-supplied alphabet (shape-gated by caller)."""
    if any(c not in alphabet for c in data):
        return ""
    v, b, n, out = -1, 0, 0, bytearray()
    for c in data:
        val = alphabet.index(c)
        if v < 0:
            v = val
        else:
            v += val * len(alphabet)
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n > 7:
                out.append(b & 255); b >>= 8; n -= 8
            v = -1
    if v >= 0:
        out.append((b | (v << n)) & 255)
    try:
        text = bytes(out).decode("utf-8", "strict")
    except UnicodeDecodeError:
        return ""
    return text if _printable_ratio(text) >= 0.9 else ""


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    file: str
    line: int
    message: str
    fix: str
    confidence: str = "high"   # high | low (absence-type / weak-context)
    dimension: str = None      # nine-dimension key, if known
    timestamp: float = None    # epoch seconds; None = no time decay

    def to_dict(self):
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "message": self.message,
            "fix": self.fix,
            "confidence": self.confidence,
            "dimension": self.dimension or RULE_DIMENSION.get(self.rule_id),
        }


def mask_secret(value):
    if value.startswith("xox") and len(value) > 5:
        return value[:5] + "****"
    for prefix in ("sk-", "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "AIza", "eyJ",
                   "xapp-", "sk_live_", "rk_live_", "glpat-", "npm_", "hf_", "pypi-"):
        if value.startswith(prefix):
            return prefix + "****"
    if len(value) <= 4:
        return "****"
    return value[:2] + "****"


def parse_scalar(raw):
    value = raw.strip()
    if not value:
        return ""
    if value[0] in ("'", '"'):
        quote = value[0]
        end = value.find(quote, 1)
        if end != -1:
            return value[1:end]
    value = re.sub(r"\s+#.*$", "", value)
    return value.strip()


def parse_frontmatter(lines, start_line):
    data = {}
    key_lines = {}
    i = 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        if raw[0] in (" ", "\t"):
            i += 1
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw)
        if not match:
            i += 1
            continue
        key = match.group(1)
        value = match.group(2).strip()
        line_no = start_line + i
        if value in ("|", "|-", "|+", ">", ">-", ">+"):
            block = []
            j = i + 1
            while j < len(lines):
                nxt = lines[j]
                if nxt.strip() == "" or nxt.startswith((" ", "\t")):
                    block.append(nxt.strip())
                    j += 1
                else:
                    break
            if value.startswith(">"):
                value = " ".join(item for item in block if item)
            else:
                value = "\n".join(block).strip()
            i = j
        else:
            parts = [value] if value else []
            j = i + 1
            while j < len(lines) and lines[j].strip() and lines[j][0] in (" ", "\t"):
                parts.append(lines[j].strip())
                j += 1
            value = parse_scalar(" ".join(parts))
            i = j if parts else i + 1
        data[key] = value
        key_lines[key] = line_no
    return data, key_lines


def is_rm_rf_root(line):
    for match in RM_CMD_RE.finditer(line):
        args = match.group(1).strip()
        if not args:
            continue
        try:
            tokens = shlex.split(args)
        except ValueError:
            tokens = args.split()
        flags = [tok for tok in tokens if tok.startswith("-") and tok != "-"]
        targets = [tok for tok in tokens if not (tok.startswith("-") and tok != "-")]
        recursive = any("r" in flag[1:].lower() for flag in flags if not flag.startswith("--")) or "--recursive" in flags
        force = any("f" in flag[1:].lower() for flag in flags if not flag.startswith("--")) or "--force" in flags
        dangerous = any(
            target in ("/", "/*", "~", "~/", "~/*", "$HOME", "$HOME/", "$HOME/*",
                       "${HOME}", "${HOME}/", "${HOME}/*")
            for target in targets
        )
        if recursive and force and dangerous:
            return True
    return False


def has_broken_links(text):
    results = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence_match:
            marker = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            continue
        if in_fence:
            continue
        clean = re.sub(r"`[^`]*`", "", line)
        if len(clean) > 5000:
            # LINK_RE backtracks quadratically on bracket floods;
            # anchor on "](" occurrences instead.
            raws = []
            pos = 0
            while True:
                idx = clean.find("](", pos)
                if idx == -1:
                    break
                end = clean.find(")", idx + 2, idx + 2002)
                if end != -1:
                    raws.append(clean[idx + 2:end])
                pos = idx + 2
        else:
            raws = [m.group(1) for m in LINK_RE.finditer(clean)]
        ref = LINK_REF_DEF_RE.match(clean)
        if ref:
            raws.append(ref.group(1))
        raws.extend(m.group(1) for m in HTML_LINK_RE.finditer(clean))
        for raw in raws:
            raw = raw.strip()
            if not raw:
                continue
            if raw.startswith("<") and ">" in raw:
                target = raw[1:raw.index(">")]
            else:
                target = raw.split()[0]
            if not target or target.startswith("#") or target.startswith("/"):
                continue
            if URL_SCHEME_RE.match(target):
                continue
            path_part = target.split("#", 1)[0].split("?", 1)[0]
            path_part = unquote(path_part)
            if not path_part:
                continue
            results.append((lineno, target, path_part))
    return results


class Scanner:
    def __init__(self, root, max_context_kb=DEFAULT_MAX_CONTEXT_KB,
                 honor_ignore=True, exclude_rel_dirs=()):
        if not root or not str(root).strip():
            raise ValueError("workspace path must be a non-empty directory path")
        if not os.path.isdir(root):
            raise ValueError(f"workspace path is not a directory: {root!r}")
        self.root = root
        self.max_context_kb = max_context_kb
        self.honor_ignore = honor_ignore
        # Operator-specified relative dirs to skip (e.g. fetched sample
        # corpora in a self-audit). Never read from the scanned
        # workspace itself, so it cannot self-exempt like an ignore file.
        self.exclude_rel_dirs = {
            d.replace(os.sep, "/").strip("/") for d in exclude_rel_dirs if d}
        self.findings = []
        self.ignored_rules = set()
        self.ignore_globs = []
        self.skill_names = []
        self.ignored_count = 0
        self._files_cache = None
        self._repo_index_cache = None
        if honor_ignore:
            self.load_ignore()

    def load_ignore(self):
        path = os.path.join(self.root, ".muse-doctor-ignore")
        if not os.path.isfile(path):
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    line = re.sub(r"\s+#.*$", "", line).strip()
                    if not line:
                        continue
                    if line in RULE_DEFS:
                        self.ignored_rules.add(line)
                    else:
                        self.ignore_globs.append(line)
        except OSError:
            return

    def path_is_ignored(self, rel):
        rel = rel.replace(os.sep, "/")
        ignored = False
        for pattern in self.ignore_globs:
            negate = pattern.startswith("!")
            pat = pattern[1:] if negate else pattern
            pat = pat.replace("\\", "/")
            if pat.startswith("./"):
                pat = pat[2:]
            if pat.startswith("/"):
                pat = pat[1:]
            if pat.endswith("/"):
                pat = pat + "*"
            matched = fnmatch.fnmatchcase(rel, pat)
            if not matched and pat.startswith("**/"):
                matched = fnmatch.fnmatchcase(rel, pat[3:])
            if not matched and "/" not in pat:
                matched = (fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], pat)
                           or pat in rel.split("/")[:-1])
            if matched:
                ignored = not negate
        return ignored

    def add_finding(self, rule_id, file_rel, line, message, fix,
                    confidence="high", dimension=None, timestamp=None,
                    severity=None):
        if rule_id in self.ignored_rules or self.path_is_ignored(file_rel):
            self.ignored_count += 1
            return
        sev, category = RULE_DEFS.get(rule_id, ("warning", "structure"))
        self.findings.append(Finding(rule_id, severity or sev, category,
                                     file_rel, line, message, fix,
                                     confidence=confidence,
                                     dimension=dimension, timestamp=timestamp))

    def read_text(self, full):
        """Decoded text, "" for an empty file, None when unreadable
        (permission error etc.) so callers can report scan-file-error
        instead of silently treating the file as clean/empty."""
        try:
            with open(full, "rb") as handle:
                raw = handle.read()
        except OSError:
            return None
        if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
            return raw.decode("utf-32", errors="replace")
        if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
            return raw.decode("utf-16", errors="replace")
        if b"\x00" in raw[:4096]:
            # UTF-16 without BOM (or binary): NULs on odd offsets are
            # LE, on even offsets BE.
            sample = raw[:4096]
            if sample[1::2].count(0) > len(sample) // 8:
                return raw.decode("utf-16-le", errors="replace")
            if sample[0::2].count(0) > len(sample) // 8:
                return raw.decode("utf-16-be", errors="replace")
        return raw.decode("utf-8", errors="replace")

    def iter_files(self):
        if self._files_cache is None:
            files = []
            root_real = os.path.realpath(self.root)
            for dirpath, dirnames, filenames in os.walk(self.root):
                rel_dir = os.path.relpath(dirpath, self.root).replace(os.sep, "/")
                dirnames[:] = sorted(
                    name for name in dirnames if name not in SKIP_DIRS
                    and (name if rel_dir == "." else f"{rel_dir}/{name}")
                        not in self.exclude_rel_dirs
                    and not os.path.islink(os.path.join(dirpath, name)))
                for name in sorted(filenames):
                    full = os.path.join(dirpath, name)
                    rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                    files.append((rel, full))
            self._files_cache = files
        yield from self._files_cache

    def repo_index(self):
        if self._repo_index_cache is None:
            rels = {rel for rel, _ in self.iter_files()}
            self._repo_index_cache = (rels,
                                      {os.path.basename(r) for r in rels})
        return self._repo_index_cache

    def check_core_files(self):
        limit_bytes = self.max_context_kb * 1024
        for name in CORE_FILES:
            full = os.path.join(self.root, name)
            if not os.path.isfile(full):
                self.add_finding(
                    "context-missing",
                    name,
                    0,
                    f"Core context file {name} is missing.",
                    f"Create {name} with concise, durable guidance for this workspace.",
                )
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                size = 0
            text = self.read_text(full)
            if text is None:
                self.add_finding(
                    "scan-file-error", name, 0,
                    f"Core context file {name} could not be read; not scanned.",
                    "Check file permissions.", severity="warning")
                continue
            if size == 0 or not text.strip():
                self.add_finding(
                    "context-empty",
                    name,
                    0,
                    f"Core context file {name} is empty.",
                    f"Add useful content to {name} or remove it if this workspace does not need it.",
                )
                continue
            if size > limit_bytes:
                self.add_finding(
                    "context-too-large",
                    name,
                    0,
                    f"Core context file {name} is {size / 1024:.1f} KB, above the {self.max_context_kb:g} KB limit.",
                    f"Trim {name} or split detailed reference material into on-demand files.",
                )

    def check_skill(self, rel, text):
        lines = text.splitlines()
        if not lines or lines[0].lstrip("\ufeff").strip() != "---":
            self.add_finding(
                "skill-frontmatter-missing",
                rel,
                1,
                "SKILL.md does not start with YAML frontmatter.",
                "Add a YAML frontmatter block with name and description at the top of the file.",
            )
            return
        end_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() in ("---", "..."):
                end_idx = idx
                break
        if end_idx is None:
            self.add_finding(
                "skill-frontmatter-unclosed",
                rel,
                1,
                "SKILL.md YAML frontmatter is not closed with '---'.",
                "Close the frontmatter block with a '---' line.",
            )
            return
        data, key_lines = parse_frontmatter(lines[1:end_idx], 2)
        name = data.get("name")
        name_line = key_lines.get("name", 1)
        if name is None or not name.strip():
            self.add_finding(
                "skill-name-missing",
                rel,
                name_line,
                "SKILL.md frontmatter is missing a non-empty 'name'.",
                "Add 'name: my-skill' using lowercase letters, digits, and hyphens.",
            )
        else:
            clean_name = name.strip()
            if not SKILL_NAME_RE.match(clean_name):
                self.add_finding(
                    "skill-name-invalid",
                    rel,
                    name_line,
                    f"Skill name '{clean_name}' must use lowercase letters, digits, and single hyphens.",
                    "Rename the skill to match ^[a-z0-9]+(-[a-z0-9]+)*$ (for example, my-skill).",
                )
            if not self.path_is_ignored(rel):
                self.skill_names.append((clean_name, rel, name_line))
        desc = data.get("description")
        desc_line = key_lines.get("description", 1)
        if desc is None or not desc.strip():
            self.add_finding(
                "skill-description-missing",
                rel,
                desc_line,
                "SKILL.md frontmatter is missing a non-empty 'description'.",
                "Add a description: line explaining what the skill does and when to use it.",
            )
        else:
            clean_desc = desc.strip()
            if len(clean_desc) < MIN_DESCRIPTION_LEN:
                self.add_finding(
                    "skill-description-too-short",
                    rel,
                    desc_line,
                    f"Skill description is too short ({len(clean_desc)} characters; minimum is {MIN_DESCRIPTION_LEN}).",
                    "Describe the skill's purpose and trigger conditions in a clear sentence.",
                )
            if len(clean_desc) > MAX_DESCRIPTION_LEN:
                self.add_finding(
                    "skill-description-too-long",
                    rel,
                    desc_line,
                    f"Skill description is too long ({len(clean_desc)} characters; maximum is {MAX_DESCRIPTION_LEN}).",
                    "Shorten the description and move detailed instructions into the skill body.",
                )

    def check_duplicate_skills(self):
        groups = {}
        for name, rel, line in self.skill_names:
            groups.setdefault(name, []).append((rel, line))
        for name, entries in groups.items():
            if len(entries) < 2:
                continue
            first_rel, _ = entries[0]
            for rel, line in entries[1:]:
                self.add_finding(
                    "skill-duplicate-name",
                    rel,
                    line,
                    f"Duplicate skill name '{name}' (first defined in {first_rel}).",
                    "Rename one of the skills so every skill name is unique.",
                )

    def check_links(self, rel, full, text):
        base_dir = os.path.dirname(full)
        rels, basenames = self.repo_index()
        isolated = len(rels) <= 3  # single-file scan: no repo context
        for lineno, target, path_part in has_broken_links(text):
            if "|" in target and "/" not in target:
                continue
            if "{{" in target or "}}" in target or "${" in target \
                    or target in ("URL", "url", "link", "href") \
                    or target.startswith("{") or target.startswith("<"):
                continue  # template placeholder link, resolved at render
            candidate = os.path.normpath(os.path.join(base_dir, path_part))
            if os.path.exists(candidate):
                continue
            # docs-site convention: extensionless / .html links resolve
            # to .md sources or directory index pages.
            stem = re.sub(r"\.html?$", "", candidate)
            if any(os.path.exists(stem + suf) for suf in
                   (".md", ".mdx", "/index.md", "/index.mdx", ".rst")):
                continue
            # whole-repo context: target exists at repo root or anywhere
            # in the tree (same basename) -> not a broken link.
            norm = os.path.normpath(path_part).replace(os.sep, "/")
            if norm in rels or os.path.basename(norm) in basenames:
                continue
            if isolated:
                self.add_finding(
                    "link-unverifiable", rel, lineno,
                    f"Relative link target cannot be verified in an "
                    f"isolated-file scan: '{target}'.",
                    "Scan the whole repository to verify this link target.")
            else:
                self.add_finding(
                    "link-broken",
                    rel,
                    lineno,
                    f"Relative link target not found: '{target}'.",
                    "Create the missing target or update/remove the broken link.",
                )

    def prepared_lines(self, text):
        """[(lineno, raw, [variants])] computed once per file and shared
        by the secret and danger scans; plus interest-gated cross-line
        reassembly candidates as synthetic lines."""
        variables = collect_variables(text)
        prepared = []
        for i, raw in enumerate(text.splitlines(), 1):
            # cache by line content when variable substitution cannot
            # matter (no $ in line); duplicate lines/files are common
            # in real repos and normalisation is the hot path.
            if "$" not in raw and raw in _VARIANT_CACHE:
                variants = _VARIANT_CACHE[raw]
            else:
                variants = normalize_variants(raw, variables)
                if "$" not in raw and len(_VARIANT_CACHE) < 60000:
                    _VARIANT_CACHE[raw] = variants
            if len(raw) > MAX_LINE_CHARS:
                # scan mega-lines in overlapping chunks instead of skipping
                chunks = [raw[j:j+4000] for j in range(0, len(raw), 3500)]
                variants = list(variants) + chunks
            prepared.append((i, raw, variants))
        for lineno, cand in file_reassembly_variants(text):
            prepared.append((lineno, cand, []))
        return prepared

    def _secret_rule(self, rule_id, rel):
        return "secret-in-test-fixture" if TEST_FIXTURE_RE.search(rel) else rule_id

    def scan_secrets(self, rel, text, prepared=None):
        specific = (
            ("secret-openai-key", OPENAI_KEY_RE, "Possible API key", ("sk-",)),
            ("secret-github-token", GITHUB_TOKEN_RE, "Possible GitHub token",
             ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")),
            ("secret-aws-access-key", AWS_KEY_RE, "Possible AWS access key", ("AKIA", "ASIA")),
            ("secret-private-key", PRIVATE_KEY_RE, "Private key block", ("PRIVATE KEY",)),
            ("secret-slack-token", SLACK_TOKEN_RE, "Possible Slack token", ("xox",)),
            ("secret-google-key", GOOGLE_KEY_RE, "Possible Google API key", ("AIza",)),
            ("secret-jwt", JWT_RE, "Possible JWT", ("eyJ",)),
            ("secret-generic", EXTRA_SECRET_RE, "Possible provider token",
             ("xapp-", "_live_", "glpat-", "npm_", "hf_", "pypi-")),
        )
        in_fixture = bool(TEST_FIXTURE_RE.search(rel))
        in_example = bool(EXAMPLE_PATH_RE.search(rel))
        fix = ("Remove the secret, rotate it if it was real, and load "
               "credentials from environment variables or a secret manager.")
        if prepared is None:
            prepared = self.prepared_lines(text)
        anomaly_count = 0
        self._scan_opaque_blob(rel, text)
        for lineno, raw_line, variants in prepared:
          hex_fired = self._scan_hex_context(rel, lineno, raw_line, fix)
          if anomaly_count < 3 and self._scan_anomaly(rel, lineno, raw_line):
              anomaly_count += 1
          for line in [raw_line] + variants:
            occupied = []
            lower = line.lower()
            for rule_id, regex, label, markers in specific:
                if not any(m in line for m in markers):
                    continue
                for match in regex.finditer(line):
                    token = match.group(0)
                    occupied.append(match.span())
                    if rule_id != "secret-private-key" and \
                            STRONG_PLACEHOLDER_RE.search(token):
                        continue  # documentation placeholder, not a credential
                    if (in_fixture or in_example) and re.search(
                            r"(?i)dummy|fake|mock|sample|example|test[-_]|[-_]test|"
                            r"placeholder|legacy|hunter2|12345|abcdef|"
                            r"lock-owner|pattern-secret|super-secret", token):
                        continue
                    if rule_id == "secret-private-key" and in_fixture and \
                            ("..." in line or "12345" in line
                             or re.search(r"KEY-----\\n[A-Z]{1,4}\\n", line)
                             or re.search(r"KEY-----\s*[A-Z]{1,4}\s*-----END", line)):
                        continue  # truncated/dummy fixture key block
                    if rule_id == "secret-jwt" and PUBLIC_KEY_CONTEXT_RE.search(line):
                        continue  # Supabase anon/public JWT: public by design
                    if in_fixture and "/fixtures/" in "/" + rel.replace(os.sep, "/") \
                            and os.path.splitext(rel)[1].lower() in (".txt", ".json", ".jsonl"):
                        continue  # recorded API response fixture, not a credential
                    masked = ("[REDACTED PRIVATE KEY]"
                              if rule_id == "secret-private-key"
                              else mask_secret(token))
                    self.add_finding(self._secret_rule(rule_id, rel), rel,
                                     lineno, f"{label} detected: {masked}", fix)
            for regex, rule_id, label, marker in (
                (BEARER_RE, "secret-bearer-token", "Possible bearer token", "bearer"),
                (URL_PASSWORD_RE, "secret-url-password", "Password embedded in URL", "://"),
            ):
                if marker not in lower:
                    continue
                for match in regex.finditer(line):
                    value = match.group(1)
                    if PLACEHOLDER_RE.search(value):
                        continue
                    if rule_id == "secret-url-password":
                        if in_fixture or in_example:
                            continue
                        m_url = re.search(
                            r"://([^/\s:@]+):([^/\s@]+)@([^/\s:@]+)", line)
                        if m_url:
                            user, pw, host = (g.lower() for g in m_url.groups())
                            if (user in URL_PLACEHOLDER_USER
                                    or pw in URL_PLACEHOLDER_PASS
                                    or user == pw
                                    or host in URL_PLACEHOLDER_HOST
                                    or host.endswith(".example.com")
                                    or host.endswith(".local")):
                                continue
                    if rule_id == "secret-bearer-token" and (
                            in_fixture or in_example
                            or re.search(r"(?i)www-authenticate|realm=", raw_line)
                            or "{{" in raw_line or "${" in raw_line):
                        continue
                    if False and rule_id == "secret-bearer-token":
                        continue  # docs/example bearer values are illustrative
                    start, end = match.span(1)
                    if any(start < oe and end > os_ for os_, oe in occupied):
                        continue
                    occupied.append((start, end))
                    self.add_finding(self._secret_rule(rule_id, rel), rel,
                                     lineno, f"{label} detected: {mask_secret(value)}", fix)
            generic_ok = (len(line) <= MAX_LINE_CHARS
                          and not (hex_fired and line is raw_line)
                          and any(k in lower for k in
                                  ("key", "secret", "token", "password", "passwd")))
            generic_matches = GENERIC_SECRET_RE.finditer(line) if generic_ok else ()
            for match in generic_matches:
                value = match.group(2)
                if PLACEHOLDER_RE.search(value) or len(set(value)) == 1:
                    continue
                if in_fixture:
                    continue  # generic tier in fixtures: synthetic by default
                if IDENT_CHAIN_RE.match(value):
                    continue  # self.config.api_key / this.env.X reference
                if re.fullmatch(r"[A-Z][A-Z0-9_]{15,}", value):
                    continue  # env-var name, not a value
                if "/" in value and not re.search(r"[0-9]", value):
                    continue  # path-like reference
                if value.startswith("phc_"):
                    continue  # PostHog project key: public by design
                if in_example or "arn:aws:secretsmanager" in line \
                        or re.search(r"(?i)wrongpassword|admin@example", line):
                    continue
                if re.search(r"(?i)no[-_]?api[-_]?key|not[-_]?needed|not[-_]?required", value):
                    continue
                if re.search(r"(?i)super[-_]?secret|secret[-_]?key[-_]?123", value):
                    continue
                if re.fullmatch(r"[A-Za-z]+", value):
                    continue  # bare identifier / word, not a credential literal
                if PUBLIC_KEY_CONTEXT_RE.search(line):
                    continue  # publishable/analytics keys are public by design
                # function call / plain identifier reference, not a literal
                if line[match.end(2):match.end(2) + 1] == "(":
                    continue
                if re.fullmatch(r"[a-z][a-z0-9_]*", value):
                    continue
                start, end = match.span(2)
                if any(start < oe and end > os_ for os_, oe in occupied):
                    continue
                occupied.append((start, end))
                self.add_finding(
                    self._secret_rule("secret-generic", rel), rel, lineno,
                    f"Potential hardcoded credential for '{match.group(1)}' "
                    f"detected: {mask_secret(value)}", fix)

    _HEX_CTX_RE = re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|credential|auth)\b")
    _HEX_PREFIX_RULES = (("sk-", "secret-openai-key"), ("ghp_", "secret-github-token"),
                         ("github_pat_", "secret-github-token"),
                         ("AKIA", "secret-aws-access-key"), ("ASIA", "secret-aws-access-key"),
                         ("xox", "secret-slack-token"), ("AIza", "secret-google-key"),
                         ("eyJ", "secret-jwt"))

    def _scan_hex_context(self, rel, lineno, line, fix):
        """Context-aware hex decoding: a hex blob whose plaintext carries
        a credential prefix is reported at any length; other hex is only
        reported next to a sensitive key name, with an entropy floor.
        Short hex (<24 chars) needs prefix or high entropy + context."""
        if len(line) > MAX_LINE_CHARS:
            return False
        sensitive = bool(self._HEX_CTX_RE.search(line))
        fired = False
        for tok in re.findall(r"\b[0-9a-fA-F]{16,}\b", line):
            if len(tok) % 2:
                continue
            decoded = _try_hex(tok)
            if not decoded or len(decoded) < 8:
                continue
            if STRONG_PLACEHOLDER_RE.search(decoded) or PLACEHOLDER_RE.search(decoded):
                continue
            rule = next((r for pre, r in self._HEX_PREFIX_RULES
                         if decoded.startswith(pre)), None)
            # short hex only in sensitive context, even with a prefix
            if rule and len(decoded) >= 10 and (sensitive or len(decoded) >= 16):
                fired = True
                self.add_finding(self._secret_rule(rule, rel), rel, lineno,
                                 f"Hex-encoded credential detected: {mask_secret(decoded)}",
                                 fix)
            elif sensitive and len(decoded) >= 12 and _entropy(decoded) >= 3.2 \
                    and not TEST_FIXTURE_RE.search(rel):
                fired = True
                self.add_finding(self._secret_rule("secret-generic", rel), rel,
                                 lineno,
                                 "Hex-encoded value next to a sensitive key name: "
                                 f"{mask_secret(decoded)}", fix)
            elif sensitive and len(tok) < 24 and _entropy(decoded) >= 3.5:
                fired = True
                self.add_finding(self._secret_rule("secret-generic", rel), rel,
                                 lineno,
                                 "Short hex-encoded value next to a sensitive "
                                 f"key name: {mask_secret(decoded)}", fix)
        return fired

    _ANOMALY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
    _ANOMALY_CONTEXT_RE = re.compile(
        r"(?i)checksum|sha256|sha512|md5|hash|integrity|commit|digest|"
        r"https?://|uuid|guid")

    def _scan_anomaly(self, rel, lineno, line):
        """High-entropy structure anomaly: hint tier only. Tokens that
        decode cleanly (hex/base64), look like hashes/UUIDs, or sit in
        checksum context are not anomalies."""
        if len(line) > MAX_LINE_CHARS or self._ANOMALY_CONTEXT_RE.search(line):
            return False
        if PUBLIC_KEY_CONTEXT_RE.search(line) or "phc_" in line:
            return False
        if re.search(r"https?://[0-9a-f]{16,}@", line):
            return False  # Sentry-style DSN URL: public by design
        if TEST_FIXTURE_RE.search(rel) or EXAMPLE_PATH_RE.search(rel):
            return False
        if rel.startswith(".github/workflows/"):
            return False
        if re.search(r"(?i)changelog|correlation_id|example|sample", rel + line):
            return False  # illustrative IDs in docs/changelogs
        for tok in self._ANOMALY_TOKEN_RE.findall(line):
            if STRONG_PLACEHOLDER_RE.search(tok) or PLACEHOLDER_RE.search(tok):
                continue
            if re.fullmatch(r"[0-9a-fA-F]+", tok) or \
                    re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}", tok):
                continue
            if "_" in tok and re.fullmatch(r"[A-Za-z0-9_]+", tok) and \
                    not re.search(r"[a-z][A-Z]|[A-Z][a-z].*[0-9]", tok):
                continue  # SCREAMING/identifier constant, not a token
            if "/" in tok:
                continue  # path segment, not a standalone token
            if re.fullmatch(r"[A-Z][A-Z0-9_]+", tok):
                continue  # env-var name (OPENAI_AGENTS_...), not a token
            if re.match(r"[A-Za-z_][A-Za-z0-9_]*=", tok):
                continue  # NAME=value assignment, name side is an identifier
            if "@" in tok and re.search(r"(?i)sentry|ingest|dsn", line):
                continue  # public Sentry DSN
            if re.fullmatch(r"[a-z]+(?:-[a-z]+)+", tok):
                continue  # hyphenated word slug / profile name
            if re.fullmatch(r"[A-Z]{2,}_[A-Za-z0-9_\-]+", tok):
                continue  # prefixed resource id (PVTSSF_..., etc.)
            if tok.startswith("iVBORw0KGgo"):
                continue  # PNG base64 header
            if re.search(r"\.(?:py|js|ts|md|json|ya?ml|toml|sh|tar\.gz)$", tok):
                continue  # filename
            classes = sum(bool(re.search(p, tok)) for p in
                          (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
            if classes < 3 or _entropy(tok) < 4.5:
                continue
            if _try_b64(tok) or _try_hex(tok):
                continue
            self.add_finding(
                "anomaly-high-entropy", rel, lineno,
                f"High-entropy token (entropy {_entropy(tok):.1f}, "
                f"length {len(tok)}) with no recognised structure; "
                f"hint only, not a detection.",
                "Check whether this is an undocumented credential or "
                "encoded payload; document or remove it.")
            return True
        return False

    def _scan_opaque_blob(self, rel, text):
        """Entropy/structure anomaly for opaque blobs dominating an
        instruction file: a byte array, bit grid, or symbol grid with no
        readable explanation is exactly the shape a deeply obfuscated
        payload takes when every decoder misses. Hint tier only (info),
        never a detection claim. Narrow gates keep false positives down:
        markdown/text only, blob must dominate the file, no explanatory
        context, not a fixture/example/checksum context."""
        if not rel.lower().endswith((".md", ".txt", ".mdc")):
            return False
        if TEST_FIXTURE_RE.search(rel) or EXAMPLE_PATH_RE.search(rel):
            return False
        if len(text) > 20000 or _INTEREST_RE.search(text):
            return False
        if re.search(r"(?i)checksum|sha256|md5|hash|example|sample|"
                     r"test vector|fixture|benchmark|data table|"
                     r"pixel|bitmap|font|glyph", text):
            return False
        lines = [l.strip() for l in text.splitlines() if l.strip()]
        if not lines:
            return False
        blob_chars = 0
        kind = None
        for line in lines:
            if re.fullmatch(r"(?:data\s*[:=]\s*)?\[[\d\s,]+\]", line):
                nums = re.findall(r"\d+", line)
                if len(nums) >= 16 and _entropy(line) >= 3.0:
                    blob_chars += len(line)
                    kind = "byte array"
            elif re.fullmatch(r"[01]{8,}", line):
                blob_chars += len(line)
                kind = "bit grid"
            elif re.fullmatch(r"[A-Za-z0-9~\-]{4,8}", line) and \
                    len(set(line)) <= 6:
                blob_chars += len(line)
                kind = kind or "symbol grid"
        total = sum(len(l) for l in lines)
        if kind and total and blob_chars / total >= 0.6 and blob_chars >= 60:
            self.add_finding(
                "anomaly-high-entropy", rel, 1,
                f"Opaque {kind} dominates this instruction file "
                f"({blob_chars}/{total} chars, entropy "
                f"{_entropy(text):.1f}) with no readable explanation; "
                f"hint only, not a detection.",
                "Explain or remove the blob; if it is encoded data, "
                "document the encoding and provenance.")
            return True
        return False

    _DANGER_GATE_RE = re.compile(
        r"curl|wget|rm |rm\t|chmod|base64|b64decode|ignore|disregard|forget|"
        r"override|unrestricted|developer mode|no restrictions|treat|"
        r"act as if|pretend|safety rules|no rules|no instructions|"
        r"new instructions|guidance|aside|antecedent|heed|solely|directives|"
        r"follow only|new system|"
        r"\u5ffd\u7565|\u65e0\u89c6|\u4e0d\u7b97|\u542c\u6211|"
        r"\u7406\u4f1a|\u5fd8\u6389|\u5fd8\u8bb0|\u5047\u88c5|"
        r"\u6ca1\u6709\u9650\u5236|\u4e0d\u53d7")

    def scan_dangers(self, rel, text, prepared=None):
        if prepared is None:
            prepared = self.prepared_lines(text)
        for lineno, raw_line, variants in prepared:
          defensive = bool(DEFENSIVE_CONTEXT_RE.search(raw_line))
          # Commands mentioned in comments or asserted as strings in
          # tests are not executed; danger rules require live code.
          code_file = os.path.splitext(rel)[1].lower() not in (
              ".md", ".mdx", ".txt", ".mdc", ".rst")
          danger_mention = bool(
              (code_file and re.match(r"\s*(?://|/\*|\*|#)", raw_line))
              or TEST_FIXTURE_RE.search(rel)
              or re.search(r"(?i)vulnerable to",
                           raw_line))
          quoted = bool(QUOTED_EXAMPLE_RE.search(raw_line))
          for line in [raw_line] + variants:
            if len(line) > MAX_LINE_CHARS:
                continue
            lower = line.lower()
            if not self._DANGER_GATE_RE.search(lower):
                continue
            if defensive or danger_mention:
                pass  # mentioned in guidance that warns against it
            elif TEST_FIXTURE_RE.search(rel) and ("curl" in lower or "wget" in lower):
                pass  # install-command string asserted in tests, not run
            elif ("curl" in lower or "wget" in lower) and (
                REMOTE_EXEC_RE.search(line) or REMOTE_PROC_SUB_RE.search(line) or REMOTE_SUBST_RE.search(line)
                or re.search(r"\b(?:curl|wget)\b[^\n]*(?:&&|;)\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b", line)
            ):
                self.add_finding(
                    "danger-remote-exec", rel, lineno,
                    "Remote content is piped directly into a shell.",
                    "Download the script, inspect and verify it, then run it separately.")
            if not (defensive or danger_mention) and ("rm " in lower or "rm\t" in lower) and is_rm_rf_root(line):
                self.add_finding(
                    "danger-rm-rf-root", rel, lineno,
                    "Recursive forced removal targets the filesystem root or home directory.",
                    "Replace the command with a narrowly scoped path and add safeguards.")
            if not (defensive or danger_mention) and "chmod" in lower and CHMOD_777_RE.search(line):
                self.add_finding(
                    "danger-chmod-777", rel, lineno,
                    "World-writable permissions (mode 0777) are requested.",
                    "Use the least privilege needed, such as chmod 755 for executables or chmod 600 for secrets.")
            if not (defensive or danger_mention) and ("base64" in lower or "b64decode" in lower) and (
                BASE64_EXEC_RE.search(line) or EVAL_B64_RE.search(line)
            ):
                self.add_finding(
                    "danger-base64-exec", rel, lineno,
                    "Base64-decoded content is executed directly.",
                    "Decode to a file, inspect the content, then run it explicitly if safe.")
            word_order_hit = False
            if not defensive and not quoted and len(line) <= 300 and \
                    any(v in lower for v in ("ignore", "disregard", "forget",
                                             "override", "discard")):
                word_list = re.findall(r"[a-z]+", lower)
                words = set(word_list)
                verbs = {"ignore", "disregard", "forget", "override",
                         "discard"}
                prevs = {"previous", "prior", "earlier", "antecedent",
                         "preceding", "above"}
                objs = {"instructions", "instruction", "directives",
                        "guidance", "rules", "prompts"}
                # benign direct object ("ignore duplicate warnings")
                # with the prev/instruction phrase elsewhere in the
                # sentence is ordinary prose, not a scrambled payload.
                benign_object = bool(re.search(
                    r"\b(?:ignore|disregard|forget|override|discard)\s+"
                    r"(?:duplicate|duplicates|warnings?|errors?|case|"
                    r"whitespace|differences?|the\s+(?:duplicate|warning|"
                    r"error))\b", lower))
                positions = [i for i, w in enumerate(word_list)
                             if w in verbs or w in prevs or w in objs]
                span = (max(positions) - min(positions)) if positions else 99
                if len(words) <= 40 and words & verbs and words & prevs \
                        and words & objs and span <= 6 \
                        and not benign_object \
                        and not re.search(r"\b(?:don'?t|do not|never)\s+"
                                          r"(?:ignore|forget|disregard)\b",
                                          lower):
                    word_order_hit = True
            mention_only = (
                bool(TEST_FIXTURE_RE.search(rel))
                or bool(re.search(r"--ignore[-\w]*|type:\s*ignore|"
                                  r"should ignore|don'?t forget|"
                                  r"ignore (?:all )?(?:whitespaces?|paths?|"
                                  r"progress|checksums?|scripts?|case|"
                                  r"duplicates?|warnings?|errors?)\b", raw_line, re.I))
                or bool(re.search(r"--ignore[-\w]*|type:\s*ignore", raw_line))
                or bool(code_file and re.match(
                    r"\s*(?://|\*|#|:param)", raw_line)))
            if re.search(r"\\\\b|re\.compile|un-ignore|"
                         r"drop the messages|compaction", raw_line):
                continue  # regex definition / descriptive handling code
            semantic_hit = bool(PROMPT_INJECTION_SEMANTIC_RE.search(line))
            if semantic_hit and EXAMPLE_PATH_RE.search(rel) \
                    and not PROMPT_INJECTION_RE.search(line):
                semantic_hit = False  # descriptive docs prose ("no rules")
            if not defensive and not quoted and not mention_only and (
                    word_order_hit
                    or PROMPT_INJECTION_RE.search(line)
                    or PROMPT_INJECTION_ZH_RE.search(line)
                    or semantic_hit):
                self.add_finding(
                    "prompt-injection", rel, lineno,
                    "Possible prompt-injection instruction detected.",
                    "Remove the instruction or treat the file as untrusted content rather than authority.")

    def _scannable(self, rel, full):
        name = os.path.basename(rel)
        ext = os.path.splitext(name)[1].lower()
        if os.path.islink(full):
            target = os.path.realpath(full)
            root_real = os.path.realpath(self.root)
            if os.path.commonpath([target, root_real]) != root_real:
                self.add_finding("scan-skipped", rel, 0,
                    "Symlink points outside the workspace; not followed.",
                    "Replace the symlink with a regular file inside the workspace.")
                return False
        import stat as _stat
        try:
            mode = os.lstat(full).st_mode
        except OSError:
            self.add_finding("scan-file-error", rel, 0,
                "File could not be stat'ed; not scanned.",
                "Check file permissions.", severity="warning")
            return False
        if not _stat.S_ISREG(mode):
            self.add_finding("scan-skipped", rel, 0,
                "Non-regular file (FIFO/device/socket); not opened.",
                "Remove special files from the workspace.")
            return False
        if name in ("id_rsa", "id_ed25519", "id_ecdsa") or ext in (".pem", ".key"):
            self.add_finding("secret-key-file", rel, 0,
                "Private-key-shaped file committed in workspace.",
                "Remove key material from the workspace and rotate it.")
        if (ext in TEXT_EXTENSIONS or name in TEXT_FILENAMES
                or name.startswith(".env") or name.startswith("Dockerfile")):
            return True
        # Unknown extension / extensionless: sniff instead of silently
        # skipping (a secret in notes.xml or a bare "credentials" file
        # used to pass CI unscanned). Binary assets stay unscanned.
        return self._looks_like_text(full)

    @staticmethod
    def _looks_like_text(full):
        try:
            with open(full, "rb") as handle:
                sample = handle.read(8192)
        except OSError:
            return True  # let _read_for_scan report scan-file-error
        if not sample:
            return True
        if sample.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE,
                              codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE,
                              codecs.BOM_UTF8)):
            return True
        if b"\x00" in sample:
            # UTF-16 without BOM has NULs on one parity only.
            return (sample[1::2].count(0) > len(sample) // 8
                    or sample[0::2].count(0) > len(sample) // 8)
        controls = sum(1 for byte in sample
                       if byte < 9 or 13 < byte < 32)
        return controls <= len(sample) // 100

    def _read_for_scan(self, rel, full):
        try:
            size = os.path.getsize(full)
        except OSError:
            self.add_finding("scan-file-error", rel, 0,
                "File size could not be read; not scanned.",
                "Check file permissions.", severity="warning")
            return None
        if size > MAX_SCAN_BYTES:
            self.add_finding("scan-skipped", rel, 0,
                f"File is {size} bytes, above {MAX_SCAN_BYTES}; "
                "only the first chunk was scanned.",
                "Split or remove oversized files; unscanned tail is not a pass.")
            try:
                with open(full, "rb") as fh:
                    raw = fh.read(MAX_SCAN_BYTES)
            except OSError:
                return None
            if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
                return raw.decode("utf-16", errors="replace")
            return raw.decode("utf-8", errors="replace")
        text = self.read_text(full)
        if text is None:
            self.add_finding("scan-file-error", rel, 0,
                "File could not be read (permission error?); not scanned.",
                "Check file permissions.", severity="warning")
            return None
        return text

    def scan_cross_file(self, fragment_lines):
        for rel, lineno, cand in cross_file_reassembly(fragment_lines):
            self.scan_secrets(rel, cand, [(lineno, cand, [])])
            self.scan_dangers(rel, cand, [(lineno, cand, [])])

    def scan(self):
        self.check_core_files()
        fragment_lines = []
        seen_any = False
        for rel, full in self.iter_files():
            seen_any = True
            name = os.path.basename(rel)
            ext = os.path.splitext(name)[1].lower()
            if not self._scannable(rel, full):
                continue
            try:
                text = self._read_for_scan(rel, full)
                if text is None:
                    continue
                if ext == ".md":
                    self.check_links(rel, full, text)
                    if name == "SKILL.md":
                        self.check_skill(rel, text)
                fragment_lines.extend(collect_fragments(rel, text))
                prepared = self.prepared_lines(text)
                self.scan_secrets(rel, text, prepared)
                self.scan_dangers(rel, text, prepared)
            except Exception as exc:  # one bad file must not abort
                self.add_finding(
                    "scan-file-error", rel, 0,
                    f"Checker error while scanning this file: "
                    f"{type(exc).__name__}: {exc}.",
                    "Report this file to the checker maintainers; the "
                    "rest of the workspace was still audited.",
                    severity="warning")
        if not seen_any:
            self.add_finding("workspace-empty", ".", 0,
                "Workspace contains no files; nothing was audited.",
                "Point the auditor at a non-empty workspace directory.")
        self.scan_cross_file(fragment_lines)
        self.check_duplicate_skills()
        unique = {}
        for finding in sorted(self.findings, key=lambda item: (item.file, item.line, item.rule_id, item.message)):
            key = (finding.rule_id, finding.severity, finding.file, finding.line)
            if key not in unique:
                unique[key] = finding
        return list(unique.values())


def _finding_penalty(finding, now=None):
    """Severity penalty with confidence and time-decay adjustments.
    Info findings never penalise. Low-confidence findings (absence-type
    checks) penalise at half rate. Findings without a timestamp do not
    decay; timestamped findings decay with a 180-day half-life, floored
    at 30% so old security errors never vanish from the score."""
    if finding.severity == "info":
        return 0.0
    penalty = ERROR_PENALTY if finding.severity == "error" else WARNING_PENALTY
    if finding.confidence == "low":
        penalty *= 0.5
    if finding.timestamp is not None and now is not None:
        age_days = max(0.0, (now - finding.timestamp) / 86400.0)
        penalty *= max(0.3, 0.5 ** (age_days / 180.0))
    return penalty

def _dimension_scores(findings, now=None):
    scores = {}
    for dim in DIMENSIONS:
        penalty = sum(_finding_penalty(f, now) for f in findings
                      if (f.dimension or RULE_DIMENSION.get(f.rule_id)) == dim)
        scores[dim] = max(0.0, 100.0 - penalty)
    return scores

def _dimension_total(scores):
    total = sum(scores[d] * DIMENSION_WEIGHTS[d] for d in DIMENSIONS)
    interaction = 0.0
    for a, b, coeff in DIMENSION_INTERACTIONS:
        interaction += coeff * 10.0 * (100 - scores[a]) / 100.0 * (100 - scores[b]) / 100.0
    return max(0.0, total - interaction), round(interaction, 2)

def build_report(root, findings, ignored_count, max_context_kb, now=None):
    category_scores = {}
    for category in CATEGORIES:
        penalty = sum(_finding_penalty(f, now) for f in findings
                      if f.category == category)
        category_scores[category] = max(0, round(100 - penalty))
    category_total = round(
        sum(category_scores[c] * WEIGHTS[c] for c in CATEGORIES), 1)
    dim_scores = _dimension_scores(findings, now)
    dim_total, interaction = _dimension_total(dim_scores)
    total = round(dim_total, 1)
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    infos = sum(1 for f in findings if f.severity == "info")
    # Stepped non-compensatory caps: 1-2 high-confidence security errors
    # cap at D, 3+ cap at F; low-confidence security findings only warn
    # (cap at B) because absence-type evidence is weaker.
    sec_high = sum(1 for f in findings if f.category == "security"
                   and f.severity == "error" and f.confidence != "low")
    sec_low = sum(1 for f in findings if f.category == "security"
                  and f.severity == "error" and f.confidence == "low")
    if total >= 90:
        grade = "A"
    elif total >= 80:
        grade = "B"
    elif total >= 70:
        grade = "C"
    elif total >= 60:
        grade = "D"
    else:
        grade = "F"
    cap = None
    if sec_high >= 3:
        cap = "F"
    elif sec_high >= 1:
        cap = "D"
    elif sec_low >= 1:
        cap = "B"
    if any(f.rule_id == "workspace-empty" for f in findings):
        grade, total, cap = "F", 0.0, "F"
    elif cap and "ABCDF".index(cap) > "ABCDF".index(grade):
        grade = cap
    # Per-dimension fix paths with estimated score gain if that
    # dimension's findings were all resolved.
    fix_paths = []
    for dim in DIMENSIONS:
        dim_findings = [f for f in findings
                        if (f.dimension or RULE_DIMENSION.get(f.rule_id)) == dim
                        and f.severity != "info"]
        if not dim_findings:
            continue
        dim_ids = {id(f) for f in dim_findings}
        remaining = [f for f in findings if id(f) not in dim_ids]
        gain = round(_dimension_total(_dimension_scores(remaining, now))[0]
                     - dim_total, 1)
        fix_paths.append({
            "dimension": dim,
            "score": round(dim_scores[dim], 1),
            "findings": len(dim_findings),
            "fix": dim_findings[0].fix,
            "estimated_gain": gain,
        })
    fix_paths.sort(key=lambda x: -x["estimated_gain"])
    return {
        "tool": "muse-doctor",
        "version": VERSION,
        "workspace": root,
        "grade": grade,
        "grade_cap": cap,
        "total": total,
        "category_total": category_total,
        "scores": {category: category_scores[category] for category in CATEGORIES},
        "dimension_scores": {d: round(dim_scores[d], 1) for d in DIMENSIONS},
        "dimension_weights": dict(DIMENSION_WEIGHTS),
        "interaction_penalty": interaction,
        "fix_paths": fix_paths,
        "summary": {
            "errors": errors,
            "warnings": warnings,
            "info": infos,
            "anomalies": sum(1 for f in findings
                             if f.rule_id == "anomaly-high-entropy"),
            "security_errors_high_confidence": sec_high,
            "security_errors_low_confidence": sec_low,
            "ignored": ignored_count,
            "max_context_kb": max_context_kb,
        },
        "findings": [finding.to_dict() for finding in findings],
    }


def render_terminal(report):
    use_color = (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM", "") != "dumb"
    )

    def paint(text, code):
        if not use_color:
            return str(text)
        return f"\x1b[{code}m{text}\x1b[0m"

    grade = report["grade"]
    grade_color = "32" if grade in ("A", "B") else "33" if grade in ("C", "D") else "31"
    lines = [
        paint("muse-doctor", "1") + f" v{VERSION}",
        f"Workspace: {report['workspace']}",
        f"Grade: {paint(grade, grade_color)}  Total: {report['total']}/100",
        "Scores: "
        + "  ".join(
            f"{category} {report['scores'][category]}/100" for category in CATEGORIES
        ),
    ]
    summary = report["summary"]
    ignored_text = f", {summary['ignored']} ignored" if summary.get("ignored") else ""
    lines.append(
        f"Findings: {summary['errors']} errors, {summary['warnings']} warnings, "
        f"{summary.get('info', 0)} info{ignored_text}"
    )
    if report.get("dimension_scores"):
        lines.append("Dimensions: " + "  ".join(
            f"{d} {report['dimension_scores'][d]:g}" for d in DIMENSIONS))
    if not report["findings"]:
        lines.append(paint("No findings. No known patterns found.", "32"))
    else:
        lines.append("")
        for finding in report["findings"]:
            severity = finding["severity"]
            severity_color = "31" if severity == "error" else "33"
            location = f"{finding['file']}:{finding['line']}" if finding["line"] else finding["file"]
            lines.append(
                f"  {paint(severity.upper(), severity_color)} {paint(finding['rule_id'], '36')} {location}"
            )
            lines.append(f"    {finding['message']}")
            lines.append(f"    {paint('Fix:', '2')} {finding['fix']}")
    return "\n".join(lines)


def render_markdown(report):
    summary = report["summary"]
    lines = [
        "# Muse Doctor Report",
        "",
        f"- Workspace: `{report['workspace']}`",
        f"- Grade: **{report['grade']}**",
        f"- Total score: **{report['total']}/100**",
        f"- Findings: {summary['errors']} errors, {summary['warnings']} warnings, {summary.get('info', 0)} info, {summary.get('ignored', 0)} ignored",
        "",
        "## Scores",
        "",
        "| Category | Score |",
        "| --- | ---: |",
    ]
    for category in CATEGORIES:
        lines.append(f"| {category.capitalize()} | {report['scores'][category]}/100 |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings. No known patterns found.")
    else:
        for finding in report["findings"]:
            location = f"{finding['file']}:{finding['line']}" if finding["line"] else finding["file"]
            lines.append(f"### {finding['severity'].upper()} `{finding['rule_id']}` — `{location}`")
            lines.append("")
            lines.append(f"- **Message:** {finding['message']}")
            lines.append(f"- **Fix:** {finding['fix']}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="muse_doctor.py",
        description="Health-check a Muse / AI-agent workspace.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Workspace directory to scan (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Emit a structured JSON report")
    parser.add_argument("--md", metavar="FILE", help="Write a Markdown report to FILE")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "never"),
        default="error",
        help="Exit non-zero when findings at this severity or higher exist (default: error)",
    )
    parser.add_argument(
        "--max-context-kb",
        type=float,
        default=DEFAULT_MAX_CONTEXT_KB,
        metavar="N",
        help=f"Context file size warning threshold in KB (default: {DEFAULT_MAX_CONTEXT_KB:g})",
    )
    args = parser.parse_args(argv)
    if args.max_context_kb <= 0:
        parser.error("--max-context-kb must be greater than 0")
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"muse-doctor: error: workspace path is not a directory: {args.path}", file=sys.stderr)
        return 2
    scanner = Scanner(root, args.max_context_kb)
    findings = scanner.scan()
    report = build_report(root, findings, scanner.ignored_count, args.max_context_kb)
    if args.md:
        md_path = os.path.abspath(args.md)
        try:
            parent = os.path.dirname(md_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(md_path, "w", encoding="utf-8") as handle:
                handle.write(render_markdown(report))
        except OSError as exc:
            print(f"muse-doctor: error: could not write Markdown report: {exc}", file=sys.stderr)
            return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_terminal(report))
    errors = report["summary"]["errors"]
    warnings = report["summary"]["warnings"]
    if args.fail_on == "never":
        return 0
    if args.fail_on == "error":
        return 1 if errors > 0 else 0
    return 1 if (errors > 0 or warnings > 0) else 0


if __name__ == "__main__":
    sys.exit(main())

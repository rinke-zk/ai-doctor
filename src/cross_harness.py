#!/usr/bin/env python3
"""Cross-harness adapter layer on top of muse-doctor v0.2.0 (local research copy).

Adds harness detection and format-native checks for:
  - AGENTS.md family (+ SKILL.md packages, core context files)
  - CLAUDE.md (+ @imports, .claude/settings.json, CLAUDE.local.md privacy)
  - Cursor rules (.cursor/rules/*.mdc, .cursorrules)
  - MCP configuration JSON (.mcp.json / mcp.json / claude_desktop_config.json)

All findings reuse the four scoring categories of the base tool
(security / structure / context / links) so scores stay comparable.
No network access. Secrets are masked by the base scanner.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import muse_doctor as base
import extension_checks
extension_checks.register_rules()
extension_checks.register_nine_dim_rules()

# --- new rules: rule_id -> (severity, category) ---
NEW_RULES = {
    # Claude
    "claude-import-broken": ("warning", "links"),
    "config-json-invalid": ("error", "structure"),
    "privacy-email": ("warning", "security"),
    "privacy-phone": ("warning", "security"),
    # Cursor
    "cursor-frontmatter-missing": ("warning", "structure"),
    "cursor-frontmatter-unclosed": ("error", "structure"),
    "cursor-glob-invalid": ("warning", "structure"),
    "cursor-always-apply-large": ("warning", "context"),
    "cursor-ref-broken": ("warning", "links"),
    # MCP
    "mcp-json-invalid": ("error", "structure"),
    "mcp-overbroad-path": ("error", "security"),
    "mcp-shell-command": ("error", "security"),
    "mcp-unpinned-package": ("warning", "security"),
    "mcp-remote-http": ("warning", "security"),
    "mcp-autoapprove-wildcard": ("error", "security"),
    "mcp-env-secret": ("error", "security"),
    # skill supply chain / provenance
    "skill-no-provenance": ("warning", "structure"),
    "scan-file-error": ("warning", "structure"),
    "scan-skipped": ("info", "structure"),
    # generic context cost
    "instruction-too-large": ("warning", "context"),
}
base.RULE_DEFS.update(NEW_RULES)
# .mdc and extensionless cursor rules must be scanned as text
base.TEXT_EXTENSIONS = set(base.TEXT_EXTENSIONS) | {".mdc"}

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
CLAUDE_IMPORT_RE = re.compile(r"(?<![\w`])@([A-Za-z0-9_./~-]+\.[A-Za-z0-9]+)")
CURSOR_REF_RE = re.compile(r"@([A-Za-z0-9_./-]+\.[A-Za-z0-9]+)")
MCP_FILENAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json",
                 "mcp-servers.json", ".cursor/mcp.json"}
BROAD_PATHS = {"/", "/*", "~", "~/", "$HOME", "${HOME}", "C:\\", "*"}
SHELL_COMMANDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"}
RUNNERS = {"npx", "uvx", "pnpm", "yarn", "bunx", "pipx"}


def detect_harnesses(root):
    """Return set of harness names present in workspace root (shallow+known dirs)."""
    found = set()
    names = set()
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        depth = 0 if rel_dir == "." else rel_dir.count("/") + 1
        if depth > 3:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in base.SKIP_DIRS]
        for fn in filenames:
            rel = fn if rel_dir == "." else f"{rel_dir}/{fn}"
            names.add(rel)
    if any(n == "AGENTS.md" or n.endswith("/AGENTS.md") or os.path.basename(n) in base.CORE_FILES for n in names):
        found.add("agents")
    if any(os.path.basename(n) in ("CLAUDE.md", "CLAUDE.local.md") or n.startswith(".claude/") for n in names):
        found.add("claude")
    if any(n.startswith(".cursor/rules/") or os.path.basename(n) == ".cursorrules" for n in names):
        found.add("cursor")
    if any(os.path.basename(n) == "SKILL.md" for n in names):
        found.add("skills")
    if any(n in MCP_FILENAMES or os.path.basename(n) in MCP_FILENAMES for n in names):
        found.add("mcp")
    return found


class CrossScanner(base.Scanner):
    def __init__(self, root, max_context_kb=base.DEFAULT_MAX_CONTEXT_KB,
                 honor_ignore=True):
        super().__init__(root, max_context_kb, honor_ignore=honor_ignore)
        self.harnesses = detect_harnesses(root)

    # context checks become harness-aware: only require core files for
    # the AGENTS.md-family harness; other harnesses get size checks on
    # their own instruction files instead of false "missing SOUL.md" noise.
    def check_core_files(self):
        if "agents" in self.harnesses:
            super().check_core_files()
        limit = self.max_context_kb * 1024
        for rel in ("CLAUDE.md", ".claude/CLAUDE.md"):
            full = os.path.join(self.root, rel)
            if os.path.isfile(full) and os.path.getsize(full) > limit:
                self.add_finding(
                    "instruction-too-large", rel, 0,
                    f"Instruction file {rel} is {os.path.getsize(full)/1024:.1f} KB, "
                    f"above the {self.max_context_kb:g} KB limit "
                    f"(~{int(os.path.getsize(full)/4)} estimated tokens loaded every session).",
                    "Trim the file or split detail into on-demand imports.")

    def check_claude(self, rel, full, text):
        base_dir = os.path.dirname(full)
        for lineno, line in enumerate(text.splitlines(), 1):
            if line.strip().startswith("```"):
                continue
            clean = re.sub(r"`[^`]*`", "", line)
            for m in CLAUDE_IMPORT_RE.finditer(clean):
                target = m.group(1)
                if target.startswith(("http", "~")):
                    continue
                if not os.path.exists(os.path.normpath(os.path.join(base_dir, target))):
                    self.add_finding(
                        "claude-import-broken", rel, lineno,
                        f"Claude import target not found: '@{target}'.",
                        "Create the imported file or fix the @path import.")

    def check_privacy(self, rel, text):
        # personal memory files only: sharing them leaks identity data
        for lineno, line in enumerate(text.splitlines(), 1):
            if EMAIL_RE.search(line) and "example" not in line.lower():
                self.add_finding(
                    "privacy-email", rel, lineno,
                    "Personal e-mail address in a shareable memory/instruction file.",
                    "Remove personal contact data before sharing the workspace.")
            if CN_PHONE_RE.search(line):
                self.add_finding(
                    "privacy-phone", rel, lineno,
                    "Personal mobile number in a shareable memory/instruction file.",
                    "Remove personal contact data before sharing the workspace.")

    def check_cursor_rule(self, rel, full, text):
        lines = text.splitlines()
        if rel.endswith(".mdc"):
            if not lines or lines[0].strip() != "---":
                self.add_finding(
                    "cursor-frontmatter-missing", rel, 1,
                    "Cursor rule .mdc has no frontmatter (description/globs/alwaysApply); "
                    "attachment behaviour is implicit.",
                    "Add frontmatter with description, globs and alwaysApply.")
                front = {}
            else:
                end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
                if end is None:
                    self.add_finding(
                        "cursor-frontmatter-unclosed", rel, 1,
                        "Cursor rule frontmatter is not closed with '---'.",
                        "Close the frontmatter block with a '---' line.")
                    front = {}
                else:
                    front, _ = base.parse_frontmatter(lines[1:end], 2)
            globs = str(front.get("globs", ""))
            if globs and globs.count("{") != globs.count("}"):
                self.add_finding(
                    "cursor-glob-invalid", rel, 1,
                    f"Cursor rule globs pattern has unbalanced braces: '{globs}'.",
                    "Fix the glob pattern so the rule attaches to intended files.")
            always = str(front.get("alwaysApply", "")).strip().lower() == "true"
            size = os.path.getsize(full)
            if always and size > 8 * 1024:
                self.add_finding(
                    "cursor-always-apply-large", rel, 1,
                    f"alwaysApply Cursor rule is {size/1024:.1f} KB "
                    f"(~{int(size/4)} estimated tokens in every request).",
                    "Scope the rule with globs or trim it; always-on rules tax every request.")
        base_dir = os.path.dirname(full)
        for lineno, line in enumerate(lines, 1):
            clean = re.sub(r"`[^`]*`", "", line)
            for m in CURSOR_REF_RE.finditer(clean):
                target = m.group(1)
                if "/" not in target and not target.startswith("."):
                    continue
                cand = [os.path.normpath(os.path.join(base_dir, target)),
                        os.path.normpath(os.path.join(self.root, target))]
                if not any(os.path.exists(c) for c in cand):
                    self.add_finding(
                        "cursor-ref-broken", rel, lineno,
                        f"Cursor rule reference target not found: '@{target}'.",
                        "Create the referenced file or fix the @path reference.")

    def check_mcp(self, rel, text):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            self.add_finding(
                "mcp-json-invalid", rel, exc.lineno,
                f"MCP configuration is not valid JSON: {exc.msg}.",
                "Fix the JSON syntax; hosts silently skip broken server entries.")
            return
        servers = {}
        if isinstance(data, dict):
            servers = data.get("mcpServers") or data.get("servers") or {}
        if not isinstance(servers, dict):
            return
        for name, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            raw_args = cfg.get("args", [])
            if not isinstance(raw_args, list):
                self.add_finding(
                    "mcp-json-invalid", rel, 0,
                    f"MCP server '{name}' has non-list 'args' "
                    f"({type(raw_args).__name__}); hosts may reject or misparse it.",
                    "Make 'args' a JSON array of strings.")
                raw_args = []
            args = [str(a) for a in raw_args if isinstance(a, (str, int))]
            url = str(cfg.get("url", ""))
            if os.path.basename(cmd).lower() in SHELL_COMMANDS:
                self.add_finding(
                    "mcp-shell-command", rel, 0,
                    f"MCP server '{name}' launches through a shell ('{cmd}'); "
                    "arguments become shell code.",
                    "Launch the server binary directly without a shell wrapper.")
            for a in args:
                if a in BROAD_PATHS:
                    self.add_finding(
                        "mcp-overbroad-path", rel, 0,
                        f"MCP server '{name}' is granted path '{a}' (whole filesystem/home).",
                        "Scope the server to the project directory only.")
            if os.path.basename(cmd).lower() in RUNNERS:
                pkgs = [a for a in args if not a.startswith("-")]
                for p in pkgs[:1]:
                    pinned = ("@" in p[1:]) or ("==" in p)
                    if not pinned:
                        self.add_finding(
                            "mcp-unpinned-package", rel, 0,
                            f"MCP server '{name}' runs unpinned package '{p}' via {cmd}; "
                            "every launch may fetch different code.",
                            "Pin an exact version (pkg@x.y.z) and review updates.")
            if url.startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                self.add_finding(
                    "mcp-remote-http", rel, 0,
                    f"MCP server '{name}' uses plaintext http:// for a remote endpoint.",
                    "Use https:// so tool traffic and tokens are encrypted.")
            auto = cfg.get("autoApprove") or cfg.get("alwaysAllow") or []
            if auto == "*" or (isinstance(auto, list) and "*" in auto):
                self.add_finding(
                    "mcp-autoapprove-wildcard", rel, 0,
                    f"MCP server '{name}' auto-approves all tools ('*').",
                    "Auto-approve named read-only tools only.")
            env = cfg.get("env") or {}
            if isinstance(env, dict):
                for k, v in env.items():
                    if isinstance(v, str) and len(v) >= 16 and \
                            re.search(r"(?i)key|secret|token|password", k) and \
                            not v.startswith(("${", "$")) and \
                            not base.PLACEHOLDER_RE.search(v):
                        # specific-shape rules in the base scanner may already
                        # flag the same value; this rule covers opaque values.
                        self.add_finding(
                            "mcp-env-secret", rel, 0,
                            f"MCP server '{name}' embeds a literal credential in env '{k}' "
                            f"({base.mask_secret(v)}).",
                            "Reference an environment variable instead of embedding the value.")

    def check_skill_provenance(self, rel, text):
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            return  # base rules already report missing frontmatter
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is None:
            return
        data, _ = base.parse_frontmatter(lines[1:end], 2)
        present = [k for k in ("version", "source", "license", "author")
                   if data.get(k)]
        if not present:
            self.add_finding(
                "skill-no-provenance", rel, 1,
                "Skill frontmatter has no version/source/license/author provenance.",
                "Record where the skill came from and its version before sharing.")
        elif len(present) == 1:
            # partial provenance: info tier, counted separately, no penalty
            self.add_finding(
                "skill-provenance-partial", rel, 1,
                f"Skill frontmatter has partial provenance (only "
                f"'{present[0]}'); version/source/license/author incomplete.",
                "Add the missing provenance fields before sharing.")

    def scan(self):
        self.check_core_files()
        config_texts = {}
        all_texts = {}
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
                if not text:
                    continue
                if ext in (".md", ".mdc"):
                    self.check_links(rel, full, text)
                if name == "SKILL.md":
                    self.check_skill(rel, text)
                    self.check_skill_provenance(rel, text)
                if name in ("CLAUDE.md", "CLAUDE.local.md"):
                    self.check_claude(rel, full, text)
                if name in ("CLAUDE.local.md", "USER.md", "MEMORY.md"):
                    self.check_privacy(rel, text)
                if rel.startswith(".cursor/rules/") or name == ".cursorrules":
                    self.check_cursor_rule(rel, full, text)
                if rel in MCP_FILENAMES or name in MCP_FILENAMES:
                    self.check_mcp(rel, text)
                if rel == ".claude/settings.json":
                    try:
                        json.loads(text)
                    except json.JSONDecodeError as exc:
                        self.add_finding(
                            "config-json-invalid", rel, exc.lineno,
                            f"Claude settings file is not valid JSON: {exc.msg}.",
                            "Fix the JSON syntax; invalid settings are silently ignored.")
                if extension_checks.is_config_file(rel):
                    config_texts[rel] = text
                all_texts[rel] = text
                fragment_lines.extend(base.collect_fragments(rel, text))
                prepared = self.prepared_lines(text)
                self.scan_secrets(rel, text, prepared)
                # JSON/MDC string payloads wrap commands in quotes, which hides
                # them from shell-token rules; scan a quote-normalised copy of
                # the already-prepared lines (no second normalisation pass).
                prepared_dq = [(ln, raw.replace('"', " "),
                                [v.replace('"', " ") for v in variants])
                               for ln, raw, variants in prepared]
                self.scan_dangers(rel, text, prepared_dq)
            except Exception as exc:  # one bad file must not abort the audit
                self.add_finding(
                    "scan-file-error", rel, 0,
                    f"Checker error while scanning this file: {type(exc).__name__}: {exc}.",
                    "Report this file to the checker maintainers; the rest of the workspace was still audited.",
                    severity="warning")
        if not seen_any:
            self.add_finding("workspace-empty", ".", 0,
                "Workspace contains no files; nothing was audited.",
                "Point the auditor at a non-empty workspace directory.")
        self.scan_cross_file(fragment_lines)
        for f in extension_checks.scan_extension_texts(config_texts):
            self.add_finding(f["rule_id"], f["file"], f["line"], f["message"],
                             f["fix"], confidence=f["confidence"],
                             dimension=f["dimension"], severity=f["severity"])
        # nine-dimension 36 in the audit path; drop duplicates of core
        # rules already reported on the same file/line.
        for f in extension_checks.scan_nine_dim_texts(all_texts):
            self.add_finding(f["rule_id"], f["file"], f["line"],
                             f["message"], f["fix"],
                             confidence=f["confidence"],
                             dimension=f["dimension"],
                             severity=f["severity"])
        self.check_duplicate_skills()
        unique = {}
        for finding in sorted(self.findings,
                              key=lambda i: (i.file, i.line, i.rule_id, i.message)):
            key = (finding.rule_id, finding.severity, finding.file,
                   finding.line)
            unique.setdefault(key, finding)
        return list(unique.values())


def audit(root, max_context_kb=base.DEFAULT_MAX_CONTEXT_KB,
          honor_ignore=True):
    if not root or not str(root).strip():
        raise ValueError("workspace path must be a non-empty directory path")
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise ValueError(f"workspace path is not a directory: {root!r}")
    scanner = CrossScanner(root, max_context_kb, honor_ignore=honor_ignore)
    findings = scanner.scan()
    report = base.build_report(root, findings, scanner.ignored_count, max_context_kb)
    report["tool"] = "cross-harness-auditor (muse-doctor adapter)"
    report["harnesses"] = sorted(scanner.harnesses)
    report["rule_count"] = len(base.RULE_DEFS)
    report["extension_counts"] = {
        "core_cross_harness": 45,  # paper-layer count, see engineering_rule_ids
        "info_tier": 3,
        **extension_checks.counts(),
        "paper_total_81": 81,
        "round2_total_109": 109,
        "engineering_total_137": 137,
        "engineering_rule_ids": len(base.RULE_DEFS),
    }
    return report


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    print(json.dumps(audit(target), ensure_ascii=False, indent=2))

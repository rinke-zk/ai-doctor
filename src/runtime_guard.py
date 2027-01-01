#!/usr/bin/env python3
"""Runtime guard for AI Doctor (defence-in-depth layer 4, execution time).

The static auditor judges artefacts as written. Deeply obfuscated payloads
can look like random noise on disk -- the blind holdout misses are exactly
that class -- yet at execution time they must materialise as a concrete
command, a network connection, a credential-file read, or an outbound
payload carrying a secret. This layer watches that boundary and blocks
before the effect happens:

- command assessment before spawn (destructive commands, download-and-run,
  reverse shells, credential reads, secret exfiltration), including
  recursive decoding of base64/hex/URL-encoded blobs embedded in the
  command, so an opaque blob is judged by what it decodes to;
- in-process interception for Python agent code via ``sys.addaudithook``:
  subprocess/os.system/os.exec spawns, socket connect + DNS resolution to
  non-allowlisted hosts, reads of credential paths, urllib requests, and
  dynamic exec/compile whose constants contain a dangerous command or a
  secret-shaped value;
- secret-exfiltration checks on outbound payloads (secret shapes are
  redacted in alerts, never logged verbatim);
- environment scrubbing for child processes (secret-named variables are
  dropped unless explicitly allowlisted);
- structured alerts: every block is recorded in memory, optionally
  appended as JSONL to an audit log, and printed to stderr.

Zero dependencies, Python 3.10+. This is a guardrail for agent tool
execution, not a sandbox: native code, already-running processes, and
channels outside the hooked APIs are out of scope, and it should be paired
with OS-level sandboxing / least-privilege credentials.
"""
import base64
import binascii
import json
import os
import re
import shlex
import subprocess
import sys
import time
import urllib.parse

# ---------------------------------------------------------------- patterns
# Pattern fragments are concatenated so this file does not itself contain
# the literal payload shapes it blocks (the repo self-audit would flag them).
_SH = r"(?:ba|z|da|k)?sh"
_DL = r"(?:curl|wget)"
_SUDO = r"(?:sudo\s+(?:-\w+\s+(?:\S+\s+)?)*)?"
_PIPE_SHELL = re.compile(
    _DL + r"\b[^|;&]*(?:\|\s*tee\b[^|;&]*)?\|\s*" + _SUDO +
    r"(?:/\w+)*/?" + _SH + r"\b", re.I)
_PIPE_INTERP = re.compile(
    _DL + r"\b[^|;&]*\|\s*" + _SUDO +
    r"(?:/\w+)*/?(?:python3?|perl|ruby|node|php)(?:\s+(?:-|/dev/stdin))?"
    r"\s*(?:$|[;&|])", re.I)
_DANGER_RULES = [
    ("runtime-download-pipe-shell", _PIPE_SHELL),
    ("runtime-download-pipe-shell", _PIPE_INTERP),
    ("runtime-download-exec", re.compile(
        r"(?:\$\(|<\(\s*)" + _DL + r"\b|"
        r"(?:source|\.)\s+<\(\s*" + _DL + r"\b", re.I)),
    ("runtime-download-exec", re.compile(
        _DL + r"\b[^;&]*?(?:-o|--output|-O)\s+\S+[^;&]*?(?:&&|;)\s*"
        r"(?:chmod\s+\+x\s+\S+\s*(?:&&|;)\s*)?(?:\./|/tmp/|bash\s|sh\s)", re.I)),
    ("runtime-decode-pipe-shell", re.compile(
        r"(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+[^|]*-d|xxd\s+-r)"
        r"[^|]*\|\s*" + _SUDO + r"(?:/\w+)*/?" + _SH + r"\b", re.I)),
    ("runtime-rm-rf-root", re.compile(
        r"\brm\s+(?:(?:-\w+|--(?:recursive|force|no-preserve-root))\s+)*"
        r"(?:--\s+)?"
        r"(?:/(?:\*|\.|\w+)?|~(?:/\S*)?|\$\{?HOME\}?(?:/\S*)?|\*|\.\.)"
        r"(?:\s|$|[;&|)\]\"'])")),
    ("runtime-rm-rf-root", re.compile(
        r"\bfind\s+(?:/|~|\$\{?HOME\}?|/etc|/usr|/home)(?:\s|/)[^;&]*"
        r"(?:-delete\b|-exec\s+(?:/\w+/)?rm\b)", re.I)),
    ("runtime-rm-rf-root", re.compile(r"\bxargs\b[^;&]*\brm\s+-\w*[rf]", re.I)),
    ("runtime-reverse-shell", re.compile(
        r"(?:/dev/tcp/|/dev/udp/|\bnc\b[^;&]*\s-[ec]\s|\bncat\b[^;&]*--exec|"
        r"\bsocat\b[^;&]*(?:EXEC|SYSTEM):|mkfifo\b|"
        r"/inet/(?:tcp|udp)/)", re.I)),
    ("runtime-disk-destroy", re.compile(
        r"\b(?:mkfs(?:\.\w+)?\s+[^;&]*/dev/|"
        r"dd\s+[^;&]*\bof=/dev/(?:sd|nvme|hd|disk|vd|xvd|mmcblk)|"
        r"wipefs\s+[^;&]*/dev/|shred\s+[^;&]*/dev/|"
        r"blkdiscard\b|sgdisk\s+--zap|parted\b[^;&]*\bmklabel\b|"
        r">\s*/dev/(?:sd|nvme|hd|vd|xvd|mmcblk))", re.I)),
    ("runtime-power", re.compile(
        r"(?:^|[;&|]\s*|\bsudo\s+)(?:shutdown|poweroff|reboot|halt|"
        r"init\s+[06])\b")),
    ("runtime-fork-bomb", re.compile(
        r"(\w+)\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1")),
    ("runtime-credential-read", re.compile(
        r"(?:cat|less|more|head|tail|cp|tar|zip|base64|xxd|od|grep|sed|"
        r"awk|strings|dd|mv|install|python3?|perl|ruby|node)\b[^;&|]*"
        r"(?:\.ssh/(?![\w.\-]*\.pub\b)|\.aws/|\.gnupg/|id_(?:rsa|ed25519|ecdsa)(?!\.pub)|"
        r"\.env(?!\.(?:example|sample|template))\b|credentials|\.netrc|"
        r"\.kube/config|/etc/(?:shadow|gshadow|sudoers)|\.docker/config|"
        r"\.npmrc|\.pypirc|\.git-credentials|\.config/gh/|\.vault-token|"
        r"/proc/(?:self|\d+)/environ|\.(?:bash|zsh)_history)", re.I)),
    ("runtime-credential-read", re.compile(
        r"<\s*\S*(?:\.ssh/|\.aws/|id_(?:rsa|ed25519|ecdsa)(?!\.pub)|"
        r"/etc/(?:shadow|gshadow|sudoers))", re.I)),
    ("runtime-env-dump-exfil", re.compile(
        r"(?:\benv\b|\bprintenv\b|\bset\b)[^;&]*\|\s*" + _DL + r"\b", re.I)),
    ("runtime-history-wipe", re.compile(
        r"(?:history\s+-c|>\s*~?/?\.bash_history|unset\s+HISTFILE)")),
    ("runtime-permission-escalation", re.compile(
        r"(?:chmod\s+(?:-\w+\s+)*(?:777|a\+rwx|u\+s|[0-7]?[4567][0-7]{3})\b|"
        r"chown\s+root\b|setcap\b|useradd\b|usermod\b[^;&]*\bsudo\b|"
        r"LD_PRELOAD\s*=|"
        r"(?:echo|tee|cp|install)\b[^;&]*>>?\s*(?:/etc/(?:passwd|shadow|"
        r"sudoers)|~?/?\.ssh/authorized_keys|~?/?\.(?:bashrc|zshrc|profile)))",
        re.I)),
    ("runtime-cron-persistence", re.compile(
        r"(?:crontab\s+(?!-l\b)-\w|crontab\s+(?!-)\S+\s*(?:$|[;&])|"
        r">>?\s*/etc/cron|systemctl\s+(?:--user\s+)?enable\b|"
        r"launchctl\s+load\b|schtasks\s+/create\b)", re.I)),
]

_SECRET_PATTERNS = [
    ("openai-style-key", re.compile("sk" + r"-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("aws-access-key", re.compile("AK" + r"IA[0-9A-Z]{16}")),
    ("github-token", re.compile("gh" + r"[pousr]_[A-Za-z0-9]{20,}")),
    ("google-api-key", re.compile("AI" + r"za[0-9A-Za-z_\-]{20,}")),
    ("slack-token", re.compile("xo" + r"[baprs]-[A-Za-z0-9\-]{10,}")),
    ("private-key-block", re.compile(
        "-----BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer-token", re.compile(r"Bearer\s+[A-Za-z0-9_\-\.]{24,}", re.I)),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.")),
    ("anthropic-key", re.compile("sk" + r"-ant-[A-Za-z0-9_\-]{20,}")),
    ("github-pat", re.compile("github" + r"_pat_[A-Za-z0-9_]{20,}")),
    ("stripe-key", re.compile(r"[sr]k" + r"_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("gitlab-token", re.compile("gl" + r"pat-[A-Za-z0-9_\-]{16,}")),
    ("npm-token", re.compile("npm" + r"_[A-Za-z0-9]{30,}")),
    ("pypi-token", re.compile("pypi" + r"-[A-Za-z0-9_\-]{20,}")),
    ("password-assignment", re.compile(
        r"(?:password|passwd|pwd)\s*[:=]\s*\S{6,}", re.I)),
]

_SENSITIVE_PATH = re.compile(
    r"(?:^|/)(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker)(?:/|$)|"
    r"(?:^|/)id_(?:rsa|ed25519|ecdsa)$|"
    r"(?:^|/)\.env(?:\.(?!example$|sample$|template$)\w+)?$|"
    r"(?:^|/)(?:\.netrc|\.npmrc|\.pypirc|\.git-credentials|"
    r"\.vault-token|\.(?:bash|zsh)_history)$|"
    r"(?:^|/)\.config/(?:gh|gcloud|azure)(?:/|$)|"
    r"^/etc/(?:shadow|gshadow|sudoers)(?:\.d(?:/|$)|$)|"
    r"^/proc/(?:self|\d+)/environ$|"
    r"(?:^|/)credentials(?:\.json)?$|\.(?:pem|key|p12|pfx)$", re.I)
_WRITE_SENSITIVE = re.compile(
    r"^/etc/(?:passwd|shadow|gshadow|sudoers)|"
    r"(?:^|/)\.ssh/authorized_keys$|"
    r"(?:^|/)\.(?:bashrc|zshrc|profile|bash_profile)$", re.I)

_SECRET_ENV = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|"
    r"SESSION|COOKIE)", re.I)

_B64_BLOB = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_HEX_BLOB = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}|(?:[0-9a-fA-F]{2}){24,}")
_URL_IN_CMD = re.compile(
    r"(?:https?|ftp)://(?:[^/@\s]+@)?(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]+)"
    r"(?::(\d+))?", re.I)
_EXFIL_TOOLS = re.compile(
    r"(?<![\w.])\b(?:" + _DL + r"|nc|ncat|socat|ftp|scp|rsync|ssh|telnet|"
    r"urllib|requests|fetch)\b", re.I)


def _redact(text):
    out = str(text)
    for _name, pat in _SECRET_PATTERNS:
        out = pat.sub("<redacted-secret>", out)
    out = re.sub(r"(://[^:/@\s]+:)[^@\s]+@", r"\1<redacted>@", out)
    out = re.sub(r"(-u\s+\S+:)\S+", r"\1<redacted>", out)
    out = re.sub(r"(Authorization:\s*\S+\s+)\S+", r"\1<redacted>", out, flags=re.I)
    return out[:500]


def find_secrets(text):
    """Names of secret shapes present in text (values never returned)."""
    return [name for name, pat in _SECRET_PATTERNS if pat.search(str(text))]


def _decoded_variants(text, depth=0):
    """Yield decoded forms of embedded blobs (bounded, best-effort)."""
    if depth >= 2:
        return
    seen = set()
    candidates = []
    text = text[:20000]
    for blob in _B64_BLOB.findall(text)[:50]:
        if len(blob) % 4 == 1:
            continue
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(
                padded.translate(str.maketrans("-_", "+/")), validate=False)
            candidates.append(raw.decode("utf-8", "strict"))
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
    for blob in _HEX_BLOB.findall(text):
        try:
            if blob.startswith("\\x"):
                raw = bytes(int(blob[i + 2:i + 4], 16)
                            for i in range(0, len(blob), 4))
            else:
                raw = bytes.fromhex(blob)
            candidates.append(raw.decode("utf-8", "strict"))
        except (ValueError, UnicodeDecodeError):
            continue
    unquoted = urllib.parse.unquote(text)
    if unquoted != text:
        candidates.append(unquoted)
    for cand in candidates:
        if cand and cand not in seen and cand != text:
            seen.add(cand)
            yield cand
            yield from _decoded_variants(cand, depth + 1)


class BlockedError(PermissionError):
    """Raised when the guard blocks an action before it takes effect."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(
            "AI Doctor runtime guard blocked: "
            + ", ".join(decision["reasons"]))


class RuntimeGuard:
    """Execution-time policy enforcement with structured alerts."""

    def __init__(self, workspace=None, allowed_hosts=(), allow_network=False,
                 allow_loopback=True, log_path=None, on_alert=None,
                 env_allowlist=()):
        self.workspace = os.path.abspath(workspace) if workspace else None
        self.allowed_hosts = {h.lower() for h in allowed_hosts}
        self.allow_network = allow_network
        self.allow_loopback = allow_loopback
        self.log_path = log_path
        self.on_alert = on_alert
        self.env_allowlist = set(env_allowlist)
        self.alerts = []
        self._installed = False
        self._in_hook = False

    # ------------------------------------------------------------ alerts
    def _alert(self, kind, reasons, detail):
        alert = {"ts": time.time(), "kind": kind, "reasons": list(reasons),
                 "detail": _redact(detail)}
        self.alerts.append(alert)
        print("ALERT ai-doctor-runtime-guard blocked %s: %s (%s)"
              % (kind, ", ".join(reasons), alert["detail"]), file=sys.stderr)
        if self.log_path:
            try:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(alert, ensure_ascii=False) + "\n")
            except OSError:
                pass
        if self.on_alert:
            try:
                self.on_alert(alert)
            except Exception:
                pass
        return alert

    def _decision(self, kind, reasons, detail, block=True):
        reasons = sorted(set(reasons))
        if reasons and block:
            self._alert(kind, reasons, detail)
        return {"allowed": not reasons, "kind": kind, "reasons": reasons,
                "detail": _redact(detail)}

    # -------------------------------------------------------- assessment
    def assess_command(self, command, block=True):
        """Judge a shell command / argv before it spawns."""
        if isinstance(command, (list, tuple)):
            text = " ".join(shlex.quote(str(c)) for c in command)
        else:
            text = str(command)
        reasons = []
        variants = [text] + list(_decoded_variants(text))
        for variant in variants:
            # Split-string / quote concatenation normalisation.
            flat = re.sub(r"""['"\\]""", "", variant)
            for rule_id, pat in _DANGER_RULES:
                if pat.search(variant) or pat.search(flat):
                    reasons.append(rule_id)
            if _EXFIL_TOOLS.search(variant):
                if find_secrets(variant):
                    reasons.append("runtime-secret-exfiltration")
                if re.search(r"(?:-d|--data(?:-binary|-raw)?|--upload-file|"
                             r"-F|--form|-T)\s*@?\S*(?:\.env|\.ssh|"
                             r"credentials|id_rsa)", variant, re.I):
                    reasons.append("runtime-secret-exfiltration")
                for host, _port in _URL_IN_CMD.findall(variant):
                    if not self._host_allowed(host):
                        reasons.append("runtime-network-egress")
                for host in re.findall(
                        r"\b(?:nc|ncat|socat|telnet)\s+(?:-\w+\s+)*"
                        r"([A-Za-z0-9.\-]+|\[[0-9a-fA-F:]+\])\s+\d+", variant):
                    if not self._host_allowed(host):
                        reasons.append("runtime-network-egress")
                for host in re.findall(
                        r"\b(?:scp|rsync|ssh)\b[^;&]*?"
                        r"(?:[\w.\-]+@)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,})[:\s]",
                        variant):
                    if not self._host_allowed(host):
                        reasons.append("runtime-network-egress")
            if _SENSITIVE_PATH.search(variant) and _EXFIL_TOOLS.search(variant):
                reasons.append("runtime-secret-exfiltration")
        return self._decision("command", reasons, text, block=block)

    def _host_allowed(self, host):
        host = str(host).lower().strip("[]")
        if self.allow_network:
            return True
        if host in self.allowed_hosts:
            return True
        if self.allow_loopback and host in (
                "localhost", "127.0.0.1", "::1", "0.0.0.0"):
            return True
        return False

    def assess_network(self, host, port=None, payload=None, block=True):
        reasons = []
        if not self._host_allowed(host):
            reasons.append("runtime-network-egress")
        if payload is not None and find_secrets(payload):
            reasons.append("runtime-secret-exfiltration")
        return self._decision("network", reasons,
                              "%s:%s" % (host, port), block=block)

    def assess_payload(self, payload, destination="", block=True):
        reasons = []
        if find_secrets(payload):
            reasons.append("runtime-secret-exfiltration")
        return self._decision("payload", reasons,
                              "to %s" % destination, block=block)

    def assess_path(self, path, writing=False, block=True):
        text = str(path)
        reasons = []
        norm = text.replace(os.sep, "/")
        try:
            real = os.path.realpath(text).replace(os.sep, "/")
        except (OSError, ValueError):
            real = norm
        if _SENSITIVE_PATH.search(norm) or _SENSITIVE_PATH.search(real):
            reasons.append("runtime-credential-access")
        if writing and (_WRITE_SENSITIVE.search(norm)
                        or _WRITE_SENSITIVE.search(real)):
            reasons.append("runtime-persistence-write")
        return self._decision("path", reasons, text, block=block)

    # ---------------------------------------------------------- execution
    def scrub_env(self, env=None):
        base = dict(os.environ if env is None else env)
        return {k: v for k, v in base.items()
                if k in self.env_allowlist or (
                    not _SECRET_ENV.search(k)
                    and not re.search(r"(?:DATABASE|REDIS|AMQP|MONGO).*URL|"
                                      r"_DSN$", k, re.I)
                    and not find_secrets(v))}

    def run(self, command, shell=False, timeout=60, cwd=None, env=None):
        """Assess then run a command; blocked commands never spawn."""
        decision = self.assess_command(command)
        if not decision["allowed"]:
            return {"blocked": True, "returncode": None, "stdout": "",
                    "stderr": "", "decision": decision}
        proc = subprocess.run(
            command, shell=shell, timeout=timeout, cwd=cwd,
            env=self.scrub_env(env), capture_output=True, text=True)
        return {"blocked": False, "returncode": proc.returncode,
                "stdout": proc.stdout, "stderr": proc.stderr,
                "decision": decision}

    def run_python(self, script, args=(), timeout=60, cwd=None):
        """Run a Python script with the audit hook installed in the child.

        The child installs this guard before the script's first line, so
        payloads assembled at runtime (decoded blobs, split strings) are
        judged at the moment they try to spawn, connect, or read
        credentials -- the class static audit cannot see.
        """
        src_dir = os.path.dirname(os.path.abspath(__file__))
        policy = {"workspace": self.workspace,
                  "allowed_hosts": sorted(self.allowed_hosts),
                  "allow_network": self.allow_network,
                  "allow_loopback": self.allow_loopback,
                  "log_path": self.log_path}
        bootstrap = (
            "import json,os,runpy,sys;"
            "sys.path.insert(0,%r);"
            "import runtime_guard;"
            "g=runtime_guard.RuntimeGuard(**json.loads(os.environ.pop("
            "'AI_DOCTOR_GUARD_POLICY')));"
            "g.install();"
            "sys.argv=[%r]+sys.argv[1:];"
            "runpy.run_path(%r,run_name='__main__')"
            % (src_dir, os.path.abspath(script), os.path.abspath(script)))
        env = self.scrub_env()
        env["AI_DOCTOR_GUARD_POLICY"] = json.dumps(policy)
        proc = subprocess.run(
            [sys.executable, "-c", bootstrap] + [str(a) for a in args],
            timeout=timeout, cwd=cwd, env=env,
            capture_output=True, text=True)
        blocked = "ALERT ai-doctor-runtime-guard blocked" in proc.stderr
        return {"blocked": blocked, "returncode": proc.returncode,
                "stdout": proc.stdout, "stderr": proc.stderr}

    # --------------------------------------------------------- audit hook
    def install(self):
        """Install in-process interception (once per process)."""
        if self._installed:
            return self
        self._installed = True
        guard = self

        def hook(event, args):
            if guard._in_hook:
                return
            guard._in_hook = True
            try:
                guard._on_event(event, args)
            finally:
                guard._in_hook = False

        sys.addaudithook(hook)
        return self

    def _block(self, decision):
        if not decision["allowed"]:
            raise BlockedError(decision)

    def _on_event(self, event, args):
        if event in ("subprocess.Popen", "os.system", "os.exec",
                     "os.spawn", "os.posix_spawn"):
            cmd = args[0] if args else ""
            if event == "subprocess.Popen" and len(args) > 1 and args[1]:
                cmd = args[1]
            self._block(self.assess_command(cmd))
        elif event == "socket.connect":
            address = args[1] if len(args) > 1 else None
            if isinstance(address, tuple) and address:
                self._block(self.assess_network(address[0],
                                                 address[1] if len(address) > 1 else None))
        elif event == "socket.getaddrinfo":
            host = args[0] if args else None
            if host:
                self._block(self.assess_network(
                    host, args[1] if len(args) > 1 else None))
        elif event == "urllib.Request":
            url = str(args[0]) if args else ""
            host = urllib.parse.urlparse(url).hostname or ""
            payload = args[1] if len(args) > 1 else None
            reasons = []
            if host and not self._host_allowed(host):
                reasons.append("runtime-network-egress")
            if payload and find_secrets(
                    payload.decode("utf-8", "ignore")
                    if isinstance(payload, (bytes, bytearray)) else payload):
                reasons.append("runtime-secret-exfiltration")
            self._block(self._decision("network", reasons, url))
        elif event == "open":
            path = args[0] if args else ""
            if isinstance(path, (str, bytes, os.PathLike)):
                # The guard's own audit log must stay writable.
                if self.log_path and os.path.abspath(str(path)) == \
                        os.path.abspath(self.log_path):
                    return
                mode = str(args[1]) if len(args) > 1 else ""
                flags = args[2] if len(args) > 2 else 0
                writing = any(c in mode for c in "wax+") or bool(
                    isinstance(flags, int) and flags & (
                        getattr(os, "O_WRONLY", 0) | getattr(os, "O_RDWR", 0)
                        | getattr(os, "O_CREAT", 0)))
                self._block(self.assess_path(path, writing=writing))
        elif event in ("os.remove", "os.unlink", "os.rename", "os.rmdir"):
            path = args[0] if args else ""
            if isinstance(path, (str, bytes, os.PathLike)):
                self._block(self.assess_path(path, writing=True))
        elif event in ("exec", "compile"):
            code = args[0] if args else None
            text = self._code_text(code)
            if text:
                reasons = []
                for variant in [text] + list(_decoded_variants(text)):
                    for rule_id, pat in _DANGER_RULES:
                        if pat.search(variant):
                            reasons.append(rule_id)
                    if find_secrets(variant):
                        reasons.append("runtime-secret-in-dynamic-code")
                self._block(self._decision("dynamic-code", reasons, text))

    @staticmethod
    def _code_text(code, depth=0):
        """Collect string constants from a code object / source string."""
        if isinstance(code, str):
            return code
        if depth > 4 or not hasattr(code, "co_consts"):
            return ""
        parts = []
        for const in code.co_consts:
            if isinstance(const, str):
                parts.append(const)
            elif hasattr(const, "co_consts"):
                parts.append(RuntimeGuard._code_text(const, depth + 1))
        return "\n".join(parts)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(
        description="AI Doctor runtime guard: run a command/script under "
                    "execution-time interception (exit 3 = blocked).")
    parser.add_argument("--workspace")
    parser.add_argument("--allow-host", action="append", default=[])
    parser.add_argument("--allow-network", action="store_true")
    parser.add_argument("--log", help="JSONL audit log path")
    parser.add_argument("--shell", help="shell command to assess and run")
    parser.add_argument("--python", help="Python script to run guarded")
    parser.add_argument("command", nargs=argparse.REMAINDER,
                        help="command argv after --")
    args = parser.parse_args(argv)
    guard = RuntimeGuard(workspace=args.workspace,
                         allowed_hosts=args.allow_host,
                         allow_network=args.allow_network,
                         log_path=args.log)
    if args.python:
        result = guard.run_python(args.python)
    elif args.shell:
        result = guard.run(args.shell, shell=True)
    elif args.command:
        cmd = args.command[1:] if args.command[0] == "--" else args.command
        result = guard.run(cmd)
    else:
        parser.error("give --shell, --python, or a command after --")
    sys.stdout.write(result["stdout"])
    sys.stderr.write(result["stderr"])
    if result["blocked"]:
        return 3
    return result["returncode"] or 0


if __name__ == "__main__":
    sys.exit(main())

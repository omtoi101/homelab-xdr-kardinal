#!/usr/bin/env python3
"""redact.py — strip secrets out of config files before they land in a snapshot.

Usage:
    redact.py <file>          # prints redacted content to stdout
    redact.py --in-place <f>  # rewrites the file
    redact.py --json-claude   # read stdin, emit portable subset of .claude.json

Exit codes: 0 = ok, 2 = file unreadable.

Design notes
------------
The snapshot directory is meant to be safe to commit, sync, or hand to another
machine.  Anything that looks like a credential is replaced with a stable
placeholder (``__REDACTED_<KIND>__``) so the file still shows *that* a value was
set without revealing it.  The real values live only in the optional, gitignored
``secrets/`` bundle (see backup.sh --with-secrets).
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections import Counter

# Ordered: most specific first, so a generic TOKEN rule never eats a known shape.
RULES: list[tuple[str, re.Pattern[str]]] = [
    ("ANTHROPIC_KEY", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OPENROUTER_KEY", re.compile(r"sk-or-v1-[A-Za-z0-9]{20,}")),
    ("OPENAI_KEY", re.compile(r"\bsk-(?!ant-|or-)[A-Za-z0-9]{32,}")),
    ("GITHUB_PAT", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}")),
    ("GITLAB_PAT", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[A-Za-z0-9_\-]{30,}")),
    ("GOOGLE_OAUTH", re.compile(r"\bya29\.[A-Za-z0-9_\-]{20,}")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprse]-[A-Za-z0-9\-]{10,}")),
    ("HUGGINGFACE_TOKEN", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("DIGITALOCEAN_TOKEN", re.compile(r"\bdop_v1_[A-Za-z0-9]{32,}")),
    ("SENDGRID_KEY", re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ("NPM_TOKEN", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("AGE_SECRET_KEY", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("STRIPE_KEY", re.compile(r"\b[rs]k_(live|test)_[A-Za-z0-9]{16,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("PRIVATE_KEY_BLOCK", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL)),
]

# KEY=value / KEY: value / "key": "value" — keep the name, mask the value.
# Quoted values keep their quotes so the file stays syntactically valid.
SENSITIVE_NAME = r"(?:API[_-]?KEY|APIKEY|AUTH[_-]?TOKEN|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|SESSION[_-]?TOKEN)"
ASSIGN_RULES: list[re.Pattern[str]] = [
    # FOO_KEY="value"   or   FOO_KEY=value   (shell / .env) — may be an $VAR reference
    re.compile(
        rf'(?P<name>\b[A-Z0-9_]*{SENSITIVE_NAME}[A-Z0-9_]*)(?P<sep>[ \t]*=[ \t]*)'
        r'(?P<q>["\']?)(?P<val>[^\s"\'#][^\s"\'#]*)(?P=q)',
        re.IGNORECASE),
    # "name": "value"   (JSON)
    re.compile(
        # The name may carry a prefix ("EXA_API_KEY", "OPENAI_API_KEY"): anchoring the
        # sensitive word right after the quote missed every such key in captured JSON.
        rf'(?P<name>"[A-Za-z0-9_]*{SENSITIVE_NAME}[A-Za-z0-9_]*")(?P<sep>\s*:\s*)'
        r'(?P<q>")(?P<val>[^"]+)(?P=q)',
        re.IGNORECASE),
    # name: value   (YAML/TOML)
    re.compile(
        rf'(?P<name>\b[a-z0-9_]*{SENSITIVE_NAME}[a-z0-9_]*)(?P<sep>[ \t]*:[ \t]*)'
        r'(?P<q>["\']?)(?P<val>[^\s"\'#][^\s"\'#]*)(?P=q)',
        re.IGNORECASE),
]

# Values that are not secrets — shell indirection, a filesystem path, placeholders, blanks, and a
# lone backslash (`KEY= \` is an empty assignment followed by a line continuation, not a value).
BENIGN = re.compile(
    r"^\\$|^\$|^\{|^%|^<|^/|^__REDACTED|^\"\"$|^''$|^(true|false|null|none)$|^\*+$",
    re.IGNORECASE)

# ---- catch-all for a secret whose *name* gives nothing away ----------------
# A .bashrc may hold `export SOME_ID=<40 random chars>` under a perfectly innocent name. The rules
# above only fire on a known shape or a sensitive name, so this pass also masks a shell assignment
# whose value looks like a key by its own merits: long, no slash, encoded-looking, and high-entropy.
# Scoped to shell assignment syntax (optionally `export`/`declare`/`local`) so JSON/YAML values that
# merely happen to be long hashes or ids are left untouched.
SAFE_SHELL_NAMES = {
    "PATH", "MANPATH", "INFOPATH", "LD_LIBRARY_PATH", "PKG_CONFIG_PATH", "CDPATH",
    "PS1", "PS2", "PS3", "PS4", "PROMPT_COMMAND", "PROMPT_DIRTRIM", "RPROMPT",
    "LS_COLORS", "LSCOLORS", "GREP_COLORS", "GREP_COLOR", "TERM", "COLORTERM",
    "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "EDITOR", "VISUAL", "PAGER", "MANPAGER",
    "BROWSER", "SHELL", "HOME", "USER", "LOGNAME", "HOSTNAME", "MAIL", "TMPDIR",
    "HISTSIZE", "HISTFILESIZE", "HISTCONTROL", "HISTFILE", "HISTIGNORE", "HISTTIMEFORMAT",
    "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
    "XDG_DATA_DIRS", "XDG_CONFIG_DIRS", "XDG_CURRENT_DESKTOP", "GPG_TTY", "SSH_AUTH_SOCK",
    "SSH_AGENT_PID", "DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORMTHEME", "GTK_THEME",
    "FZF_DEFAULT_OPTS", "FZF_DEFAULT_COMMAND", "FZF_CTRL_T_COMMAND", "BASH_ENV", "ENV",
    "INPUTRC", "TERMINFO", "TZ", "NODE_OPTIONS", "PYENV_ROOT", "NVM_DIR", "CARGO_HOME",
    "RUSTUP_HOME", "GOPATH", "GOROOT", "JAVA_HOME", "ANDROID_HOME", "DOTNET_ROOT",
}
SHELL_ASSIGN = re.compile(
    r'(?P<pre>^[ \t]*(?:export[ \t]+|declare[ \t]+-[A-Za-z]+[ \t]+|local[ \t]+|'
    r'readonly[ \t]+|typeset[ \t]+(?:-[A-Za-z]+[ \t]+)?)?)'
    r'(?P<name>[A-Za-z_][A-Za-z0-9_]*)(?P<sep>=)'
    r'(?P<q>["\']?)(?P<val>[^\s"\'#`]{20,}?)(?P=q)[ \t]*$',
    re.MULTILINE)
ENCODED_VALUE = re.compile(r"^[A-Za-z0-9+/=_.\-]+$")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values()) if n else 0.0


# Plain words joined by separators ("Papirus-Adapta-Nokto-Maia"): a theme, font or product name. INI files share the
# shell's NAME=value syntax, so `icon_theme=` reaches this pass too. Letters only, each word lower case or Capitalised
# and 3+ long: a random key of the 24+ characters this pass looks at practically never has that shape.
WORDS = re.compile(r"^[A-Z]?[a-z]{2,}(?:[-_.][A-Z]?[a-z]{2,})+$")


def _looks_encoded(v: str) -> bool:
    """A key is random-looking: mixed classes or a base64 symbol, not plain words."""
    if WORDS.match(v) and all(len(w) >= 3 for w in re.split(r"[-_.]", v)):
        return False
    has_d = any(c.isdigit() for c in v)
    has_u = any(c.isupper() for c in v)
    has_l = any(c.islower() for c in v)
    return (has_d and (has_u or has_l)) or (has_u and has_l) or any(c in "+/=" for c in v)


def redact_text(text: str) -> tuple[str, list[str]]:
    """Return (redacted_text, kinds_hit)."""
    hits: list[str] = []

    for kind, pat in RULES:
        if pat.search(text):
            hits.append(kind)
            text = pat.sub(f"__REDACTED_{kind}__", text)

    for pat in ASSIGN_RULES:
        def _sub(m: re.Match[str]) -> str:
            if BENIGN.match(m.group("val")):
                return m.group(0)
            hits.append("ASSIGNED_VALUE")
            q = m.group("q") or ""
            return f"{m.group('name')}{m.group('sep')}{q}__REDACTED__{q}"

        text = pat.sub(_sub, text)

    def _shell_sub(m: re.Match[str]) -> str:
        name, val = m.group("name"), m.group("val")
        if (name.upper() in SAFE_SHELL_NAMES or "/" in val or BENIGN.match(val)
                or not ENCODED_VALUE.match(val) or len(val) < 24
                or not _looks_encoded(val) or _entropy(val) < 3.0):
            return m.group(0)
        hits.append("HIGH_ENTROPY_VALUE")
        q = m.group("q") or ""
        return f"{m.group('pre')}{name}{m.group('sep')}{q}__REDACTED__{q}"

    text = SHELL_ASSIGN.sub(_shell_sub, text)

    return text, sorted(set(hits))


# ---- .claude.json: keep only the machine-portable subset -------------------
PORTABLE_PROJECT_KEYS = (
    "mcpServers",
    "enabledMcpjsonServers",
    "disabledMcpjsonServers",
    "allowedTools",
    "hasTrustDialogAccepted",
)


def claude_json_portable(raw: str) -> str:
    """Reduce a ~/.claude.json to the parts worth carrying to a new machine."""
    data = json.loads(raw)
    out: dict = {}

    if isinstance(data.get("mcpServers"), dict) and data["mcpServers"]:
        out["mcpServers"] = data["mcpServers"]

    projects_out: dict = {}
    for path, proj in (data.get("projects") or {}).items():
        if not isinstance(proj, dict):
            continue
        keep = {k: proj[k] for k in PORTABLE_PROJECT_KEYS if k in proj}
        if keep:
            projects_out[path] = keep
    if projects_out:
        out["projects"] = projects_out

    out["_note"] = (
        "Portable subset of ~/.claude.json produced by claude_backup. "
        "Deliberately omits machine identity, onboarding flags, usage counters "
        "and conversation history. restore.sh merges this into the live file."
    )
    return json.dumps(out, indent=2, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2

    if argv[1] == "--json-claude":
        sys.stdout.write(claude_json_portable(sys.stdin.read()))
        return 0

    in_place = argv[1] == "--in-place"
    path = argv[2] if in_place else argv[1]

    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        print(f"redact: cannot read {path}: {exc}", file=sys.stderr)
        return 2

    redacted, hits = redact_text(text)
    # The header is a `#` comment. JSON has no comments, so on a JSON file it made
    # the output unparseable (Claude Code would refuse to load a restored
    # settings.json). Valid JSON stays valid JSON; only other formats get the note.
    try:
        json.loads(text)
        is_json = True
    except ValueError:
        is_json = False
    if hits and not is_json:
        redacted = (
            f"# [claude_backup] {len(hits)} secret pattern(s) redacted: "
            f"{', '.join(hits)}\n"
            f"# [claude_backup] real values live in the gitignored secrets/ bundle.\n"
        ) + redacted

    if in_place:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(redacted)
    else:
        sys.stdout.write(redacted)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
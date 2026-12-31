"""settings.py — customise the TUI without editing code.  Stdlib only, Python 3.8+.

Two optional JSON files are read and merged; the second wins:

    <checkout>/config/tui.json                     shared defaults for this checkout (can be committed)
    $BACKUP_TUI_CONFIG, else
    $XDG_CONFIG_HOME/backup-tui/settings.json, else
    ~/.config/backup-tui/settings.json             yours

    {
      "start":   "restore",                        # action id to open on (default: the dashboard)
      "theme":   "textual-dark",                   # a Textual theme name (the plain menu ignores it)
      "defaults": {                                # pre-fill options; they still pass the normal validation
        "restore": {"threshold": "2M", "optional": true},
        "capture": {"desktop": true}
      },
      "actions": [                                 # your own entries in the sidebar
        {"id": "sync-nas", "section": "Mine", "title": "Sync to the NAS",
         "help": "rsync the snapshot to the fileserver",
         "command": ["rsync", "-a", "@home/", "/mnt/fileserver/backup/"],
         "confirm": true, "tty": false, "timeout": 600}
      ]
    }

Rules, all enforced here and covered by tests:
  * It NEVER raises. A missing, unreadable, oversized, non-JSON or wrongly-typed file, a bad value, a
    colliding id: each becomes a warning string and only THAT piece is ignored.
  * A custom action is a fixed argv list. There is no shell, so nothing in it is interpreted; a leading
    "@" means "relative to the checkout". It runs only when you press run, and the exact command is
    previewed first like every other action.
  * Actions that come from the SHARED file (config/tui.json) always ask for confirmation, whatever they
    say: a checkout you cloned must not be able to run something without you saying yes.
  * Defaults cannot weaken validation: they are checked with the same code that builds the command, and a
    set that does not build is dropped with a warning.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .actions import ACTIONS, MAX_TEXT, Action, ActionError, Opt, build_argv

MAX_FILE_BYTES = 256 * 1024
MAX_CUSTOM_ACTIONS = 50
ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,40}$")
THEME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,40}$")
KNOWN_KEYS = {"start", "theme", "defaults", "actions"}
KNOWN_ACTION_KEYS = {"id", "section", "title", "help", "command", "confirm", "tty", "timeout"}
DASHBOARD = "dashboard"


@dataclass
class Catalogue:
    """The actions the UI offers after settings are applied."""
    actions: Tuple[Action, ...]
    by_id: Dict[str, Action]
    sections: Tuple[str, ...]
    start: str = DASHBOARD
    theme: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)       # the files that were actually read


def user_config_path(environ: Optional[Dict[str, str]] = None) -> Path:
    env = os.environ if environ is None else environ
    if env.get("BACKUP_TUI_CONFIG"):
        return Path(env["BACKUP_TUI_CONFIG"]).expanduser()
    base = env.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return Path(base) / "backup-tui" / "settings.json"


def _read(path: Path, warnings: List[str]) -> Optional[Dict[str, Any]]:
    """The parsed object, or None (with a warning if the file exists but is unusable)."""
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            warnings.append(f"{path}: ignored, {size} bytes is over the {MAX_FILE_BYTES} byte limit")
            return None
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        warnings.append(f"{path}: ignored, cannot read it ({exc.__class__.__name__}: {exc})")
        return None
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as exc:                 # JSONDecodeError is a ValueError
        warnings.append(f"{path}: ignored, not valid JSON ({str(exc)[:120]})")
        return None
    if not isinstance(doc, dict):
        warnings.append(f"{path}: ignored, the top level must be a JSON object")
        return None
    for key in sorted(set(doc) - KNOWN_KEYS):
        warnings.append(f"{path}: unknown key {key!r} ignored (known: {', '.join(sorted(KNOWN_KEYS))})")
    return doc


def _clean(label: str, value: Any, warnings: List[str], src: str) -> Optional[str]:
    if not isinstance(value, str):
        warnings.append(f"{src}: {label} must be a string")
        return None
    v = value.strip()
    if not v or len(v) > MAX_TEXT or any(c in v for c in "\x00\r\n"):
        warnings.append(f"{src}: {label} is empty, too long or has control characters")
        return None
    return v


# ----------------------------------------------------------------------------- defaults
def _typed_default(opt: Opt, value: Any) -> Tuple[bool, Any, str]:
    """(ok, normalised value, why-not) for one option default."""
    if opt.kind == "bool":
        return (True, value, "") if isinstance(value, bool) else (False, None, "must be true or false")
    if opt.kind == "text":
        if not isinstance(value, str):
            return False, None, "must be a string"
        return True, value, ""
    if opt.kind == "choice":
        allowed = [c[0] for c in opt.choices]
        return (True, value, "") if value in allowed else (False, None, f"must be one of {allowed}")
    if opt.kind == "multi":
        allowed = {c[0] for c in opt.choices}
        if not isinstance(value, list) or not all(isinstance(x, str) and x in allowed for x in value):
            return False, None, f"must be a list drawn from {sorted(allowed)}"
        return True, tuple(value), ""
    return False, None, "unsupported option kind"


def _apply_defaults(actions: Tuple[Action, ...], defaults: Any, root: str, warnings: List[str],
                    src: str) -> Tuple[Action, ...]:
    if defaults is None:
        return actions
    if not isinstance(defaults, dict):
        warnings.append(f"{src}: 'defaults' must be an object of {{action id: {{option: value}}}}")
        return actions
    by_id = {a.id: i for i, a in enumerate(actions)}
    out = list(actions)
    for aid, opts in defaults.items():
        if aid not in by_id:
            warnings.append(f"{src}: defaults for unknown action {aid!r} ignored")
            continue
        if not isinstance(opts, dict):
            warnings.append(f"{src}: defaults.{aid} must be an object")
            continue
        original = out[by_id[aid]]
        new_opts = list(original.opts)
        for key, value in opts.items():
            idx = next((i for i, o in enumerate(new_opts) if o.key == key), None)
            if idx is None:
                warnings.append(f"{src}: {aid} has no option {key!r}; ignored")
                continue
            ok, norm, why = _typed_default(new_opts[idx], value)
            if not ok:
                warnings.append(f"{src}: defaults.{aid}.{key} {why}; ignored")
                continue
            new_opts[idx] = replace(new_opts[idx], default=norm)
        candidate = replace(original, opts=tuple(new_opts))
        try:                                    # the SAME code that builds the command vets the defaults
            build_argv(candidate, {}, root)
        except ActionError as exc:
            warnings.append(f"{src}: defaults for {aid} dropped, they do not build a valid command ({exc})")
            continue
        out[by_id[aid]] = candidate
    return tuple(out)


# ------------------------------------------------------------------------ custom actions
def _custom_action(raw: Any, shared: bool, taken: set, warnings: List[str], src: str) -> Optional[Action]:
    if not isinstance(raw, dict):
        warnings.append(f"{src}: each entry in 'actions' must be an object")
        return None
    for key in sorted(set(raw) - KNOWN_ACTION_KEYS):
        warnings.append(f"{src}: action key {key!r} ignored")
    aid = raw.get("id")
    if not isinstance(aid, str) or not ID_RE.match(aid):
        warnings.append(f"{src}: action id {aid!r} must match {ID_RE.pattern} (lowercase letters, digits, '-')")
        return None
    if aid in taken or aid == DASHBOARD:
        warnings.append(f"{src}: action id {aid!r} is already taken; ignored")
        return None
    title = _clean(f"action {aid!r} title", raw.get("title"), warnings, src)
    cmd = raw.get("command")
    if (title is None or not isinstance(cmd, list) or not cmd or len(cmd) > 200 or
            not all(isinstance(t, str) and t and len(t) <= MAX_TEXT and "\x00" not in t for t in cmd)):
        if title is not None:
            warnings.append(f"{src}: action {aid!r} needs 'command': a non-empty list of non-empty strings")
        return None
    section = raw.get("section", "Custom")
    section = _clean(f"action {aid!r} section", section, warnings, src) or "Custom"
    help_ = raw.get("help", "")
    help_ = help_.strip() if isinstance(help_, str) and len(help_) <= MAX_TEXT else ""
    timeout = raw.get("timeout")
    if timeout is not None and (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
                                or not 1 <= timeout <= 86400):
        warnings.append(f"{src}: action {aid!r} timeout must be 1..86400 seconds; ignored")
        timeout = None
    confirm = raw.get("confirm", True)
    if not isinstance(confirm, bool):
        warnings.append(f"{src}: action {aid!r} confirm must be true or false; using true")
        confirm = True
    tty = raw.get("tty", False)
    if not isinstance(tty, bool):
        warnings.append(f"{src}: action {aid!r} tty must be true or false; using false")
        tty = False
    return Action(
        id=aid, section=section, title=title, help=help_ or "Your own action (from settings).",
        base=tuple(cmd), opts=(), needs_tty=tty,
        always_confirm=True if shared else confirm,      # a shared (committed) file can never skip the question
        timeout=float(timeout) if timeout is not None else None)


# ------------------------------------------------------------------------------- build
def build(root: Any, user_path: Optional[Path] = None, builtin: Tuple[Action, ...] = ACTIONS) -> Catalogue:
    """The effective catalogue for `root`. Never raises."""
    root_s = str(root)
    warnings: List[str] = []
    sources: List[str] = []
    shared_path = Path(root_s) / "config" / "tui.json"
    layers = []                                            # (path, is_shared)
    try:
        upath = user_path if user_path is not None else user_config_path()
    except Exception as exc:                               # an odd environment must not stop the UI
        warnings.append(f"could not work out the user settings path ({exc})")
        upath = None
    layers.append((shared_path, True))
    if upath is not None and upath != shared_path:
        layers.append((upath, False))

    actions = tuple(builtin)
    start: Optional[str] = None
    theme: Optional[str] = None
    taken = {a.id for a in actions}
    for path, shared in layers:
        doc = _read(path, warnings)
        if doc is None:
            continue
        sources.append(str(path))
        src = str(path)
        actions = _apply_defaults(actions, doc.get("defaults"), root_s, warnings, src)
        raw_actions = doc.get("actions", [])
        if not isinstance(raw_actions, list):
            warnings.append(f"{src}: 'actions' must be a list")
            raw_actions = []
        if len(raw_actions) > MAX_CUSTOM_ACTIONS:
            warnings.append(f"{src}: only the first {MAX_CUSTOM_ACTIONS} custom actions are used")
            raw_actions = raw_actions[:MAX_CUSTOM_ACTIONS]
        extra = []
        for raw in raw_actions:
            a = _custom_action(raw, shared, taken, warnings, src)
            if a is not None:
                taken.add(a.id)
                extra.append(a)
        actions = actions + tuple(extra)
        if "start" in doc:
            start = _clean("'start'", doc["start"], warnings, src) or start
        if "theme" in doc:
            t = _clean("'theme'", doc["theme"], warnings, src)
            if t is not None and not THEME_RE.match(t):
                warnings.append(f"{src}: theme {t!r} is not a valid name; ignored")
                t = None
            theme = t or theme

    by_id = {a.id: a for a in actions}
    sections = tuple(dict.fromkeys(a.section for a in actions))
    if start is not None and start != DASHBOARD and start not in by_id:
        warnings.append(f"'start' names unknown action {start!r}; opening the dashboard instead")
        start = None
    return Catalogue(actions=actions, by_id=by_id, sections=sections, start=start or DASHBOARD,
                     theme=theme, warnings=warnings, sources=sources)

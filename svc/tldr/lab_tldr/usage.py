"""Counts-only usage log (never content): one JSON line per model call and per run, in $LAB_TLDR_HOME/usage.jsonl."""
import json
import os
import time

from . import config


def _path():
    return os.path.join(config.home(), "usage.jsonl")


def record(kind, **fields):
    try:
        os.makedirs(config.home(), mode=0o700, exist_ok=True)
        rec = dict(fields, kind=kind, ts=int(time.time()))
        with open(_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except OSError:
        pass                                    # accounting must never break a run


def read(days=7):
    out = []
    cutoff = time.time() - days * 86400
    try:
        with open(_path(), encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if r.get("ts", 0) >= cutoff:
                    out.append(r)
    except OSError:
        pass
    return out


def summary(days=7):
    """-> list of text lines for `lab-tldr stats` and the TUI."""
    recs = read(days)
    calls = {}
    runs = {"n": 0, "raw": 0, "out": 0, "llm0": 0, "cached": 0}
    for r in recs:
        if r["kind"] == "call":
            c = calls.setdefault(r.get("endpoint", "?"), {"n": 0, "ok": 0, "pt": 0, "ct": 0, "ms": 0})
            c["n"] += 1
            c["ok"] += 1 if r.get("ok") else 0
            c["pt"] += int(r.get("prompt_tokens") or 0)
            c["ct"] += int(r.get("completion_tokens") or 0)
            c["ms"] += int(r.get("ms") or 0)
        elif r["kind"] == "run":
            runs["n"] += 1
            runs["raw"] += int(r.get("raw_bytes") or 0)
            runs["out"] += int(r.get("out_bytes") or 0)
            runs["llm0"] += 1 if not r.get("llm_calls") else 0
            runs["cached"] += 1 if r.get("cached") else 0
    lines = ["usage, last %d days (counts only; no log content is ever stored)" % days, ""]
    if not runs["n"] and not calls:
        return lines + ["no runs yet"]
    saved = (1 - runs["out"] / float(runs["raw"])) * 100 if runs["raw"] else 0
    lines.append("runs %d  (no model call: %d, cached: %d)   raw %s -> out %s  (%.1f%% smaller)" % (
        runs["n"], runs["llm0"], runs["cached"], _h(runs["raw"]), _h(runs["out"]), saved))
    lines.append("")
    lines.append("%-12s %6s %6s %12s %12s %9s" % ("endpoint", "calls", "ok", "prompt tok", "output tok", "avg ms"))
    for name in sorted(calls):
        c = calls[name]
        lines.append("%-12s %6d %6d %12d %12d %9d" % (name, c["n"], c["ok"], c["pt"], c["ct"], c["ms"] // max(c["n"], 1)))
    return lines


def _h(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return "%d%s" % (n, u) if u == "B" else "%.1f%s" % (n, u)
        n /= 1024.0

#!/usr/bin/env python3
"""merge_claude_json.py — merge a portable ~/.claude.json subset into a live one.

Usage:
    merge_claude_json.py <portable.json> <live.json> [--dry-run]

Why merge instead of copy: a fresh machine's ~/.claude.json already holds its
own machineID, userID, onboarding state and project history.  Overwriting it
wholesale would break onboarding and leak the old machine's identity.  We only
contribute the parts that describe *configuration*: MCP servers and per-project
tool trust.

Merge policy:
  * mcpServers        — union; incoming servers win on name collision, but an
                        existing server with the same name is kept if identical.
  * projects.<path>   — union of allowedTools / enabled+disabledMcpjsonServers /
                        mcpServers; existing live values are never removed.
"""

from __future__ import annotations

import json
import sys

UNION_LIST_KEYS = ("allowedTools", "enabledMcpjsonServers", "disabledMcpjsonServers")


def _load(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise SystemExit(f"merge_claude_json: {path} is not valid JSON: {exc}")


def _union_list(a: list, b: list) -> list:
    seen, out = set(), []
    for item in list(a) + list(b):
        key = json.dumps(item, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def merge(portable: dict, live: dict) -> tuple[dict, list[str]]:
    changes: list[str] = []
    merged = dict(live)

    incoming_mcp = portable.get("mcpServers") or {}
    live_mcp = merged.setdefault("mcpServers", {})
    for name, spec in incoming_mcp.items():
        if name not in live_mcp:
            live_mcp[name] = spec
            changes.append(f"mcpServers: +{name}")
        elif live_mcp[name] != spec:
            live_mcp[name] = spec
            changes.append(f"mcpServers: ~{name} (updated)")

    live_projects = merged.setdefault("projects", {})
    for path, incoming in (portable.get("projects") or {}).items():
        current = live_projects.setdefault(path, {})
        for key, value in incoming.items():
            if key in UNION_LIST_KEYS and isinstance(value, list):
                before = len(current.get(key) or [])
                current[key] = _union_list(current.get(key) or [], value)
                if len(current[key]) != before:
                    changes.append(f"projects[{path}].{key}: {before} -> {len(current[key])}")
            elif key == "mcpServers" and isinstance(value, dict):
                slot = current.setdefault("mcpServers", {})
                for sname, sspec in value.items():
                    if sname not in slot:
                        slot[sname] = sspec
                        changes.append(f"projects[{path}].mcpServers: +{sname}")
            elif key not in current:
                current[key] = value
                changes.append(f"projects[{path}].{key}: added")

    if not changed_projects(live_projects):
        merged.pop("projects", None)

    return merged, changes


def changed_projects(projects: dict) -> bool:
    return any(bool(v) for v in projects.values())


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2

    portable_path, live_path = argv[1], argv[2]
    dry_run = "--dry-run" in argv

    portable = _load(portable_path)
    live = _load(live_path)

    merged, changes = merge(portable, live)

    if not changes:
        print("  claude.json: already up to date")
        return 0

    for change in changes:
        print(f"  claude.json: {change}")

    if dry_run:
        print(f"  claude.json: (dry-run, {len(changes)} change(s) not written)")
        return 0

    with open(live_path, "w", encoding="utf-8") as fh:
        json.dump(merged, fh, indent=2)
        fh.write("\n")
    print(f"  claude.json: merged {len(changes)} change(s) -> {live_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
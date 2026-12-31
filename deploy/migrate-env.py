#!/usr/bin/env python3
"""Bring an existing deploy/.env into the current .env.example's layout, keeping every value. Stdlib only.

  python3 migrate-env.py [--env .env] [--example .env.example] [--backup-dir secrets] [--dry-run]

- Every variable of .env.example appears in its order and section, with your value when your .env has one (else the
  example's default).
- The AI keys of before 2026-12-02 (LABXDR_AI_<NAME>_KEY, LABXDR_TRIAGE_KEY) move into LAB_AI_KEYS as NAME=KEY.
- Variables the stack no longer reads are dropped (listed below); anything else it does not know is kept, at the end.
- The old file is copied to <backup-dir>/env.backup-<time> (mode 600) first. Nothing secret is printed: only names.
"""
import argparse, os, re, sys, time

DROPPED = {  # name: why it is no longer read
    "LAB_PORT_CVE": "cve-intel publishes no port (the console is its UI)",
    "ADMIN_PASSWORD_HASH": "cve-intel's own login: its UI is not published",
    "LABXDR_TRIAGE_KEY": "moved into LAB_AI_KEYS",
}
AI_KEY = re.compile(r"^LABXDR_AI_([A-Z0-9_]+)_KEY$")
LINE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def read_env(path):
    vals, order = {}, []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            m = LINE.match(line.rstrip("\n"))
            if m:
                if m.group(1) not in vals:
                    order.append(m.group(1))
                vals[m.group(1)] = m.group(2)            # compose: the last line of a name wins
    return vals, order


def migrate(env_text_vals, order, example_lines):
    vals = dict(env_text_vals)
    notes = []
    # old per-provider AI keys -> LAB_AI_KEYS
    keys = []
    for name in list(order):
        m = AI_KEY.match(name)
        if m:
            if vals.get(name):
                keys.append(f"{m.group(1).lower()}={vals[name]}")
            vals.pop(name)
            notes.append(f"{name} -> LAB_AI_KEYS" if env_text_vals.get(name) else f"{name} (empty) removed")
    if vals.get("LABXDR_TRIAGE_KEY"):
        keys.append(f"gateway={vals['LABXDR_TRIAGE_KEY']}")
    if keys:
        have = vals.get("LAB_AI_KEYS", "")
        names = {k.split("=", 1)[0] for k in have.split(",") if "=" in k}
        vals["LAB_AI_KEYS"] = ",".join([have] * bool(have) + [k for k in keys if k.split("=", 1)[0] not in names])
    out, seen = [], set()
    for line in example_lines:
        m = LINE.match(line)
        if not m:
            out.append(line)
            continue
        name = m.group(1)
        seen.add(name)
        out.append(f"{name}={vals[name] if name in vals else m.group(2)}")
    dropped = [n for n in order if n in DROPPED and n in vals]
    extra = [n for n in order if n not in seen and n in vals and n not in DROPPED]
    if extra:
        out += ["", "# ── Kept from your previous .env (not in .env.example) ──────────────────────────────────────────────────"]
        out += [f"{n}={vals[n]}" for n in extra]
    notes += [f"{n} dropped: {DROPPED[n]}" for n in dropped]
    added = [LINE.match(l).group(1) for l in example_lines if LINE.match(l) and LINE.match(l).group(1) not in env_text_vals]
    return "\n".join(out).rstrip("\n") + "\n", notes, added, extra


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--env", default=".env")
    ap.add_argument("--example", default=".env.example")
    ap.add_argument("--backup-dir", default="secrets")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    vals, order = read_env(a.env)
    with open(a.example, encoding="utf-8") as fh:
        example = fh.read().splitlines()
    text, notes, added, extra = migrate(vals, order, example)
    for n in notes:
        print("  " + n)
    if added:
        print("  new (the example's default): " + ", ".join(added))
    if extra:
        print("  kept at the end (not in .env.example): " + ", ".join(extra))
    if a.dry_run:
        print("dry run: nothing written")
        return 0
    os.makedirs(a.backup_dir, mode=0o700, exist_ok=True)
    bak = os.path.join(a.backup_dir, "env.backup-" + time.strftime("%Y%m%d-%H%M%S"))
    with open(a.env, "rb") as src:
        data = src.read()
    fd = os.open(bak, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    mode = os.stat(a.env).st_mode & 0o777
    tmp = a.env + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(tmp, mode & 0o600 or 0o600)
    os.replace(tmp, a.env)
    print(f"migrated {a.env} (old copy: {bak})")
    return 0


if __name__ == "__main__":
    sys.exit(main())

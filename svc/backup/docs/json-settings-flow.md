# JSON Settings Flow — how `.claude.json` is managed during capture and restore

## Capture (`capture.sh`)

| What | How | Why |
|---|---|---|
| **Redacted copy** | `core | .claude.json | claude/claude.json | filter` | Runs through `lib/redact.py --json-claude` which strips per-host identifiers (machineID, session IDs) and keeps the settings structure. Lands at `home/claude/claude.json`. |
| **Secret copy** | `secret | .claude.json | claude/claude.json | plain` | Full unredacted version goes to `secrets/claude/claude.json` when `--with-secrets` is used. |

The `filter` treatment produces a portable subset: it keeps the settings that matter for reproduction (model configs, plugin lists, skill bindings) but drops volatile per-host data (machineID, session state).

## Restore (`restore.sh`)

`.claude.json` is the **one file that gets merged in place**, not written as a sidecar:

| Reason | Detail |
|---|---|
| Must be a single JSON object | A sidecar (`.restore-new`) would be useless — `.claude.json` is one object, not a directory of files |
| Fresh machine has its own machineID | A raw replace would overwrite the target's machineID and onboarding state |
| Settings structure is what matters | The portable subset (captured above) contains the config; the target's machineID stays |

**Merge process:**
1. Pre-restore backup: `cp .claude.json .claude.json.restore-bak-<stamp>`
2. Run `python3 lib/merge_claude_json.py <snapshot>/claude/claude.json <target>/.claude.json`
3. The merge script:
   - Keeps the target's `machineID`, `onboarding`, and session state
   - Overwrites setting values from the snapshot (model configs, plugins, skills)
   - Merges nested objects (plugins, skills, commands) rather than replacing them
4. Post-restore: review `.claude.json.restore-bak-<stamp>` to see what changed

## Key files

| File | Role |
|---|---|
| `lib/merge_claude_json.py` | The merge logic — deep-merge with preserve rules |
| `home/claude/claude.json` | Portably captured version (filter treatment) |
| `secrets/claude/claude.json` | Full unredacted version (plain) |
| `restore.sh` — line 470-490 | The restore-side merge code |

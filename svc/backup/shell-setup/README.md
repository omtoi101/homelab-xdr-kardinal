# bashrc + Claude Code endpoint switcher

Files: `bashrc` (-> `~/.bashrc`), `config/claude-endpoints.sh` (-> `~/.config/shell/claude-endpoints.sh`, user-editable),
`config/claude-profiles.example.conf` (-> `~/.config/shell/claude-profiles.conf`, only if absent), `install.sh`, `tests/run_tests.sh`.
Claude is reached by API key only (direct key or gateway token), never subscription OAuth.

## Install / uninstall
```
./install.sh [--dry-run] [DIR]      # DIR defaults to $HOME
./install.sh --uninstall [--dry-run] [DIR]
```
Idempotent: unchanged files are left alone, a changed file is saved first as `<file>.bak.<timestamp>`. `.bashrc` is replaced up to the
`END MANAGED` line only; anything you wrote below it is kept. Created if absent and never overwritten: `~/.bashrc.local` (stub),
`~/.config/shell/claude-profiles.conf` (all commented), `~/.config/secrets/anthropic.env` (template, 600). Dirs `~/.config/shell` and
`~/.config/secrets` are 700. `--uninstall` restores the latest `.bashrc.bak.*` (current file is saved first; with no backup it removes
only a `.bashrc` it installed), removes `claude-endpoints.sh` (saved first if you edited it), and keeps secrets, `.bashrc.local` and profiles.
The latest backup is the previous install's file after repeated installs; the oldest `.bashrc.bak.*` is your original.

## Backup / reinstall behaviour 
- Managed/unmanaged boundary: the top of `bashrc` says it is overwritten by install or restore. Put per-machine things in
  `~/.bashrc.local` or `~/.config/shell/*.sh` (sourced in name order, `00-overrides.sh` first; non-`.sh` files such as `*.bak` are ignored).
- Source order: `~/.config/secrets/*.env`, `~/.config/shell/*.sh` (includes `claude-endpoints.sh`), `~/.bashrc.local`. A broken or failing file does not stop the rest. `BASHRC_SAFE=1 bash` skips all of them.
- Portable: only `$HOME`/`$USER`; no host names. Everything optional (fnm, nvim, nano, notify-send, apt, /var/www, secrets, drop-ins) may be absent.
- Safe to source twice: `PATH` via `path_prepend`, one `__bashrc_prompt` hook in `PROMPT_COMMAND` (scalar or array, existing hooks kept), fnm evaluated once per shell.
- No secrets in `bashrc` or the endpoint file; the backup project's redactor leaves both byte-identical (tested), so a `redact` capture cannot corrupt them
  (variable names such as `${ANTHROPIC_API_KEY-}` are written without `:-` for that reason). Keys stay in `~/.config/secrets/*.env`.
- Backup coverage (`config/items.conf`): `~/.bashrc`, `~/.bashrc.local`, `~/.config/shell/` are captured (redact); `~/.config/secrets/` only with `--with-secrets`, and are restored only with `--include-optional` (dir 0700, files 0600). Restore onto a new user remaps the home path.

## Endpoint switcher
Profiles: `local` (llama.cpp direct), `hybrid` (OmniRoute gateway + Claude tiers), `direct` (Anthropic API key), plus extras. Edit the defaults at the top of
`claude-endpoints.sh` or override them from the environment/`00-overrides.sh` (`CLAUDE_ENDPOINT`, `LOCAL_LLAMA_URL`, `LOCAL_MODEL`, `OMNIROUTE_URL`,
`OMNIROUTE_DEFAULT_TIER` / `_OPUS_TIER` / `_SONNET_TIER` / `_HAIKU_TIER`, `DIRECT_MODEL`). Keys, in `~/.config/secrets/anthropic.env` (600): `LOCAL_LLAMA_KEY`,
`OMNIROUTE_KEY`, `OMNIROUTE_ESCALATE_KEY`, `ANTHROPIC_API_KEY`.

| Command | Effect |
|---|---|
| `claude-endpoint [status]` | profile, endpoint, model, masked vars; warns if a secrets file is not mode 600 |
| `claude-endpoint local\|hybrid\|direct\|<extra> [escalate] [--model M]` | switch this shell; `--model` sets the main model (all slots for `local`) |
| `claude-endpoint list` | profiles, endpoint, model, key variable name and set/MISSING (never the value) |
| `claude-endpoint ping [profile\|all]` | `GET <base>/v1/models`, 2 s connect / 5 s total; key sent via curl stdin config, never printed; rc 1 on failure |
| `claude-endpoint print <p> [...]` | masked dry run, changes nothing |
| `claude-endpoint edit [profiles]` / `reload` | open the switcher (or profiles file) in `$VISUAL`/`$EDITOR`, then re-read it |
| `claude-with <profile> [escalate] [--model M] [-- claude args]` | run claude once on a profile in a subshell; live shell untouched |
| `claude-local` `claude-hybrid` `claude-direct` `claude-<extra>` `[args]` | switch this shell, then run claude |
| `claude [args]` | run claude on the current profile (now keeps escalation and `--model`; before, `escalate` was lost) |
| `ce`, `ces`, `cel`, `cep` | aliases: `claude-endpoint`, `status`, `list`, `ping` (only if the name is free) |

Tab completion covers commands, profile names (incl. extras), `escalate`, `--model` tiers, for `claude-endpoint` and `claude-with`.
Note `claude-with p --model X` consumes `--model`; to pass claude's own flag put it after `--`.

Extra profiles, no code change: add a line to `~/.config/shell/claude-profiles.conf` (`claude-endpoint edit profiles`) or append to the
`CLAUDE_EXTRA_PROFILES` array:
`name | base_url | KEY_ENV_VAR_NAME | model | opus | sonnet | haiku | auth(token|apikey)`. The key field names an env var; the key itself never goes in the file.
Names are validated (lowercase, not a built-in command); bad lines are skipped with a warning; a `claude-<name>` shortcut is created.

Rules kept: no secrets in the file; every switch unsets all managed vars first (now also `CLAUDE_CODE_OAUTH_TOKEN`); `ANTHROPIC_API_KEY=""` for gateway/local
profiles; output masks keys; `t5-apex` refused for any slot unless `OMNIROUTE_ALLOW_APEX=1`.

Behaviour changes to know about:
- A refused switch (apex, unknown profile) now changes nothing; before, vars were unset first and then the refusal came.
- Launching (`claude`, `claude-*`, `claude-with`) is refused with rc 3 when the profile has no key/token, because claude would otherwise fall back to an OAuth login
  (override: `CLAUDE_ENDPOINT_ALLOW_NOAUTH=1`).
- `local` sends the placeholder token `local` when `LOCAL_LLAMA_KEY` is unset (llama.cpp without `--api-key` ignores it). The old `llama_api_key` fallback is gone.
- Extra profile that names `ANTHROPIC_API_KEY` uses the remembered real key, even while a gateway profile has blanked the live variable.
- Re-sourcing keeps the live profile; edited defaults take effect on `reload`, values set in the environment/overrides are kept. The default profile itself
  (`CLAUDE_ENDPOINT`) is not re-read on reload; switch explicitly.
- `CLAUDE_BIN` (default `claude`) selects the binary that is launched; the tests use it for a stub.

## Tests
`bash tests/run_tests.sh` (throwaway HOMEs via mktemp, stub instead of claude, sentinel keys, a local python HTTP server for `ping`).
Covers: `bash -n`; startup silent, with no secrets, with no `~/.config`, with no endpoint file; leak check (0 sentinel occurrences across status/print/list/help/ping/switch/launch
output, and the keys do reach the server in headers); switching hybrid -> local -> direct -> hybrid (exact exported var sets, OAuth var cleared); apex refusal and `ALLOW_APEX`;
`--model`; `claude-with` leaves the shell untouched; launch refusal without keys; extras (valid, invalid, injection attempt); `edit`/`reload`; completion; sourcing 3 more times changes
nothing (PATH, `PROMPT_COMMAND` scalar/array, aliases, functions, fnm once); exit code in prompt; drop-in order, broken drop-in, `BASHRC_SAFE`; install `--dry-run`, idempotence, backup,
tail preservation, `--uninstall`; no hardcoded user/host, no literal key assignments, the backup project's `lib/redact.py` leaves `bashrc` and the endpoint file unchanged.
- `set -x` in a shell prints expanded variable values (including keys); don't trace while switching.

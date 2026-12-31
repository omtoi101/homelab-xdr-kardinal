# lab-tldr

Token-bloat reduction for logs. Big output goes in, a few hundred bytes of **essential facts** come out, and the lab's small local llama servers
(any `llama-server`, or several) do the reading, so Claude and the other managers never see a raw log.
Python 3.8+, standard library only. Nothing is installed, nothing leaves your LAN, and no log content is stored.

```bash
lab-tldr build.log                         # reduce a file
some-command 2>&1 | lab-tldr               # reduce stdin
lab-tldr wrap -- make test                 # run a command, reduce its output, keep its exit code
lab-tldr                                   # in a terminal with no arguments: opens the TUI
lab-tldr run lab-audit-reports/lab-audit-gpu1.md --dry-run     # show the plan, send nothing
```

## How it keeps usage minimal

Every stage is cheaper than the next; most logs stop at stage 3 without a single model call.

| # | Stage | Model call? |
|---|---|---|
| 1 | Redact secrets (tokens, keys, `password=`, webhooks, URL creds, private keys, hashes, blobs), strip ANSI and progress-bar redraws, collapse repeated lines | no |
| 2 | Keep only essential lines: the first occurrence of each distinct failure (+ its last occurrence, a repeat count and neighbouring line), one example per warning kind, the first 3 and last 6 lines | no |
| 3 | Essential text ≤ `llm_threshold` (800 tokens): print it | **0 calls** |
| 4 | Cap what may leave at `max_in` (6000 tokens, most essential lines win; the prompt says how many were held back) | no |
| 5 | **One call** on the *smallest* enabled endpoint whose context budget fits it (gpu1 first, so pve stays quiet) | 1 |
| 6 | Too big for any single prompt (you raised `max_in`, or a server has a small live context): map in chunks on the smallest endpoint that stays within `max_chunks`, then one reduce | ≤ `max_chunks` + 1 |
| 7 | An endpoint is down / wants a key / overflows: next candidate. None left: deterministic output. It never fails your pipeline | |

Finished digests are cached (same log + settings = zero calls). `lab-tldr stats` shows calls, tokens and bytes saved; the log holds counts only.

### Respecting the context windows

No endpoint ships with the tool; without one it prints the deterministic digest. Add yours once:

```bash
lab-tldr add gpu1 --url http://192.168.1.20:8080 --ctx 14000 --on      # a small card, 16K --ctx-size: leave headroom
lab-tldr add pve  --url http://192.168.1.30:8080 --ctx 64000 --on      # a larger context, used when the first cannot fit it
```

| Example endpoint | Configured ctx | Per-prompt budget* |
|---|---|---|
| gpu1 (4 GB card) | 14 000 | 6 510 tokens |
| pve (6 GB card, long context) | 64 000 | 31 510 tokens |
| desktop (not always on: left off) | 32 000 | 15 510 tokens |

\* `ctx × use_pct (0.5) − reply tokens − 220 prompt overhead`. A prompt uses at most half the window; the rest is headroom for the reply and for
tokenizer error. Token counts are estimated pessimistically (3 chars per token). Before every call the tool refuses to send anything that would not
fit, probes `/props` for the server's **live** `n_ctx` (the smaller of live and configured wins), and if a server still answers "exceeds context"
it retries once with a quarter of the body, then moves to the next endpoint. The tests run mock servers with hard limits and assert no prompt ever crosses them.

### Which endpoint is used

Enabled endpoints, **smallest context budget first** (list order breaks ties). `roles` decide what each may do: `map` (read a chunk) and/or `reduce` (write the final tl;dr).
With these three, gpu1 writes nearly every digest; pve only helps when gpu1 is down or you ask for more (`--max-in 30000`). Turn `desktop` on and it joins the same ranking
(it only gets work nothing smaller can take). `--use NAME` forces specific endpoints, even disabled ones, for one run.

## The TUI

`lab-tldr` (no arguments, in a terminal) or `lab-tldr tui`. Needs `curses` (part of Python on Linux/macOS; on Windows `py -m pip install windows-curses`,
or use `lab-tldr endpoints|enable|disable|set|probe`: without curses, no arguments shows the endpoint table instead of failing). Every change is saved immediately.

```
 lab-tldr  endpoints   [? help] [space toggle] [d desktop] [R run] [q quit]
  on  name      url                            ctx     roles      key          live
 [x] gpu1     http://192.168.1.20:8080      14000   map+reduce key unset    up n_ctx=16384
 [x] pve       http://192.168.1.30:8080        64000   map+reduce key ok       up n_ctx=80128
 [ ] desktop   http://192.168.1.40:8080      32000   map+reduce key unset
 settings: use_pct=0.5  words=120  llm_threshold=800  max_in=6000  max_chunks=6  timeout=120
 ```
`[x]` = enabled, `[ ]` = off (dimmed). `d` is a shortcut for an endpoint called `desktop`, for a machine that is not always on.

### Hotkeys

| Key | Action |
|---|---|
| `j` / `↓`, `k` / `↑` | move selection |
| `g` / `Home`, `G` / `End` | first / last endpoint |
| `Space`, `Enter`, `t` | enable / disable the selected endpoint |
| **`d`** | **toggle `desktop`** (selects it first) |
| `u` | edit URL (a trailing `/v1` is stripped) |
| `c` | edit context size in tokens (1 000-2 000 000, a bit below the server's `--ctx-size`) |
| `n` | edit the **name** of the env var that holds the API key (blank = no key; the key itself goes in `.env`) |
| `o` | edit model name (blank = whatever the server loaded) |
| `m` | cycle roles: map+reduce → map → reduce |
| `[` / `]` | move the selected endpoint up / down the list |
| `a` | add an endpoint: `NAME URL CTX` (added **off**) |
| `x` | remove the selected endpoint (`y` confirms, anything else cancels) |
| `S` | change a setting: type `key=value`, e.g. `words=80` |
| `p` / `P` | probe selected / probe all enabled: reachability, key accepted, live `n_ctx` |
| `R` | run on a log file and show the tl;dr; prefix the path with `?` for a dry-run plan |
| `L` | usage stats (last 7 days) |
| `E` | which `.env` files were loaded and which key variables are set (values never shown) |
| `?` / `h` | help |
| `q` / `Esc` | quit (or leave a viewer / cancel a prompt) |

**Prompts** (after `u c n o a S R`): type, `Enter` accepts, `Esc` cancels, `Backspace` edits, `Ctrl-U` clears the line. Bad values are rejected with a reason and nothing is saved.
**Viewers** (help, stats, env, results): `j`/`k`/`↑`/`↓` scroll, `PgUp`/`PgDn`/`Space` page, `g`/`G` top/bottom, `q`/`Esc`/`Enter` back.

## Command line

```
lab-tldr [--config FILE] COMMAND ...
```
| Command | What it does |
|---|---|
| `run [FILE\|-]` | reduce a file or stdin (`lab-tldr FILE` is shorthand) |
| `wrap -- CMD ARGS...` | run a command, reduce stdout+stderr, print `[exit code N]`, exit with the command's code |
| `endpoints [--probe] [--all]` | list endpoints (`--probe` checks the enabled ones, `--all` every one) |
| `enable NAME` / `disable NAME` | e.g. `lab-tldr enable desktop` |
| `set NAME [--url U] [--ctx N] [--roles map,reduce] [--key-env VAR] [--model M] [--setting K=V ...]` | edit an endpoint and/or settings |
| `add NAME --url U --ctx N [--roles ..] [--key-env VAR] [--on]` | add an endpoint (off unless `--on`) |
| `remove NAME` | remove one |
| `probe [NAME]` | reachability, auth, live `n_ctx` (exit 1 if a named endpoint is down) |
| `config` | config path, env files found, settings, endpoints (never keys) |
| `stats [--days N]` | usage counts |
| `tui` | the interactive editor |

Options for `run` and `wrap`:

| Option | Meaning |
|---|---|
| `--words N` | max words in the tl;dr (default 120) |
| `--use NAME[,NAME]` | force these endpoints for this run, even if disabled (`--use desktop`) |
| `--no-llm` | deterministic output only, never call a model |
| `--fresh` | ignore the cache |
| `--dry-run` | print the plan (endpoints, budgets, single vs map/reduce); send nothing |
| `--max-in N` | most tokens of log content sent to a model (default 6000) |
| `--use-pct F` | fraction of a window one prompt may use (0.1-0.9, default 0.5) |
| `--max-chunks N` | most map calls (default 6) |
| `--json` | machine-readable result (`text`, `llm_calls`, `mode`, byte counts, calls) |
| `-v` | log the plan and fallbacks to stderr |

Output ends with a footer, e.g. `[tldr raw=1.0MB out=797B llm=0 mode=det]`. `mode` is `det` (no model), `single:gpu1`, `map:gpu1(3)>reduce:gpu1`, `cache` or `dry`.
Exit code is 0 even when every endpoint is down (you get the deterministic digest and a note); it is 2 for usage errors.

## Settings

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `use_pct` | 0.5 | 0.1-0.9 | share of an endpoint's context one prompt may use |
| `words` | 120 | 20-400 | words in the final tl;dr |
| `llm_threshold` | 800 | 100-20000 | essential tokens at or below this are printed as is: zero calls |
| `max_in` | 6000 | 500-200000 | most log tokens that may ever be sent to a model per run |
| `max_chunks` | 6 | 1-20 | most map calls per run |
| `timeout` | 120 | 5-1800 | seconds per call |

## API keys and files

Keys live only in the environment. Copy `.env.example` to `.env` (git-ignored) and set `LAB_TLDR_KEY_GPU1`, `LAB_TLDR_KEY_PVE`, `LAB_TLDR_KEY_DESKTOP` to the value you gave each
`llama-server --api-key`. An endpoint stores just the variable *name* (`key_env`); a value that is not a valid variable name is refused so a pasted key cannot end up in `config.json`.
Real environment variables beat the files. Search order: `$LAB_TLDR_ENV`, `./.env`, `~/.config/lab-tldr/.env`, next to the tool. `LAB_TLDR_URL_<NAME>` overrides a URL for one shell.
`lab-tldr config` and the TUI `E` view show which variables are set, never their values. A 401/403 shows as `auth` in probes and that endpoint is skipped.

| File | Contents |
|---|---|
| `~/.config/lab-tldr/config.json` (`$LAB_TLDR_HOME`) | endpoints + settings, mode 0600, no secrets |
| `…/usage.jsonl` | one line per call and run: counts, tokens, ms. Never log content |
| `…/cache/` | finished digests, at most 200 and 7 days |

## Capabilities and limits

- **Does:** redact, de-duplicate, rank, summarise; respect per-endpoint context; fall back across endpoints; run unattended (cron, CI, hooks); work with any OpenAI-compatible `llama-server`.
- **Redaction is pattern based.** It catches tokens, `key=value` secrets, bearer headers, webhooks, URL credentials, private keys, long hex/base64. A bare password with no name next to it cannot be recognised. Reports from `lab-audit` are already redacted at the source.
- **A tl;dr is lossy by design.** It gives line refs (`L<n>`); read those lines with `sed -n 'Np' FILE` rather than asking for more. Raise `--max-in` only when you need depth.
- Local 4B-7B models can miss subtle causes; for hard problems escalate with `labtools ask` (svc/gateway) using this digest as the brief.
- Not a streaming tool: it reads the whole input into memory (a few hundred MB is fine). For multi-GB logs, pre-filter with `tail -n 200000` or `grep` first.

## Using it with the rest of the lab

```bash
svc/xdr/audit/lab-audit-fleet.sh hosts.txt --brief && for f in lab-audit-reports/*.md; do lab-tldr "$f"; done
lab-tldr wrap -- docker compose logs --since 1h omniroute     # a brief for a manager instead of the raw log
```
It talks to the llama servers directly (not through OmniRoute), so it still works when the gateway is down; `svc/gateway/labtools.py digest` is the gateway-routed
equivalent. It imports nothing from other services.

## Tests

```bash
bash svc/tldr/tests/run_tests.sh        # 50 checks: mock llama servers with hard context limits, CLI, TUI model, and the real curses UI on a pty
```

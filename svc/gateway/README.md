# OmniRoute: the lab's single LLM endpoint

Claude Code, Open WebUI, Hermes, labxdr, cardinal, the console's assistant and anything added later point at **one URL**: the lab stack's
OmniRoute, `http://192.168.1.10:20128` in the examples (compose profile `gateway`, container `lab-omniroute-1`; its dashboard is
on the same port). Behind it:
difficulty tiers (your local servers, then Claude), the use-case combos, per-client keys with a spending fence, and a
capped path to Claude. Policy is in [`ROUTING.md`](ROUTING.md); the free providers in [`FREE-PROVIDERS.md`](FREE-PROVIDERS.md).

```
clients --> OmniRoute :20128 (keys, tiers, combos, failover)
   t0-fast / t1-long / t2-brain / lab-local  --> your llama-servers (--api-key)
   coding-*, reasoning, search-web, ...       --> local models first, then the free providers (omniroute-layout.json)
   t3-haiku / t3-sonnet (effort medium)       --> Anthropic API (API key only; no Opus/Fable tier: ROUTING.md)
```

| File | What it is |
|---|---|
| `lab-omniroute.py` | sets the stack's OmniRoute up (password, providers, tier combos, Claude ceiling, client keys, key fence); `--export` writes the live combos to the layout file |
| `omniroute-layout.json` | the use-case combos. Edit them in OmniRoute, then `--export` writes your version to `omniroute-layout.local.json` (gitignored), which is used instead |
| `labtools.py` | `clip` / `slice` / `digest` for logs, `ask` for Claude escalation, `packet` for review briefs |
| `ROUTING.md` | agent brief (~550 tokens) plus human reference |

## Your servers

`./install.sh --with ai --llm URL` does this page's set-up for one server. The rest is for several, or for changing them later.
It leaves the use-case combos out; run `lab-omniroute.py` without `--layout none` to add them.

Set them in `deploy/.env`, the largest model first (any OpenAI-compatible server works; none is built in):

```ini
LAB_LLAMA_SERVERS=desktop=http://192.168.1.40:8080/v1,pve=http://192.168.1.30:8080/v1,gpu1=http://192.168.1.20:8080/v1
LAB_AI_KEYS=gpu1=its-api-key,pve=its-api-key
```

A server other than llama.cpp needs the model named: `desktop=http://192.168.1.40:11434/v1|qwen3:14b`.

`t2-brain` is then desktop, pve; `t1-long` pve, gpu1; `t0-fast` gpu1, pve. `LAB_TIER_FAST`, `LAB_TIER_LONG` and
`LAB_TIER_BRAIN` (server names) override a tier. One server serves all three. With none, only Claude and the hosted
providers you connected are used.

## Lab stack: one command

In the lab's compose stack (`deploy/`, profile `gateway`), the whole first run is scripted, idempotent and stdlib only:

```bash
cd deploy && LAB_BIND=127.0.0.1 docker compose --profile gateway up -d redis omniroute   # loopback until the password is set
cd .. && [ -s deploy/secrets/omniroute_password ] || (umask 077; python3 -c 'import secrets;print(secrets.token_urlsafe(24))' > deploy/secrets/omniroute_password)
OMNIROUTE_BOOTSTRAP_TOKEN=$(docker logs lab-omniroute-1 2>&1 | grep 'ONE-TIME bootstrap token' | tail -1 | awk '{print $NF}') \
  python3 svc/gateway/lab-omniroute.py --key-out deploy/.env
cd deploy && docker compose up -d omniroute labxdr                                         # LAN bind; labxdr reads its key
```

OmniRoute prints that token only after a first attempt without it: if the first run says it wants one, run the command again.

It reads `deploy/.env` and does the following:
- sets the dashboard password from the file (the bootstrap token is needed only on the first run);
- adds every OpenAI-compatible endpoint of `LAB_AI_ENDPOINTS` (all but OmniRoute itself), or else of `LAB_LLAMA_SERVERS`, as a provider, with its key
  from `LAB_AI_KEYS`;
- adds Claude when `ANTHROPIC_API_KEY` is set;
- creates the combos `t0-fast`, `t1-long`, `t2-brain`, `lab-local` (every
  local endpoint in order) and, with Claude, `t3-haiku` / `t3-sonnet` (capped at effort medium);
- issues the client key `labxdr`, which it writes into `LAB_AI_KEYS` as `omniroute=...`.

Run it again after adding a key: it adds what is missing and sets the keys again. The dashboard (same password) is where
you edit any of it later. The local tiers go straight to the llama-servers: OmniRoute's own failover moves to the next model
when one is down or refuses its key.

## Keys and the fence

`lab-omniroute.py --key-policy` (try `--dry-run` first) gives every client key the lab's fence: an allow-list of models
(local, the free web providers, Claude haiku/sonnet at effort <= medium; the keys that carry lab data never a free web
provider), no `auto/*`, and a daily/weekly USD cap. Re-run it after adding a model if a capped key answers "no
configured price". Create one key per client in the dashboard.

**Claude auth.** Use an Anthropic **API key** for the Claude tiers. Never connect a Claude subscription (OmniRoute's
`cc/` OAuth provider): Anthropic's terms bar subscription OAuth in third-party tools. Claude Code pointed at this
gateway bills the API key.

## Point the clients

**Claude Code** (`~/.claude/settings.json` on the desktop; no `/v1` on the base URL; restart `claude` after editing):
```json
{
  "env": {
    "ANTHROPIC_BASE_URL": "http://192.168.1.10:20128",
    "ANTHROPIC_AUTH_TOKEN": "<key: claude-code-desktop>",
    "ANTHROPIC_MODEL": "t2-brain",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL": "t0-fast",
    "ANTHROPIC_DEFAULT_SONNET_MODEL": "t3-sonnet",
    "ANTHROPIC_DEFAULT_OPUS_MODEL": "t3-sonnet",
    "CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY": "1"
  }
}
```
The default model is the local manager, so nothing reaches Claude unless you pick `/model` sonnet on purpose (opus maps to t3-sonnet: there is no Opus tier).

**Open WebUI**: Admin Settings → Connections → OpenAI API → `http://192.168.1.10:20128/v1`, key `openwebui`.
Optionally set OmniRoute's `modelVisibilityAllowlist` to the seven tier names so the model list stays clean.

**Hermes** (`~/.hermes/config.yaml`; secrets in `~/.hermes/.env`):
```yaml
model:
  default: t2-brain
  provider: custom
  base_url: http://192.168.1.10:20128/v1
  api_key: ${OMNIROUTE_HERMES_KEY}
  context_length: 65536          # match your largest server's -c
delegation:
  model: t0-fast
  provider: custom
  base_url: http://192.168.1.10:20128/v1
  api_key: ${OMNIROUTE_HERMES_KEY}
  max_iterations: 25
```
Hermes documents 64K as its minimum context: test delegation to smaller servers.
Put the **Agent brief** from `ROUTING.md` in Hermes's system prompt/SOUL.md and in the Claude Code project `CLAUDE.md`.

**Anything new**: base URL `…:20128/v1` (OpenAI format) or `…:20128` (Anthropic format), a new key, default `t0-t2`.

## labtools (every host where agents run commands)

```bash
sudo install -m 0755 labtools.py /usr/local/bin/labtools
export OMNIROUTE_URL=http://192.168.1.10:20128 OMNIROUTE_KEY=<workers key>
# only where escalation is allowed:  export OMNIROUTE_ESCALATE_KEY=<escalate key>
labtools clip run -- docker compose logs --no-color omniroute
```

## Verify

1. `/v1/models` (with a key) lists the tiers and combos; `lab-omniroute.py --dry-run` reports everything present.
2. Turn the first `t2-brain` server off: the tier should answer from the next one instead of hanging.
3. Run a long command through `labtools clip run --` and confirm the agent only sees ~1 KB plus a `log:<id>`.
4. Watch the OmniRoute log during a Hermes delegation: workers on `t0-fast`, nothing on `t3-*` unless you escalated.

Never restart `lab-omniroute-1` to apply a combo change: combos are edited live (dashboard or hermes-omni).

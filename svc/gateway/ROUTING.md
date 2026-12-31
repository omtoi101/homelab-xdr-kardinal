# Lab routing

> The servers, model names and speeds below are the example lab's ([docs/ARCHITECTURE.md](../../docs/ARCHITECTURE.md#the-example-lab)): three
> consumer GPUs. The tiers are built from your own `LAB_LLAMA_SERVERS`; the policy is what carries over.

One gateway endpoint (OmniRoute, `http://192.168.1.10:20128`). Clients pick a **tier** by setting `model`.
The first section is the only part agents need in context (~550 tokens). The rest is reference for humans.

---

## Agent brief (load this)

```
LAB ROUTING. One endpoint; choose `model` by difficulty. Start at the lowest tier that can finish.

t0-fast   gpu1 4B, no thinking, 14K ctx, ~22 t/s   edits, commands, grep/format/classify, single-file work
t1-long   pve 4B, 28K ctx, ~18 t/s, runs hot         long-context reading, doc/log digests. One job at a time.
t2-brain  desktop 35B-A3B                            manager: plans, workflows, actions, multi-file work, hard questions
t3-haiku  Claude Haiku (paid)                        checks: audit summary review, verify a t2 answer, classify
t3-sonnet Claude Sonnet, effort medium (paid)        t2 stuck twice on the same hard question; big audit synthesis
There is no Opus/Fable tier: Sonnet at medium effort is the ceiling. Claude costs money: use it sparingly, or ask
the lab MCP's `escalate` tool, which lets brain grade the difficulty and picks haiku or sonnet for you.

Use-case combos (same endpoint), local first, then free cloud, Sonnet last where listed:
coding-max (hardest coding: brain, Gemini Pro, Nemotron Ultra, Codestral, ... Sonnet), coding-heavy (no Claude),
coding-fast (gpu1, Codestral, Gemini Flash), coding-swarm (round-robin over 8 free models: parallel agents),
reasoning (brain, Gemini Pro, Nemotron ... Sonnet), long-context (Gemini 1M ... Haiku), chat-free, fallback-all,
log-parse and agent-brain (local), ddg-chat / search-web (DuckDuckGo).
Free cloud (gemini, mistral, nvidia, openrouter, ddgw) = outside the lab: no lab data, logs or secrets there;
for lab data use t0-t3 or lab-local.

Escalate one tier when: same sub-problem failed twice here; a worker reports conf=low; input exceeds the
tier's context; 6+ tool rounds with no new evidence. Never escalate because something is slow.
Claude is called via `labtools ask <tier> --why stuck|review|human` or the MCP `escalate` tool only. Brief <= 3k
tokens: question, 3 bullets of context, what was tried, <= 40 lines of evidence, the answer format wanted.
Review (t3-sonnet): only after every local check passes AND the change is big (~150+ changed lines, or touches
auth/infra/data/destructive ops). Build the brief with `labtools packet BASE..HEAD`. Ask for blocking issues only.
After Claude answers: reduce the answer to <= 200 tokens and hand the work back down to t0-t2.

Logs: never paste raw output. Run long commands as `labtools clip run -- <cmd>` and pass `log:<id>` refs.
Need to understand a log? `labtools digest <id>` (gpu1/pve read it, you get <=150 words), then
`labtools slice <id> A B` for evidence. Never send raw logs to t2 or Claude.

Handoffs: TASK in, RESULT out. Refs not payloads (path#L10-40, log:<id>, git:a..b). RESULT <= 120 tokens:
status, did (<=2 lines), evidence refs, next. No restating the task, no reasoning in results.
Swarm: <= 2 concurrent workers, gpu1 first. pve only for >14K-token or long-context jobs, or if gpu1 is down.
Workers don't sub-delegate. Don't poll; wait with a timeout.
```

---

## Reference

### Tiers

| Combo | Backend (llama-server, direct) | Usable ctx | Speed | Role | If it's down |
|---|---|---|---|---|---|
| `t0-fast` | gpu1 (small GPU, ~4 GB): a 4B model, thinking off | 14K | ~22 t/s | fast worker | pve |
| `t1-long` | pve (~6 GB GPU): a 4B model with a longer context | 28K | ~18 t/s | long-context worker, low duty | gpu1 |
| `t2-brain` | desktop (the largest GPU): a ~35B mixture-of-experts model | 60K+ | 19-40 t/s | manager, hard questions | OmniRoute fails over to pve (4B) |
| `t3-haiku` | Claude Haiku 5.5 (your Anthropic API key) | 200K | n/a | checks, summaries | none (fail loudly) |
| `t3-sonnet` | Claude Sonnet 5.5, effort forced to medium | 200K | n/a | escalation, review | none (fail loudly) |

The Claude ceiling is set on OmniRoute itself, so it holds whatever a client asks: `lab-omniroute.py`
adds connection rules that force effort `medium` (from missing, high, xhigh, max, ultra: Anthropic's default with no
effort is high), registers only Haiku and Sonnet on the node, and caps output (8K / 16K tokens).
`lab-omniroute.py --key-policy` fences every client key (see Key scopes below). There is no Opus or Fable tier.

Numbers come from your llama-bench/launch notes; update them when the launch scripts change.
Claude tiers deliberately have no silent downgrade: if one fails the caller should see it, not get a 4B's answer.

### Use-case combos (hand-made, `omniroute-layout.json`)

Made in the OmniRoute dashboard, captured with `lab-omniroute.py --export`; a setup run creates any that
are missing (steps whose provider is absent are left out) and never changes one that exists. Edit in the dashboard or
through hermes-omni, then `--export` again.

| Combo | Strategy | Steps, in order | Notes |
|---|---|---|---|
| `coding-max` | priority | brain 35B, Gemini 3.1 Pro, OpenRouter Nemotron-3 Ultra 550B `:free`, Codestral, Gemini 3.8 Flash, NVIDIA Nemotron 3.5 Super, DDG `gpt-oss-120b`, DDG `gpt-5.6-luna`, OpenRouter `free`, pve, gpu1, **Sonnet (medium)** | the most coding capacity: every free coder before the paid last step |
| `coding-heavy` | priority | brain 35B, Gemini 3.1 Pro, Nemotron-3 Ultra `:free`, Codestral, Gemini Flash, pve, gpu1 | big refactors, no Claude |
| `coding-fast` | priority | gpu1, Codestral, Gemini 3.1 Flash-Lite, Gemini 3.8 Flash, pve | small edits, autocomplete |
| `coding-swarm` | round-robin | Gemini Flash, Codestral, NVIDIA Nemotron, Nemotron Ultra `:free`, Nemotron VL `:free`, Flash-Lite, DDG `gpt-oss-120b`, OpenRouter `free` | many parallel agent calls: each provider's rate limit is spread |
| `reasoning` | priority | brain, Gemini 3.1 Pro, Nemotron Ultra `:free`, NVIDIA Nemotron, DDG `gpt-oss-120b`, **Sonnet (medium)** | plans, hard questions |
| `long-context` | priority | Gemini 3.1 Pro (1M), Gemini 3.8 Flash, pve, **Haiku (low)** | whole repos, long documents (not lab logs: external) |
| `chat-free` | priority | Gemini Flash, Flash-Lite, DDG `gpt-5.6-luna`, DDG `gpt-5.4-mini`, OpenRouter `free`, NVIDIA Nemotron, Gemma 4 31B `:free` | general chat at no cost |
| `log-parse` | priority | gpu1, pve, brain | local only: logs stay in the lab |
| `search-web` | priority | DuckDuckGo `gpt-5.6-luna`, `gpt-5.4-mini`, `claude-haiku-4-5`, `tinfoil/gpt-oss-120b`, `mistral-small-2603` | all external (DDG) |
| `ddg-chat` | priority | the free chat line: the same five DuckDuckGo models, in order | all external (DDG) |
| `agent-brain` | priority | brain, pve | for agents (Hermes): a long-context local model while the desktop is off |
| `fallback-all` | round-robin | the three local models, three DuckDuckGo models, Gemini Flash, Codestral, NVIDIA Nemotron, Nemotron Ultra `:free`, OpenRouter `free` | the widest net; mixes local and external |

**Hosted providers.** The layout names several free ones; a step whose provider you have not connected is skipped. How to
connect them: [`FREE-PROVIDERS.md`](FREE-PROVIDERS.md).
- They are third parties: a prompt sent to one leaves the lab. The keys that carry lab data (`labxdr`, `lab-mcp`,
  `lab-admin`, `cardinal`) cannot reach them, and `fallback-all`, which mixes local and hosted, is not for lab data.
- `t2-brain` stays local only, because labxdr's findings go through it.
- `config.use_case` is a label for clients; nothing in the lab acts on them.

### What the gateway does and does not do

OmniRoute fails over on **errors, quota and open circuit breakers**. It cannot tell that an answer was
*bad*, so "difficulty" escalation is the agents' job, driven by the triggers above. The gateway's role is to
(1) give every client one URL, (2) restrict which key may reach which tier, (3) cap Claude spend per key,
(4) compress tool output on the way through (RTK), (5) fail over when a backend is down.
The local tiers reach the llama-servers directly: the combo order is the fallback, and a prompt over a server's context fails over the same way.

### Escalation

- t0 to t1: prompt will exceed ~14K tokens, or the job needs several large files read at once.
- t0/t1 to t2: worker returns `conf=low`, or fails the `done-when` check twice, or the spec is ambiguous or multi-step.
- t2 to t3-haiku: a check (does this audit summary match its findings? is this t2 answer right?), a summary of a
  large report, or a question outside what the local model knows (recent APIs, obscure tooling).
- t2 to t3-sonnet: same sub-problem failed twice at t2 (or haiku said it is hard), 6+ tool rounds with no new
  evidence, or the review-gate conditions below.
- Nothing above Sonnet at medium effort: when Sonnet is stuck too, a human decides.
- The MCP `escalate` tool does this grading for you: brain (or pve) rates the question 1-5 locally, 1-3 go to
  t3-haiku, 4-5 to t3-sonnet, and it refuses once the day's Claude budget is spent.
- Going down: after any Claude answer, the manager distils it (<= 200 tokens) and delegates implementation back down.

### Review gate (t3-sonnet)

Preconditions, all true: tests/lint pass; the t2 manager has reviewed and fixed its own findings; change is big
(~150+ changed lines) or touches auth, network/firewall, Docker/Proxmox, data migrations, anything destructive.

```
labtools packet main..HEAD --checks "tests ok; lint ok; t2 review: 3 issues found+fixed" > /tmp/packet.md
labtools ask t3-sonnet --why review --words 250 /tmp/packet.md
```
Claude answers with blocking issues only. Non-blocking nits are dropped, not fixed.

### Handoff cards

```
TASK <id> -> t0-fast
goal: <one line>
in: <path#L10-40 | log:L-ab12cd | git:abc..def>        # refs only, never pasted content
do: <= 3 bullets
done-when: <command and expected result>
return: RESULT card, <= 120 tokens
limits: tools<=8, no network, no sub-delegation
```
```
RESULT <id> ok|fail|blocked conf=high|med|low
did: <= 2 lines
evidence: <log:L-.. L40-52 | file:line | cmd -> rc>
next: <= 2 lines, only if fail/blocked>
```
Rules that save tokens: the worker starts fresh with only the card (no chat history); results are summaries,
not transcripts; diffs instead of files; the manager forwards RESULT lines upward, not worker output;
low confidence is a first-class answer (it triggers escalation instead of a long wrong answer).

### Logs

1. **Clip at the source.** `labtools clip` strips ANSI/progress redraws, merges repeated patterns, keeps head, tail
   and errors (errors outrank warnings; a warning flood can't hide an error), saves the raw log, and prints ~1 KB plus a
   `log:<id>` ref. Tested: a 1.0 MB, 30k-line build log became 2.4 KB with every error kept.
2. **Gateway backstop.** OmniRoute's RTK compression clips known command output (git, tests, builds) that slips through.
3. **Long logs are read by the cheapest tier, by reference.** `labtools digest <id>` has gpu1 (t0-fast) read ~4K-token
   chunks and pve (t1-long) merge them. The manager receives <= 150 words with `L<n>` refs and pulls evidence with
   `labtools slice`. Digests are cached by log id.
4. Nothing above t1 ever receives a raw log.

Install `labtools.py` as `labtools` on every host where agents run commands (Hermes sandbox, Kali VM, the desktop).
Set `OMNIROUTE_URL`, `OMNIROUTE_KEY` (worker-tier key) and, only where escalation is allowed, `OMNIROUTE_ESCALATE_KEY`.

### Swarm and heat

Both workers run one slot (`-np 1`), so a fan-out of N subagents on gpu1 just queues. Default fan-out is 2:
one on gpu1, and pve only for long-context jobs. pve is not in any load-balanced pool, which is how it stays
low-duty. Loosening this is a one-line change: give `t0-fast` a `weighted` or
`round-robin` strategy in the dashboard (then `lab-omniroute.py --export`).

### Key scopes (`lab-omniroute.py --key-policy`, or by hand in the dashboard)

Every client key gets an allow-list of model patterns (`modelAccessMode: restricted`). OmniRoute checks it for raw
model ids **and for every combo step**, so a combo can never reach a model its caller may not. On top of it:
`allowAutoCombos: false`, because `auto/*` picks among all active connections, Claude included, and a USD cap
(local and free models cost nothing, so the cap is the Claude budget).

| Key | Allowed | Cap |
|---|---|---|
| `labxdr`, `lab-mcp` | local llama-servers, Claude Haiku and Sonnet at low/medium (never a free web provider: lab data) | labxdr $1/day, $5/week; lab-mcp $2/day |
| every other key (e.g. `claude-code`, `openwebui`, `hermes-omni`) | local, every signed-up or free provider by prefix (`gemini/*`, `mistral/*`, `nvidia/*`, `xai/*`, `ddgw/*`, ...), OpenRouter's `:free` models and GitHub Copilot's non-Claude models by exact id (`EXACT_ONLY`), Haiku and Sonnet at low/medium | $2/day, $10/week |

Free tiers (`FREE_TIER`: gemini, mistral, nvidia, OpenRouter `:free`) are priced at $0 for the models the combos use,
because OmniRoute's table holds their paid list prices and the cap would otherwise spend itself on free calls. xAI keeps
its real prices. If you add billing to a free account, take it out of `FREE_TIER`.

Not allowed anywhere: Opus, Fable, `-high`/`-xhigh` variants, any other Claude id (an Anthropic-compatible node passes
unknown ids straight through, which is why this is an allow-list, not a deny-list), `auto/*`.

`labtools ask` appends every escalation to `$LAB_LOG_DIR/escalations.jsonl` (time, tier, why, sizes). If the gate
is being called more than you intended, that file shows who and why.

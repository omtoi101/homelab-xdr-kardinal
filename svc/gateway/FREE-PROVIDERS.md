# Free sign-up providers for OmniRoute: what to connect, and how they are routed

Checked in December 2026 against OmniRoute 3.8.54 (its provider registry and `docs/reference/FREE_TIERS.md`); allowances change.
Every provider below is a **sign-up with an email (or a GitHub/Google login) and an API key, with no card**. Cerebras
is the exception, noted in its row.

**Rule that does not change:** a free provider is a third party, so a prompt sent to it leaves the lab. The keys that carry
lab data (`labxdr`, `lab-mcp`, `lab-admin`, `cardinal`) are fenced to the local llama-servers and Claude
(`lab-omniroute.py --key-policy`). Only the general client keys (`claude-code`, `openwebui`, `hermes-omni`, ...) can reach
the combos below.

## 1. Sign up and get a key (about 2 minutes each)

Connect the first block first. The rest add depth.

| # | OmniRoute provider | Sign up / key page | Free allowance (OmniRoute's audit) | Good for |
|---|---|---|---|---|
| 1 | `gemini` (Google AI Studio) | aistudio.google.com → *Get API key* | uncapped, rate-limited per model | long context (1M), coding, review |
| 2 | `groq` | console.groq.com → *API Keys* | ~30M tok/mo, very fast | fast coding steps, tool calls (GPT-OSS 120B, Qwen, Llama) |
| 3 | `mistral` (La Plateforme, *Experiment* plan) | console.mistral.ai → *API Keys* (verify a phone number) | ~1B tok/mo | Codestral / Devstral coding, bulk work |
| 4 | `openrouter` | openrouter.ai → *Keys* | 50 req/day on `:free` models (1000/day after a one-time $10 top-up) | a broad fallback catalog (DeepSeek, Qwen-Coder, Kimi `:free`) |
| 5 | `github-models` | github.com → *Settings → Developer settings → Personal access tokens (fine-grained)*, permission **Models: read** | ~18M tok/mo shared | GPT-4.1/4o-class, DeepSeek, Grok for evaluation |
| 6 | `cerebras` | cloud.cerebras.ai → *API Keys* | free tier is rate-limited; the $5 credit needs a card (skip it) | the fastest big-model tokens (Qwen3-Coder, GPT-OSS) |
| 7 | `nvidia` (NIM) | build.nvidia.com → *Get API Key* | uncapped for prototyping, rate-limited | DeepSeek, Qwen-Coder, Kimi, Llama-Nemotron |
| 8 | `sambanova` | cloud.sambanova.ai → *API Keys* | ~6M tok/mo | big Llama / DeepSeek at speed |
| 9 | `cloudflare-ai` (Workers AI) | dash.cloudflare.com → *AI → Workers AI → Use REST API*: an **API token** plus your **account id** | ~30M tok/mo (10k neurons/day) | small, steady jobs |
| 10 | `opencode-zen` | opencode.ai → *Zen* → API key | uncapped free models, rate-limited | agentic coding models |
| 11 | `kilo-gateway` | kilo.ai → sign in → API key | uncapped free models, rate-limited | agentic coding models |
| 12 | `huggingface` | huggingface.co → *Settings → Access Tokens* (a read token, with "Make calls to Inference Providers") | small monthly pool | variety |
| 13 | `cohere` | dashboard.cohere.com → *API Keys* (trial key) | ~1k calls/mo | Command-A: summaries, reranking |
| 14 | `llm7` | token.llm7.io | ~150M tok/mo | cheap general fallback |

Left out on purpose:

- ToS that forbid a personal proxy (OmniRoute marks them `avoid`): Kiro, Fireworks, Blackbox, Coze, Antigravity.
- Card or KYC required: Cerebras' $5 credit, Vertex, LongCat.
- Chinese real-name identity required: ModelScope, Baidu, Tencent.
- Logfare: every request is logged for research.

## 2. Connect each one in OmniRoute (no restart)

1. Open the OmniRoute dashboard (`http://LAB_BIND:20128`) → **Providers** → **Add provider**.
2. Pick the provider by name, paste the key, and click **Connect**. For Cloudflare, also paste the account id. For
   GitHub Models, paste the fine-grained token.
3. The provider card should turn **active**: OmniRoute tests the key against the provider's model list.
4. Repeat for each provider. Keys live only in OmniRoute's own database, never in this repo or `deploy/.env`.

Then, without a restart:

- **Price them at $0** (`lab-omniroute.py --key-policy`), so capped keys do not fail closed on an unpriced model.
- **Build the combos below** in the dashboard, with the exact model ids from each provider's live list.
- **Export your layout** (`lab-omniroute.py --export`, to the gitignored `omniroute-layout.local.json`).

## 3. Suggested routing

The idea:

- **Local first, for anything with lab data or routine work.** Those are the tiers t0 to t2.
- **Free cloud models for heavy coding and burst capacity.** Many providers are spread so that one provider's rate
  limit just moves the request to the next.
- **Claude (`t3-haiku`, `t3-sonnet`) last, and only on the combos that say so.** It is the paid big brain, used
  sparingly.

| Combo | Strategy | Order (each step falls through on error or rate limit) | Use |
|---|---|---|---|
| `coding-max` | priority | brain → Cerebras Qwen3-Coder → Groq GPT-OSS-120B → Mistral Devstral/Codestral → Gemini Pro → NVIDIA Qwen-Coder → OpenRouter `qwen3-coder:free` → opencode-zen → kilo → GitHub Models → `t3-sonnet` | hard coding: the strongest free coders, Sonnet as the last resort |
| `coding-heavy` (existing, extended) | priority | brain → Gemini Pro → Mistral Devstral → Cerebras → Groq → pve → gpu1 | big refactors and long files |
| `coding-fast` (existing, extended) | priority | gpu1 → Groq (fast) → Cerebras → Mistral Codestral → pve | autocomplete, small edits |
| `coding-swarm` | round-robin | Groq, Cerebras, Mistral, Gemini Flash, NVIDIA, SambaNova, OpenRouter free | many parallel agent calls: spreads rate limits |
| `long-context` | priority | Gemini (1M) → Mistral → pve → `t3-haiku` | whole repos and long logs |
| `reasoning` | priority | brain → DeepSeek-R1 / Kimi (NVIDIA, OpenRouter free) → Gemini Pro → GPT-OSS-120B (Groq) → `t3-sonnet` | plans and hard questions |
| `chat-free` | priority | Gemini Flash → Groq → Mistral small → DuckDuckGo line → Cloudflare → llm7 | general chat, zero cost |
| `fallback-all` (existing, extended) | round-robin | local + every free provider | anything: the widest net |
| `t0-fast`, `t1-long`, `t2-brain`, `lab-local`, `t3-*` | unchanged | local / Claude only | lab data: labxdr, the cardinal, lab-mcp, the console's assistant |

The exact model ids are filled in from each provider's live model list when the combos are built, because free model
names change often. Claude stays at effort ≤ medium (the ceiling rules in `ROUTING.md`). Opus and Fable are never in a
combo.

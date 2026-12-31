#!/usr/bin/env python3
"""Set up the lab's OmniRoute (deploy/ profile `gateway`) with the lab's own models: idempotent, stdlib only.

  lab-omniroute.py [--url http://127.0.0.1:20128] [--env-file deploy/.env] [--password-file deploy/secrets/omniroute_password] [--key-out FILE] [--dry-run]
  lab-omniroute.py --export [--layout FILE]     write the live hand-made combos to the layout file; changes nothing

What it does, each step only when missing (run it again any time; it changes nothing that is already right):
  1. first run: sets the dashboard password (the onboarding wizard's call). Through Docker's port forward OmniRoute asks
     for the one-time bootstrap token it prints to its log; pass it as OMNIROUTE_BOOTSTRAP_TOKEN.
  2. signs in, adds every OpenAI-compatible endpoint of LAB_AI_ENDPOINTS (deploy/.env; OmniRoute itself left out) as a
     provider named after it, with its key from LAB_AI_KEYS (set again on every run, so a key added later reaches
     OmniRoute), and the Claude API when ANTHROPIC_API_KEY is set (API key only, never a subscription login).
  3. creates the tier combos clients use instead of raw model names (svc/gateway/ROUTING.md):
       t0-fast   your smallest server first   quick small jobs
       t1-long   the second one first         long context on a small model
       t2-brain  your largest server first    the head: planning, hard questions (labxdr's AI notes use this)
       t3-haiku / t3-sonnet               Claude, when OmniRoute has an Anthropic API connection: the `anthropic`
                                          provider (made from ANTHROPIC_API_KEY) or one you made in the dashboard as an
                                          Anthropic-compatible node on https://api.anthropic.com.
                                          Never Opus or Fable: Sonnet at effort medium is the ceiling (ROUTING.md).
     plus `lab-local`: every local endpoint in LAB_AI_ENDPOINTS order.
  3a. the Claude ceiling, on that connection: rules that force effort medium whatever a client asks (missing, high,
     xhigh, max, ultra -> medium), the two models registered on a compatible node, and output caps (haiku 8K, sonnet 16K).
  3b. creates the hand-made combos of --layout (svc/gateway/omniroute-layout.json: the use-case combos, e.g. coding-heavy,
     log-parse, search-web) that are missing, keeping only the steps whose provider OmniRoute has. A combo already there is
     never changed: edit it in the dashboard (or through hermes-omni), then `--export` to write your own layout file
     (omniroute-layout.local.json, not in git; used instead of the shipped one once it exists). A step "tier:t0-fast" in
     a layout means that tier's first local server, whatever you called it.
  4. with --key-out FILE: creates the client key `labxdr` and puts it in FILE's LAB_AI_KEYS as omniroute=KEY (mode 600).
  5. with --key-policy (opt-in; try it with --dry-run): every client key gets the lab's model fence. Only the models
     named (local llama-servers, the free web providers, Claude haiku/sonnet at effort <= medium; the keys that carry
     lab data, `labxdr`, `lab-mcp`, `lab-admin` and `cardinal`, never a free web provider), no `auto/*` (it would pick
     Claude on its own), and a spending cap (KEY_DAILY_USD / KEY_WEEKLY_USD; labxdr's lower). OmniRoute refuses a
     capped key outright once it has used a model with no price (UNPRICED_USAGE_BUDGET_POLICY=fail_closed), so this
     step also prices every local and free model at $0 and the Claude node at Anthropic's prices from OmniRoute's own
     table. Re-run it after adding a model if a capped key answers "no configured price".

The variables are read from --env-file (default deploy/.env), the environment overriding it. Your llama-servers (or any
OpenAI-compatible server) are LAB_LLAMA_SERVERS=name=http://host:8080/v1|model,... with the largest model first (|model:
needed by every server but llama.cpp), keys in
LAB_LLAMA_<NAME>_KEY or LAB_AI_KEYS; LAB_TIER_FAST / _LONG / _BRAIN=name,name override a tier's order. Without any, only
Claude and the hosted providers you connected in OmniRoute are used. Nothing secret is printed. OmniRoute's
own API changes between releases: every call says what it sent and what came back.
"""
import argparse, http.cookiejar, json, os, re, sys, urllib.error, urllib.request

# The local tiers: (combo, the .env variable naming its servers in order, the default over LAB_LLAMA_SERVERS, which lists the
# largest model first: at most two servers a tier, so a hard question never ends on the smallest one).
TIERS = [
    ("t0-fast", "LAB_TIER_FAST", lambda n: n[::-1][:2]),         # the smallest first
    ("t1-long", "LAB_TIER_LONG", lambda n: n[1:3] or n[:1]),     # the second: long context without blocking the largest
    ("t2-brain", "LAB_TIER_BRAIN", lambda n: n[:2]),               # the largest first
]
CLAUDE_COMBOS = [("t3-haiku", "claude-haiku-5-5"), ("t3-sonnet", "claude-sonnet-5-5")]     # never above Sonnet
CLAUDE_OUTPUT_CAP = {"claude-haiku-5-5": 8192, "claude-sonnet-5-5": 16384}
CLAUDE_EFFORT_CAP = "medium"
CAPPED_EFFORTS = ("missing", "high", "xhigh", "max", "ultra")     # Anthropic's default (no effort sent) is high
KEY_DAILY_USD, KEY_WEEKLY_USD = 2, 10                             # per client key; labxdr: half
FREE_ROUTES = ("auto", "no-think")                                # synthesized ids, not providers
GENERATED = {n for n, _, _ in TIERS} | {n for n, _ in CLAUDE_COMBOS} | {"lab-local", "t4-opus"}   # built from .env; never in the layout
HERE = os.path.dirname(os.path.abspath(__file__))
LAYOUT, LOCAL_LAYOUT = os.path.join(HERE, "omniroute-layout.json"), os.path.join(HERE, "omniroute-layout.local.json")


class Api:
    def __init__(self, url, dry=False, token=None):
        self.url, self.dry, self.token = url.rstrip("/"), dry, token
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, body=None, quiet=False):
        if self.dry and method != "GET" and path != "/api/auth/login":     # signing in changes nothing
            print(f"  would {method} {path} {json.dumps(_redact(body))[:300]}")
            return 200, {}
        h = {"Accept": "application/json", "Origin": self.url}
        if body is not None:
            h["Content-Type"] = "application/json"
        if self.token:
            h["x-omniroute-bootstrap-token"] = self.token
        req = urllib.request.Request(self.url + path, data=None if body is None else json.dumps(body).encode(), method=method, headers=h)
        try:
            with self.op.open(req, timeout=30) as r:
                raw = r.read()
                code = r.status
        except urllib.error.HTTPError as e:
            with e:
                raw, code = e.read(), e.code
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            data = {"_text": raw[:200].decode("utf-8", "replace")}
        if not quiet and code >= 300:
            print(f"  {method} {path} -> HTTP {code}: {json.dumps(_redact(data))[:300]}")
        return code, data


def _redact(x):
    if isinstance(x, dict):
        return {k: ("***" if re.search(r"(?i)key|password|token|secret", k) and isinstance(v, str) else _redact(v)) for k, v in x.items()}
    if isinstance(x, list):
        return [_redact(v) for v in x]
    return x


def items(data, *keys):
    """OmniRoute answers lists bare or wrapped ({nodes: [...]}, {combos: [...]}, {data: [...]})."""
    if isinstance(data, list):
        return data
    for k in keys + ("data", "items"):
        if isinstance(data, dict) and isinstance(data.get(k), list):
            return data[k]
    return []


def sign_in(api, pw):
    code, st = api.call("GET", "/api/auth/status", quiet=True)
    print(f"== dashboard login: {json.dumps(_redact(st))[:200]}")
    code, d = api.call("POST", "/api/auth/login", {"password": pw}, quiet=True)
    if code == 200 and not d.get("mfaRequired"):
        print("  signed in")
        return True
    if code == 403 or (code in (400, 401) and "setup" in json.dumps(d).lower()):
        print("  no password yet: setting it (the first-run wizard's step)")
        code, d = api.call("POST", "/api/settings/require-login", {"requireLogin": True, "password": pw})
        if code == 401:
            sys.exit("OmniRoute wants its one-time bootstrap token: OMNIROUTE_BOOTSTRAP_TOKEN=$(docker logs lab-omniroute-1 2>&1 | "
                     "grep -o 'BOOTSTRAP[^ ]* [^ ]*' | tail -1 | awk '{print $NF}') and run this again")
        if code >= 300:
            sys.exit("could not set the password")
        code, d = api.call("POST", "/api/auth/login", {"password": pw})
        if code == 200:
            print("  password set, signed in")
            return True
    sys.exit(f"sign-in failed (HTTP {code}); if the password was set by hand, put it in the password file")


def read_env_file(path):
    """NAME=value lines of a compose .env (the environment wins, like compose)."""
    vals = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.rstrip("\n"))
                if m:
                    vals[m.group(1)] = m.group(2)
    except OSError:
        pass
    vals.update({k: v for k, v in os.environ.items() if k.startswith(("LAB_AI_", "LAB_LLAMA_", "LAB_TIER_", "ANTHROPIC_API_KEY"))})
    return vals


def endpoints(env):
    """[(name, base URL, key, what)]: LAB_AI_ENDPOINTS' OpenAI-compatible entries other than OmniRoute itself, else
    LAB_LLAMA_SERVERS."""
    keys = {}
    for item in env.get("LAB_AI_KEYS", "").split(","):
        n, eq, k = item.strip().partition("=")
        if eq and k.strip():
            keys[n.strip().lower()] = k.strip()
    out = []
    for item in env.get("LAB_AI_ENDPOINTS", "").split(","):
        name, eq, rest = item.strip().partition("=")
        name = name.strip().lower()
        url = rest.partition("|")[0].strip()
        if not eq or not url or name == "claude" or "api.anthropic.com" in url:
            continue
        host = re.sub(r"^https?://", "", url).split("/")[0]
        if name == "omniroute" or host.split(":")[0] == "omniroute" or host.endswith(":20128"):
            continue                                       # OmniRoute itself
        out.append((name, url.rstrip("/"), keys.get(name, ""), host))
    if out:
        return out
    # LAB_AI_ENDPOINTS names only OmniRoute (the default): the llama-servers behind it, keys from LAB_LLAMA_<NAME>_KEY or
    # LAB_AI_KEYS (brain=KEY,...), the way .env.example documents them
    for item in env.get("LAB_LLAMA_SERVERS", "").split(","):
        name, eq, url = item.strip().partition("=")
        name, url = name.strip().lower(), url.partition("|")[0].strip().rstrip("/")
        if not eq or not url:
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", name) or not re.match(r"^https?://[^\s/]+", url):
            sys.exit(f"LAB_LLAMA_SERVERS: {item.strip()!r} is not name=http://host:port/v1 or name=URL|MODEL (name: a-z 0-9 -)")
        var = "LAB_LLAMA_" + name.upper().replace("-", "_") + "_KEY"
        out.append((name, url, env.get(var, "") or keys.get(name, ""), re.sub(r"^https?://", "", url).split("/")[0]))
    return out


def named_models(env):
    """{server name: model}: the MODEL of each NAME=URL|MODEL. A llama-server serves one model whatever it is called; Ollama,
    vLLM and others refuse a name they do not know."""
    out = {}
    for var in ("LAB_AI_ENDPOINTS", "LAB_LLAMA_SERVERS"):
        for item in env.get(var, "").split(","):
            name, _, rest = item.strip().partition("=")
            if rest.partition("|")[2].strip():
                out[name.strip().lower()] = rest.partition("|")[2].strip()
    return out


def tier_order(env, names):
    """{tier combo: [server names in order]}: LAB_TIER_* when set (unknown names dropped), else from the listed order."""
    out = {}
    for combo, var, default in TIERS:
        want = [n.strip().lower() for n in env.get(var, "").split(",") if n.strip()]
        out[combo] = [n for n in want if n in names] or default(list(names))
    return out


def ensure_llamas(api, env):
    named = named_models(env)
    code, d = api.call("GET", "/api/provider-nodes")
    nodes = {n.get("prefix"): n for n in items(d, "nodes", "providerNodes")}
    code, d = api.call("GET", "/api/providers")
    conns = items(d, "connections")
    have = {}
    for name, base, key, what in endpoints(env):
        node = nodes.get(name)
        if node is None:
            code, d = api.call("POST", "/api/provider-nodes", {"name": f"{name} ({what})", "prefix": name, "type": "openai-compatible",
                                                              "apiType": "chat", "baseUrl": base, "providerIdSuffix": f"lab-{name}"})
            node = d.get("node") or d if code < 300 else None
            print(f"  provider {name}: {'added' if node else 'FAILED'} ({base})")
        else:
            print(f"  provider {name}: present ({node.get('baseUrl')})")
        if not node:
            continue
        pid = node.get("id") or f"openai-compatible-chat-lab-{name}"
        conn = next((c for c in conns if c.get("provider") == pid), None)
        if conn is None:
            code, d = api.call("POST", "/api/providers", {"provider": pid, "name": f"{name} llama-server", "url": base, "apiKey": key or "none",
                                                          "isActive": True, "maxConcurrent": 1})
            print(f"    connection: {'added' if code < 300 else 'FAILED'}{'' if key else ' (no key: fine if this server has no --api-key)'}")
        elif key and conn.get("id"):
            # isActive too: OmniRoute switches a connection off after it is refused (e.g. before its key was set)
            code, d = api.call("PATCH", f"/api/providers/{conn['id']}", {"provider": pid, "url": base, "apiKey": key, "isActive": True})
            print(f"    key: {'set' if code < 300 else 'FAILED'}")
        if named.get(name):
            code, d = api.call("GET", f"/api/provider-models?provider={pid}", quiet=True)
            if named[name] not in {m.get("id") for m in items(d, "models")}:
                code, d = api.call("POST", "/api/provider-models", {"provider": pid, "modelId": named[name], "modelName": named[name]})
                print(f"    model {named[name]}: {'added' if code < 300 else 'FAILED'}")
        have[name] = pid
    return have


def claude_connection(conns):
    """The Anthropic API connection: (prefix, connection id, provider id), or None. Either the built-in `anthropic`
    provider or an Anthropic-compatible node pointed at api.anthropic.com (what the dashboard's "add API key" makes)."""
    for c in conns:
        psd = c.get("providerSpecificData") or {}
        if c.get("provider") == "anthropic" and c.get("isActive", True):
            return "anthropic", c.get("id"), "anthropic"
        if str(c.get("provider", "")).startswith("anthropic-compatible") and "api.anthropic.com" in str(psd.get("baseUrl", "")) \
                and c.get("isActive", True) and psd.get("prefix"):
            return psd["prefix"], c.get("id"), c["provider"]
    return None


def ensure_claude(api, env):
    code, d = api.call("GET", "/api/providers")
    found = claude_connection(items(d, "connections"))
    if found:
        print(f"  Claude: present ({found[0]}/)")
        return found
    key = env.get("ANTHROPIC_API_KEY", "").strip()
    if not key:
        print("  Claude: skipped (no Anthropic connection, no ANTHROPIC_API_KEY)")
        return None
    code, d = api.call("POST", "/api/providers", {"provider": "anthropic", "name": "Claude API (lab)", "url": "https://api.anthropic.com",
                                                  "apiKey": key, "isActive": True})
    print(f"  Claude: {'added' if code < 300 else 'FAILED'}")
    if code >= 300:
        return None
    code, d = api.call("GET", "/api/providers")
    return claude_connection(items(d, "connections")) or ("anthropic", None, "anthropic")


def ensure_claude_ceiling(api, claude):
    """Sonnet at effort medium is the most the lab's Claude key may do: connection rules force the effort down, a
    compatible node gets exactly the two models, each with an output cap."""
    prefix, conn, provider = claude
    if provider != "anthropic":
        code, d = api.call("GET", f"/api/provider-models?provider={provider}")
        have = {m.get("id") for m in items(d, "models")}
        for _, model in CLAUDE_COMBOS:
            if model not in have:
                code, _ = api.call("POST", "/api/provider-models", {"provider": provider, "modelId": model,
                                                                    "modelName": model.replace("claude-", "Claude ").replace("-5-5", " 5.5")})
                print(f"  model {prefix}/{model}: {'added' if code < 300 else 'FAILED'}")
            api.call("PUT", "/api/provider-models", {"provider": provider, "modelId": model, "maxOutputTokenOverride": CLAUDE_OUTPUT_CAP[model]})
    if not conn:
        print("  effort cap: skipped (connection id unknown; run again)")
        return
    code, d = api.call("GET", "/api/settings/reasoning-routing-rules")
    rules = items(d, "rules")
    for e in CAPPED_EFFORTS:
        if any(r.get("scope") == "connection" and r.get("connectionId") == conn and r.get("sourceEffort") == e
               and r.get("effortMode") == "force" and r.get("targetEffort") == CLAUDE_EFFORT_CAP and r.get("enabled", True) for r in rules):
            continue
        code, _ = api.call("POST", "/api/settings/reasoning-routing-rules", {
            "name": f"{prefix} cap: {e} -> {CLAUDE_EFFORT_CAP}", "scope": "connection", "connectionId": conn,
            "description": "The lab's Claude key runs at effort medium at most (svc/gateway/ROUTING.md)",
            "sourceEffort": e, "effortMode": "force", "targetEffort": CLAUDE_EFFORT_CAP, "budgetAction": "preserve",
            "enabled": True, "priority": 100})
        print(f"  effort cap {e} -> {CLAUDE_EFFORT_CAP}: {'added' if code < 300 else 'FAILED'}")
    print(f"  Claude ceiling: {', '.join(m for _, m in CLAUDE_COMBOS)} at effort <= {CLAUDE_EFFORT_CAP}")


# Providers a client key reaches only model by model (exact ids, never prefix/*): GitHub Copilot is a subscription login,
# and Claude is reached by API key only, so none of its Claude models; OpenRouter only its free models (no surprise bill).
EXACT_ONLY = {"gh": lambda m: "claude" not in m and m != "auto", "github": lambda m: "claude" not in m and m != "auto",   # auto may pick Claude
              "openrouter": lambda m: m.endswith(":free") or m == "openrouter/free"}
# Free tiers signed up without a card (svc/gateway/FREE-PROVIDERS.md): OmniRoute's table holds their paid list prices,
# which would spend a capped key's budget on free calls, so the models the combos use are priced at $0. xAI keeps its
# real prices: it is paid. If you add billing to one of these accounts, take it out of here.
FREE_TIER = ("gemini", "mistral", "nvidia", "openrouter")
LAB_DATA_KEYS = {"labxdr": ("haiku", "sonnet"), "lab-mcp": ("haiku", "sonnet"), "cardinal": ("haiku",), "lab-admin": ("haiku", "sonnet")}   # local models + Claude only (the console offers both, for the XDR's notes and for its assistant, lab-admin; the AI fixer escalates to haiku only)


def ensure_pricing(api, claude):
    """$0 rows for every unpriced local/free model OmniRoute has seen, Anthropic's prices on a compatible Claude node:
    without them a capped key is blocked (fail closed) or Claude would count as free."""
    body = {}
    code, d = api.call("GET", "/api/pricing/unpriced-usage")
    for m in items(d, "models"):
        prov, model = m.get("provider"), m.get("model")
        if prov and model and (not claude or prov != claude[2]):
            body.setdefault(prov, {})[model] = {"input": 0, "output": 0, "cached": 0, "reasoning": 0, "cache_creation": 0, "mode": "chat"}
    if claude and claude[2] != "anthropic":
        code, d = api.call("GET", "/api/pricing")
        table = (d or {}).get("anthropic") or {}
        for _, model in CLAUDE_COMBOS:
            row = {k: v for k, v in (table.get(model) or {}).items() if k != "long_context"}
            if not row:
                print(f"  price {model}: no Anthropic price in OmniRoute's table: set it in the dashboard (Pricing)")
                continue
            for v in ("", "-low", f"-{CLAUDE_EFFORT_CAP}"):
                body.setdefault(claude[2], {})[model + v] = row
    code, d = api.call("GET", "/api/combos", quiet=True)
    code2, p = api.call("GET", "/api/pricing", quiet=True)
    for c in items(d, "combos"):
        for m in c.get("models") or []:
            prov, _, model = str(step_model(m) or "").partition("/")
            free = prov in FREE_TIER and (prov != "openrouter" or model.endswith(":free") or model == "openrouter/free")
            row = ((p or {}).get(prov) or {}).get(model) or {}
            if free and model and any(row.get(k) for k in ("input", "output", "reasoning")):
                body.setdefault(prov, {})[model] = {"input": 0, "output": 0, "cached": 0, "reasoning": 0, "cache_creation": 0, "mode": "chat"}
    if not body:
        print("  pricing: complete")
        return
    code, _ = api.call("PATCH", "/api/pricing", body)
    n = sum(len(v) for v in body.values())
    print(f"  pricing: {n} model(s) {'would be ' if api.dry else ''}{'priced' if code < 300 else 'FAILED'} (local/free at $0, Claude at Anthropic's rates)")


def key_policy(api, llamas, claude, only=None):
    """The fence every client key gets (--key-policy): an allow-list of models, no auto/*, a spending cap.
    only: fence just the key of that name (--client-key)."""
    ensure_pricing(api, claude)
    code, d = api.call("GET", "/v1/models", quiet=True)
    ids = [str(m.get("id", "")) for m in items(d)]
    prefixes = sorted({i.split("/")[0] for i in ids if "/" in i} - set(FREE_ROUTES) - set(llamas) - ({claude[0]} if claude else set()))
    local = [f"{p}/*" for p in llamas]
    exact = [i for i in ids if i.split("/")[0] in EXACT_ONLY and EXACT_ONLY[i.split("/")[0]](i.split("/", 1)[1])]
    prefixes = [p for p in prefixes if p not in EXACT_ONLY]
    allowed = []
    if claude:
        for _, m in CLAUDE_COMBOS:
            allowed += [f"{claude[0]}/{m}", f"{claude[0]}/{m}-low", f"{claude[0]}/{m}-{CLAUDE_EFFORT_CAP}"]
    code, d = api.call("GET", "/api/keys")
    for k in items(d, "keys"):
        if only and k.get("name") != only:
            continue
        tiers = LAB_DATA_KEYS.get(k.get("name"))         # lab data: local models and its Claude tiers, never a free web provider
        lab = k.get("name") == "labxdr"
        models = local + ([a for a in allowed if any(t in a for t in tiers)] if tiers else [f"{p}/*" for p in prefixes] + exact + allowed)
        want = {"allowAutoCombos": False, "modelAccessMode": "restricted", "allowedModels": models, "blockedModels": [],
                "usageLimitEnabled": True, "dailyUsageLimitUsd": KEY_DAILY_USD / 2 if lab else KEY_DAILY_USD,
                "weeklyUsageLimitUsd": KEY_WEEKLY_USD / 2 if lab else KEY_WEEKLY_USD}
        if all(k.get(f) == v for f, v in want.items()):
            print(f"  key {k.get('name')}: fenced")
            continue
        code, _ = api.call("PATCH", f"/api/keys/{k.get('id')}", want)
        print(f"  key {k.get('name')}: {('would be fenced' if api.dry else 'fenced') if code < 300 else 'FAILED'} ({len(want['allowedModels'])} model patterns, "
              f"${want['dailyUsageLimitUsd']:g}/day, ${want['weeklyUsageLimitUsd']:g}/week)")


def models_of(api, prefix):
    code, d = api.call("GET", "/v1/models", quiet=True)
    return [m.get("id") for m in items(d) if str(m.get("id", "")).startswith(prefix + "/")]


def ensure_combos(api, llamas, claude, tiers, named):
    code, d = api.call("GET", "/api/combos")
    have = {c.get("name") for c in items(d, "combos")}
    want = []
    step = lambda p: f"{p}/{named[p]}" if named.get(p) else (models_of(api, p) or [f"{p}/{p}"])[0]     # a llama-server serves one model; its id is what it reports
    if llamas:
        want += [(name, [step(p) for p in order]) for name, order in tiers.items()]
        want.append(("lab-local", [step(p) for p in llamas]))   # every local endpoint, in the order listed
    if claude:
        want += [(n, [f"{claude[0]}/{m}"]) for n, m in CLAUDE_COMBOS]
    for name, steps in want:
        if name in have:
            print(f"  combo {name}: present")
            continue
        code, d = api.call("POST", "/api/combos", {"name": name, "models": steps, "strategy": "priority"})
        print(f"  combo {name}: {'added' if code < 300 else 'FAILED'} -> {' > '.join(steps)}")


def step_model(m):
    """A combo step as OmniRoute lists it ({kind: model, model: "brain/x"}) or as it is created (a plain "brain/x")."""
    return m.get("model") if isinstance(m, dict) else m


def export_layout(api, path):
    code, d = api.call("GET", "/api/combos")
    if code != 200:
        sys.exit(f"could not read the combos (HTTP {code})")
    combos = sorted(items(d, "combos"), key=lambda c: (c.get("sortOrder") or 0, c.get("name") or ""))
    out = [dict({"name": c["name"], "strategy": c.get("strategy") or "priority", "config": c.get("config") or {},
                 "models": [step_model(m) for m in c.get("models") or [] if step_model(m)]}, **({"hidden": True} if c.get("isHidden") else {}))
           for c in combos if c.get("name") and c["name"] not in GENERATED]
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump({"about": "OmniRoute's hand-made combos, written by lab-omniroute.py --export; created when missing by "
                            "lab-omniroute.py. The tier combos (t0-fast ... lab-local) are built from deploy/.env instead.",
                   "combos": out}, fh, indent=1)
        fh.write("\n")
    os.replace(path + ".tmp", path)
    print(f"  {len(out)} combo(s) -> {path}: {', '.join(c['name'] for c in out)}")


def ensure_layout(api, path, tiers, named):
    try:
        with open(path, encoding="utf-8") as fh:
            layout = json.load(fh).get("combos") or []
    except FileNotFoundError:
        print(f"  layout: none ({path})")
        return
    code, d = api.call("GET", "/api/combos")
    have = {c.get("name") for c in items(d, "combos")}
    code, d = api.call("GET", "/v1/models", quiet=True)
    prefixes = {str(m.get("id", "")).split("/")[0] for m in items(d)} | set(named)

    def local(m):                                                # "tier:t0-fast" -> what that tier's first server serves
        order = tiers.get(m[len("tier:"):]) if str(m).startswith("tier:") else None
        if order and named.get(order[0]):
            return f"{order[0]}/{named[order[0]]}"
        return (models_of(api, order[0]) or [f"{order[0]}/{order[0]}"])[0] if order else m
    for c in layout:
        name = c.get("name")
        if not name or name in GENERATED:
            continue
        if name in have:
            print(f"  combo {name}: present")
            continue
        models = [local(m) for m in c.get("models") or []]
        models = [m for i, m in enumerate(models) if m not in models[:i]]        # one server can be several tiers' first
        steps = [m for m in models if str(m).split("/")[0] in prefixes]
        gone = [m for m in models if m not in steps]
        if not steps:
            print(f"  combo {name}: skipped (no provider of it here: {', '.join(gone)})")
            continue
        body = {"name": name, "models": steps, "strategy": c.get("strategy") or "priority"}
        if c.get("config"):
            body["config"] = c["config"]
        if c.get("hidden"):
            body["isHidden"] = True                              # kept, not advertised in /v1/models
        code, d = api.call("POST", "/api/combos", body)
        print(f"  combo {name}: {'added' if code < 300 else 'FAILED'} -> {' > '.join(steps)}{' (left out: ' + ', '.join(gone) + ')' if gone else ''}")


def set_env_key(path, name, key):
    """Put name=KEY into LAB_AI_KEYS of the env file (mode 600), replacing an older entry for that name."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        lines = []
    for i, line in enumerate(lines):
        if line.startswith("LAB_AI_KEYS="):
            items_ = [x for x in line[len("LAB_AI_KEYS="):].split(",") if x.strip() and x.split("=", 1)[0].strip().lower() != name]
            lines[i] = "LAB_AI_KEYS=" + ",".join([f"{name}={key}"] + items_)
            break
    else:
        lines.append(f"LAB_AI_KEYS={name}={key}")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(path + ".tmp", path)


def ensure_key(api, out):
    code, d = api.call("GET", "/api/keys")
    if any(k.get("name") == "labxdr" for k in items(d, "keys")):
        print("  key labxdr: present (delete it in the dashboard to issue a new one)")
        return
    code, d = api.call("POST", "/api/keys", {"name": "labxdr"})
    k = d.get("key") if isinstance(d.get("key"), str) else (d.get("apiKey") or (d.get("key") or {}).get("key"))
    if code >= 300 or not k:
        print("  key labxdr: FAILED")
        return
    set_env_key(out, "omniroute", k)
    print(f"  key labxdr: created, in {out} (LAB_AI_KEYS omniroute=...)")


def set_env_var(path, var, value):
    """Set var=value in an env file (mode 600), replacing an earlier line for it."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        lines = []
    for i, line in enumerate(lines):
        if line.startswith(var + "="):
            lines[i] = f"{var}={value}"
            break
    else:
        lines.append(f"{var}={value}")
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    os.replace(path + ".tmp", path)


def ensure_client_key(api, env, name, out, var):
    """A client key of its own for one service (e.g. t3code), written to `out` as var=KEY, then fenced like the
    others. Reads the providers, changes none of them: safe against the live gateway."""
    code, d = api.call("GET", "/api/keys")
    if any(k.get("name") == name for k in items(d, "keys")):
        print(f"  key {name}: present (OmniRoute shows a key once: delete it in the dashboard to issue a new one)")
    else:
        code, d = api.call("POST", "/api/keys", {"name": name})
        k = d.get("key") if isinstance(d.get("key"), str) else (d.get("apiKey") or (d.get("key") or {}).get("key"))
        if code >= 300 or not k:
            print(f"  key {name}: {'would be created' if api.dry else 'FAILED'}")
            if not api.dry:
                return False
        else:
            set_env_var(out, var, k)
            print(f"  key {name}: created, in {out} ({var}=...)")
    code, d = api.call("GET", "/api/provider-nodes")
    prefixes = {n.get("prefix") for n in items(d, "nodes", "providerNodes")}
    llamas = [n for n, *_ in endpoints(env) if n in prefixes]
    code, d = api.call("GET", "/api/providers")
    key_policy(api, llamas, claude_connection(items(d, "connections")), only=name)
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--url", default=os.environ.get("OMNIROUTE_URL", "http://127.0.0.1:20128"))
    ap.add_argument("--password-file", default="deploy/secrets/omniroute_password")
    ap.add_argument("--env-file", default="deploy/.env", help="read LAB_AI_ENDPOINTS, LAB_AI_KEYS, ANTHROPIC_API_KEY from it")
    ap.add_argument("--key-out", help="append LABXDR_AI_OMNIROUTE_KEY=... here (e.g. deploy/.env)")
    ap.add_argument("--layout", help="the hand-made combos file (default: omniroute-layout.local.json when there is one, else the shipped omniroute-layout.json)")
    ap.add_argument("--export", action="store_true", help="write the live hand-made combos to --layout and stop")
    ap.add_argument("--key-policy", action="store_true", help="fence every client key: model allow-list, no auto/*, a spending cap")
    ap.add_argument("--client-key", metavar="NAME", help="only issue (if missing) and fence a client key of this name, e.g. t3code")
    ap.add_argument("--key-env", metavar="VAR", help="with --client-key: the variable to write the key to in --env-file (e.g. T3CODE_OMNIROUTE_KEY)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.client_key and not (a.key_env and re.fullmatch(r"[A-Z][A-Z0-9_]*", a.key_env)):
        ap.error("--client-key needs --key-env VAR (upper-case letters, digits, _)")
    pw = open(a.password_file).read().strip()
    api = Api(a.url, a.dry_run, os.environ.get("OMNIROUTE_BOOTSTRAP_TOKEN") or None)
    code, _ = api.call("GET", "/healthz", quiet=True)
    if code != 200:
        sys.exit(f"OmniRoute is not answering at {a.url} (HTTP {code})")
    sign_in(api, pw)
    if a.export:
        print("== export")
        export_layout(api, a.layout or LOCAL_LAYOUT)          # never over the shipped file
        return
    if a.client_key:
        print(f"== client key {a.client_key}")
        sys.exit(0 if ensure_client_key(api, read_env_file(a.env_file), a.client_key, a.env_file, a.key_env) else 1)
    print("== providers")
    env = read_env_file(a.env_file)
    llamas = ensure_llamas(api, env)
    claude = ensure_claude(api, env)
    if claude:
        ensure_claude_ceiling(api, claude)
    print("== combos")
    if not llamas:
        print("  no local servers (LAB_LLAMA_SERVERS is empty): no t0-fast, t1-long or t2-brain")
    tiers = tier_order(env, list(llamas)) if llamas else {}
    named = {n: m for n, m in named_models(env).items() if n in llamas}
    ensure_combos(api, llamas, claude, tiers, named)
    ensure_layout(api, a.layout or (LOCAL_LAYOUT if os.path.exists(LOCAL_LAYOUT) else LAYOUT), tiers, named)
    if a.key_out:
        print("== client key")
        ensure_key(api, a.key_out)
    if a.key_policy:
        print("== key policy")
        key_policy(api, llamas, claude)
    print("done")


if __name__ == "__main__":
    main()

# svc/t3code: coding-agent workspaces you drive from a phone or laptop

[T3 Code](https://t3.codes) (MIT, pingdotgg/t3code) is a web, desktop and mobile control plane for coding agents:
Claude Code, Codex, OpenCode and others. It runs them on the server and gives every thread its own git worktree.
This service runs T3 Code headless in the lab stack (compose profile `t3code`, also in `full`) with:

- **One Claude Code instance per OmniRoute tier**, plus one for every model OmniRoute offers its key. Pick the
  instance (and so the model) per thread in T3's model picker:

  | Instance | Model | Context |
  |---|---|---|
  | `omni-t2-brain` (the default) | your largest model, then the next | 60K |
  | `omni-t0-fast` | the smallest, thinking off | 14K |
  | `omni-t1-long` | the long-context one | 28K |
  | `omni-t3-haiku` | Claude Haiku (capped in OmniRoute) | 200K |
  | `omni-t3-sonnet` | Claude Sonnet (capped in OmniRoute) | 200K |
  | `omni-all` | every combo the key may use (`coding-heavy`, `agent-brain`, ...) | the model's |

  The instances share one Claude config dir, so a thread can switch between them. A tier the key may not use gets
  no instance. T3's built-in Claude models are hidden on these instances: OmniRoute's key fence refuses those names.
  They wait up to 16 minutes for a silent reply (a local GPU reading a long thread), one minute more than OmniRoute
  (`OMNIROUTE_REQUEST_MS`), and do not read image files: no local model takes images, and one in a thread fails every
  later request, compaction included. Don't paste images into these threads either; if one is stuck, start a new one.
- **Optional per-session Docker sandboxes.** With the `t3-sandbox` profile on, each instance gets a twin
  (`sbx-*`, "· sandboxed"). Choose a sandboxed instance for a thread and its Claude Code runs in a fresh container
  for that session: only the thread's project (and, for a worktree, its repository) is mounted.
- **Codex and OpenCode on OmniRoute too** (`T3CODE_AGENTS`, both by default): `omni-codex` (Codex over OmniRoute's
  Responses API, its own `CODEX_HOME` with a generated `config.toml`) and `omni-opencode` (OmniRoute as OpenCode's
  one enabled provider: its own free models would go around the key's fence). Both list the tiers first, then every
  combo. Codex's built-in web search is off: with it, OmniRoute answers a Claude tier without streaming and Codex
  retries the turn as a prefill, which Claude refuses.
- **REA** ([reverse engineering](https://github.com/morluto/rea), over MCP) on the desktop tier only, when it is
  installed in the home volume (`~/.local`, registered with `rea setup --client claude_code`): `omni-t2-brain` loads that
  registration with REA's on-demand catalog (`hot-cold`, 5 tools; its `discover_tools` loads others). The full one is 288
  tools, some 110K tokens, more than any local model holds, so `omni-opencode` has REA off. Restart `t3code` after
  installing or moving it.
- **HexStrike** (kali's pentest tools, over MCP) on the same tier only, with `T3CODE_HEXSTRIKE`; see
  [HexStrike on kali](#hexstrike-on-kali).
- **Open in VS Code** works from any computer whose key you add; see [Open in VS Code](#open-in-vs-code).
- **No subscription sign-ins by default.** T3's built-in Claude and Codex instances (which sign in to a Claude or
  ChatGPT subscription) are switched off the first time; the lab reaches models only through its OmniRoute key. Turn
  one back on in Settings > Providers and sign in there, and your choice is kept (the lab never signs one in itself;
  those sessions then bypass OmniRoute and its key's fence). T3's other built-ins (Antigravity and the rest) keep
  T3's own defaults.
- **GitHub:** set a token once in T3's **Settings > Source control** and it serves T3's pull-request view, `gh`
  and `git push` alike: `gh` (pinned release, checked against its SHA256) is a small wrapper, `lab-gh`, that signs in
  from that saved token, and git uses `gh` as its credential helper for github.com over https. `T3CODE_GH_TOKEN` in
  `.env` (passed as `GH_TOKEN`) is used only when none is saved there (T3's own rule); with neither, `gh` is signed out. No login is stored anywhere else.
  Every agent and T3's terminal can read the token, and a model can be steered by what it reads in a repo, so use a
  fine-grained token limited to the repos the agents work on (Contents and Pull requests: read/write), not your own
  `gh` login. Clone with https URLs (the container has no SSH key for a forge). Sandboxed sessions don't get it.
- **Hermes agents** ([Hermes](https://github.com/NousResearch/hermes-agent), NousResearch): T3 drives them over ACP,
  each keeping its own config, memory, skills and chats; see [Hermes in T3 Code](#hermes-in-t3-code).
- **Forgejo, the lab's git server** ([svc/forgejo](../forgejo/README.md)): T3 Code signs in to it as `t3code` by
  itself, so T3's Forgejo pull requests, `git push` and the Hermes coding agent just work; see
  [Git: Forgejo and GitHub](#git-forgejo-and-github).
- **Dark by default:** T3's `defaultAppearance` is set to `dark` when unset, so every paired device starts dark (a
  theme you pick in T3 later is kept). T3's pairing page, shown before a device is paired, follows the device's own
  setting.
- **In the lab console:** the **Coding (T3)** page shows every instance, T3's own check of it (ready / error), the
  sandbox, the default model, the Hermes agents and their profiles, and the Forgejo login, with links to T3 Code,
  Hermes' dashboard and Forgejo. Turning T3 Code on or off is on **Services** (the
  privileged sandbox is never controlled from the console). Pairing stays on the host: its link is a login.

```mermaid
flowchart LR
  P["phone / laptop<br/>(T3 app or browser)"] -- "paired, http :8097" --> T["t3code<br/>T3 Code server"]
  T -- "claude, codex, opencode (omni-*)" --> O["OmniRoute<br/>:20128"]
  C["lab console<br/>Coding (T3)"] -- "GET :8098/status<br/>(no secret)" --> T
  T -- "TLS, client cert<br/>(sbx-* only)" --> D["t3-sandbox<br/>Docker-in-Docker"]
  D -- "one container per session" --> S["sandboxed Claude Code"]
  S -- "published :20128" --> O
  O --> L["llama-servers / Claude"]
```

## Set up

```bash
cd deploy
# 1. its own OmniRoute client key, fenced like the others (writes T3CODE_OMNIROUTE_KEY to .env; changes no provider)
python3 ../svc/gateway/lab-omniroute.py --client-key t3code --key-env T3CODE_OMNIROUTE_KEY --env-file .env
# 2. start it (add --profile t3-sandbox for the sandboxes)
docker compose --profile t3code up -d t3code
# 3. pair a device: open the link, or scan the QR code with the T3 Code app
docker compose exec t3code lab-t3code pair
```

The pairing link is the credential. It is valid for 5 minutes (`--ttl 1h` for longer) and is printed only to your
terminal: `lab-t3code` drops it from the server's own output, so it never reaches `docker logs`, Loki or the
console's container logs. List or revoke paired devices with `docker compose exec t3code t3 auth session list`
(or `... revoke`).

Put your projects in `/work`: clone them from a T3 terminal, or point `T3CODE_WORK_DIR` at a host directory owned by
uid 1000.

## On the go

T3 Code serves plain HTTP on `LAB_BIND:8097` (`LAB_PORT_T3CODE`), or HTTPS through Caddy with profile `https` (set
`T3CODE_PUBLIC_URL` to the address pairing links should name). Away from home:

- **WireGuard (recommended):** connect your phone to the lab's VPN and use the LAN address. Nothing new is exposed.
- **T3 Connect:** `docker compose exec t3code t3 connect` links the server to T3's relay (a Cloudflare tunnel run by
  T3; free for up to 3 hosts). It also enables app.t3.codes in a browser, which needs HTTPS. It is an outbound
  tunnel to a third party, so it stays off until you run it.

The T3 Code app works over plain HTTP on the LAN. A browser on app.t3.codes needs HTTPS (T3 Connect or Tailscale);
a browser on the direct link `http://LAN:8097` works.

## Open in VS Code

T3's button opens `t3@t3code.local` over SSH in your own VS Code (extension *Remote - SSH*). Each computer needs a short
`~/.ssh/config` entry (that name and the port are not in DNS) and its public key on the server. This prints both steps:

```bash
docker compose exec t3code lab-t3code ssh
```

- Keys go in `deploy/secrets/t3code_ssh/authorized_keys`, one a line, at once and without a restart. (An older install:
  run `./gen-secrets.sh` once before starting this version; it makes that file.) Delete a line to
  take it back (a session already open stays until it ends). The container sees the file read-only: no agent can add a key.
- With no key in it nothing listens, and T3 says *No SSH route*. With one, the button appears within a minute.
- A login is what T3's terminal is: user `t3`, `/work`, the agents' files (so also T3's settings, with its OmniRoute key).
  `sshd` runs as `t3`, not root: keys only, and forwarding reaches the container's own loopback, not the lab's services.
- Published on `LAB_BIND:2222` (`LAB_PORT_T3CODE_SSH`). VS Code installs its server in the home volume (`~/.vscode-server`).

## HexStrike on kali

`omni-t2-brain` can use [HexStrike](https://github.com/0x4m4/hexstrike-ai) on kali: 150 MCP tools, loaded by Claude Code
only as they are needed. HexStrike's API runs any command and has no login, so it is never opened to the LAN: the MCP
connection is an SSH session whose key may start HexStrike's MCP client on kali and nothing else.

```bash
# deploy/.env: T3CODE_HEXSTRIKE=192.168.1.50, then: docker compose --profile t3code up -d t3code
docker compose exec -T t3code lab-t3code hexstrike            # prints one block: paste it in a terminal on kali
docker compose exec t3code lab-t3code hexstrike --check       # "ok HexStrike on ... answers"
```

The block is `hexstrike/kali-setup.sh` with the public key filled in. It installs Kali's own `hexstrike-ai` package if it is
missing, runs it as the user `hexstrike` (raw sockets, not root) on `127.0.0.1`, and lists the tools kali lacks. It is safe
to paste again, and `sudo bash kali-setup.sh --remove` takes it all back. After reinstalling kali, delete
`/var/lib/t3code/ssh/hexstrike_known_hosts` in the container: its new host key is refused until then.

The agent can then scan and exploit whatever kali can reach. Name the targets you allow in your prompt, and set the thread's
**Permissions** to *Supervised* (T3's default, *Full access*, asks nothing).

## The sandbox (opt-in)

```bash
docker compose --profile t3code --profile t3-sandbox up -d
```

`t3-sandbox` is a **rootless** Docker-in-Docker daemon: its own images, containers and network, and the daemon itself
runs as uid 1000. A sandboxed session never sees the host's containers, the host's Docker socket or the lab's services by
name. Every container it starts lives in a user namespace: root in a session is uid 1000 on the volumes and nothing on
the host, and even a `--privileged` container it starts cannot mount a host disk.

- **Isolation:** each session runs as root inside its user namespace (uid 1000 outside; `IS_SANDBOX=1`, so Claude
  Code's bypass mode works) with no capabilities, `no-new-privileges` and limits on pids, memory and CPUs
  (`T3_SANDBOX_PIDS`, `T3_SANDBOX_MEMORY`, `T3_SANDBOX_CPUS`). The wrapper refuses to run a session as root on a
  daemon that is not rootless.
- **Connection:** t3code talks to the daemon over TLS with a client certificate that only it holds.
- **Network:** a sandbox reaches OmniRoute at its published address (`T3CODE_SANDBOX_OMNIROUTE_URL`, default
  `http://LAB_BIND:20128`). It has internet and LAN access like any LAN device.
- **Agents:** the sandboxed twins are Claude Code's; Codex and OpenCode run in the t3code container.
- **First start:** the first sandboxed session builds `lab-t3-sandbox:local` (Claude Code, git, build tools) inside
  the daemon, which takes a few minutes.

**What a sandboxed session can see:** its project, the sandboxed instances' shared Claude dir (so other sandboxed
threads' transcripts too: T3 needs one dir to show history and switch tiers), and T3 Code's OmniRoute key (it needs
it to reach the models; the key is fenced and capped in OmniRoute). Not T3's settings, paired devices or other projects.

**The trade-off:** the outer container still runs `privileged` (rootless Docker needs it to set up its user
namespaces), so the profile is separate and not in `full`. Its daemon is not root, so a stolen client certificate
gives uid 1000 in a user namespace, not root on the host: an agent in a non-sandboxed session can read that certificate
(same uid as the server), and that is the reason the daemon is rootless. The lab's audit reports the container as
privileged: reject that proposal if you keep the sandbox. Without the profile, t3code has no Docker access at all and
the sandboxed instances do not exist.

## Hermes in T3 Code

T3 Code 0.1.17 already speaks ACP, and Hermes ships an ACP server (`hermes acp`); T3's ACP driver even recognises
Hermes by name. So no fork is needed: the lab adds Hermes as **"Local command" ACP agents** (driver `acpRegistry`),
one T3 agent per Hermes profile. (Upstream's dedicated Hermes provider, pingdotgg/t3code#9158, was closed unmerged;
community forks such as jarmen423/t3code add slash-command menus but trail upstream by many releases and ship
unsigned builds, so the lab stays on upstream.)

Hermes runs in **its own container**, not in T3 Code's: each agent keeps its Hermes home (`config.yaml`, `SOUL.md`,
`profiles/<name>/`, memory, skills, sessions) where it already lives. T3 reaches it through a small bridge:

```mermaid
flowchart LR
  T["t3code<br/>T3's ACP driver"] -- "stdio" --> C["lab-hermes-acp<br/>&lt;agent&gt; &lt;profile&gt;"]
  C -- "TCP :9180, the agent's own token" --> B["hermes-acp-bridge<br/>(in the Hermes container, as hermes)"]
  B -- "stdio" --> H["hermes -p profile acp"]
  H --> O["OmniRoute"]
```

| Agent (`T3CODE_HERMES`) | Container | What it sees | T3 instances |
|---|---|---|---|
| `code` | `t3-hermes` (profile `t3-hermes`, opt-in) | T3's projects and worktrees at `/work` (same paths), OmniRoute on T3 Code's key, the internet; git through T3's forge logins | `hermes-code`, `hermes-code-<profile>` |
| `omni` | `hermes-omni` (svc/hermes-omni), with `HERMES_OMNI_T3=1` | its own box, unchanged: only OmniRoute's relay and the web proxy. T3 reaches it on an internal network of its own (`t3-hermes-omni`) | `hermes-omni`, `hermes-omni-<profile>` |

- **Chats:** a new T3 thread is a new Hermes session, saved in that agent's own state. Chats begun elsewhere (Hermes'
  CLI, dashboard or gateway) are in T3's Settings > Providers > the Hermes agent > **Native sessions**: pick a project,
  then Import one to continue it as a T3 thread, with its history. `hermes-omni` does not share `/work`, so its chats (from
  its CLI and gateway too) show in whichever project you open, and its sessions run in its own workspace.
- **Profiles:** every Hermes profile is its own T3 agent. Make one in Hermes' dashboard or with
  `docker compose exec -u hermes t3-hermes hermes profile create NAME --clone`; T3 shows it, and drops a removed one,
  within 5 minutes (or restart `t3code`). A named profile reads its secrets from its own `.env` only, so the bridge
  copies the container's OmniRoute key and address into it before each session (`LAB_ACP_SYNC_ENV`; a rotated key
  follows).
- **Models:** each Hermes profile starts on its own `model.default` (the seed: `t2-brain` through OmniRoute). Switch a
  chat mid-way in T3's model menu: Hermes lists OmniRoute's models as *OpenAI API · <model>* (`openai-api:<model>`,
  e.g. `t3-sonnet`), and the next turn runs on it (or `t3 thread configure --provider hermes-code --model
  openai-api:t3-sonnet THREAD`). The same menu has Hermes' reasoning-effort levels; for good, change Hermes' config.
- **Control:** T3 shows Hermes' tool calls and file changes (its Changes panel). Hermes asks before file edits and
  risky commands; T3's **Permissions** (in the model menu) decide who answers: *Supervised* shows a *File change
  approval* card (Approve / Decline) in the thread, *Full access* (T3's default) approves for you. Hermes' slash
  commands (`/model`, `/tools`, `/context`, `/compress`, `/undo`, `/retry`, `/usage`, ...) work in T3's composer.
- **Writes:** the Hermes image allows file writes under `/opt/data` only; the lab sets `HERMES_WRITE_SAFE_ROOT` to
  `/work:/opt/data` so the coding agent can change T3's projects (and nothing else of the host's).
  Hermes' own **dashboard** (`http://LAB_BIND:9119`, user `lab`, password `T3_HERMES_DASHBOARD_PASSWORD` in `.env`)
  edits config, profiles, skills, memory, keys, MCP servers and cron jobs (skills are not sent over ACP: manage them
  there). It is the `t3-hermes` agent's only published port.
- **The bridge** authenticates with the agent's own token (`secrets/t3_hermes_token`, `secrets/t3_hermes_omni_token`:
  one agent can never drive another), checks the profile against Hermes' own list, and runs at most 8 sessions. It
  starts Hermes as the `hermes` user. Its port is never published.
- **Git for Hermes:** git's credential store reads a tmpfs file (`/run/lab-git/credentials`) that the bridge writes
  per session from T3 Code's forge logins (the Forgejo bot's token, the GitHub token saved in T3's Settings). Hermes
  keeps tokens out of its tools' environment on purpose, so the file is how git gets them; `hermes-omni` never gets one.
  What the GitHub token may do (read, push) is the token's own permissions.

Turn it on:

```bash
cd deploy && ./gen-secrets.sh                          # once: the bridge tokens, the dashboard password
# deploy/.env: T3CODE_HERMES=code        (and HERMES_OMNI_T3=1 + T3CODE_HERMES=code,omni for hermes-omni)
docker compose --profile t3code --profile t3-hermes up -d
```

## Git: Forgejo and GitHub

- **Forgejo** ([svc/forgejo](../forgejo/README.md), profile `git`): `lab-t3code` signs T3 Code in as `t3code` (a token
  it makes with the bot's password; stored for `fj`, which T3's Forgejo provider drives, and handed to git by
  `lab-t3code git-credential` for that server only). Publish a project to Forgejo from T3, push, open and review pull
  requests. Repositories go to the `lab` organisation (the bot is in its `agents` team).
- **GitHub:** the token saved in T3's Settings > Source control (see above). Push mirrors in Forgejo keep a lab
  repository and a GitHub one in step.
- **Worktrees** live in `/work/.t3-worktrees` (`T3CODE_WORKTREES`, set when you have not picked a folder), so the
  Hermes coding agent and the sandbox see them at the same path, and T3's state volume stays out of their reach.

## Files

| File | What |
|---|---|
| `Dockerfile` | node 22 + T3 Code, Claude Code, Codex, OpenCode (pinned versions), git, docker CLI; T3's runtime baked in at the release's SHA256; runs as `t3` (uid 1000) |
| `lab-t3code` | entrypoint: writes the lab's instances (`omni-*`, `sbx-*`) into T3's settings, keeps yours, writes Codex's `config.toml`, starts `t3 serve` with pairing secrets filtered out and the console's status page on `:8098`; `instances` (dry run), `status`, `pair`, `ssh`, `hexstrike` |
| `hexstrike/kali-setup.sh` | what `lab-t3code hexstrike` prints for kali: HexStrike as a loopback service, one key that may only start its MCP client; `--remove` |
| `lab-hermes-acp` | T3's side of the Hermes bridge: the "Local command" of the `hermes-*` instances; maps the working directory for an agent in its own box |
| `hermes/hermes-acp-bridge` | the Hermes side (mounted into the Hermes containers, run by s6 from `hermes/services.d/t3-acp-bridge`): token, profile, `hermes acp`, git logins to tmpfs |
| `hermes/seed`, `hermes/seed.sh`, `hermes/gitconfig` | the `t3-hermes` agent's first-start config (OmniRoute), and git's credential store |
| `lab-gh` | installed as `gh`: signs the real `gh` in from the GitHub token saved in T3's Settings > Source control, else `GH_TOKEN`; prints nothing of it |
| `t3-sandbox` | the sandboxed instances' "Binary path": runs `claude` in a throwaway container on the sandbox daemon; `--prepare`, `--check` |
| `sandbox/Dockerfile` | the image a sandboxed session runs in |
| `tests/` | `run_tests.sh`: instances (Claude, Codex, OpenCode, Hermes), settings merge, built-ins off, hidden catalogs, the status page (no secret, read-only), the pinned runtime, pairing redaction, sandbox mounts and refusals (fake `t3`/`docker`); the Hermes bridge against a fake `hermes` (auth, profiles, cwd mapping, git logins); the Forgejo login against a mock Forgejo |

## Settings (`deploy/.env`)

| Variable | Default | What |
|---|---|---|
| `T3CODE_OMNIROUTE_KEY` | blank (no OmniRoute instances) | its own OmniRoute client key |
| `T3CODE_TIERS` | every tier the key may use | which tiers get an instance |
| `T3CODE_AGENTS` | `codex,opencode` | which other agents get an OmniRoute instance (`none`: Claude Code only) |
| `T3CODE_PUBLIC_URL` | `LAB_SCHEME://LAB_BIND:LAB_PORT_T3CODE` | the address pairing links name |
| `T3CODE_HEXSTRIKE` | blank (off) | kali's address: its HexStrike for `omni-t2-brain` |
| `LAB_PORT_T3CODE_SSH` | `2222` | SSH for *Open in VS Code* |
| `T3CODE_WORK_DIR` | volume `lab-t3code-work` | the projects |
| `T3CODE_SANDBOX_OMNIROUTE_URL` | `http://LAB_BIND:LAB_PORT_OMNIROUTE` | how a sandbox reaches OmniRoute |
| `T3CODE_MEM_LIMIT`, `T3_SANDBOX_MEM_LIMIT` | `4g`, `8g` | memory caps |
| `T3CODE_HERMES` | blank (none) | Hermes agents T3 drives: `code`, `omni` |
| `HERMES_OMNI_T3` | `0` | `1`: hermes-omni's bridge listens (for `T3CODE_HERMES=...,omni`) |
| `T3_HERMES_DASHBOARD_PASSWORD` | made by `gen-secrets.sh` | the Hermes coding agent's dashboard login (user `T3_HERMES_DASHBOARD_USER`, `lab`) |
| `HERMES_TAG`, `T3_HERMES_MEM_LIMIT` | `v0.23.5`, `4g` | the Hermes image (the same as hermes-omni's) and its memory cap |
| `T3CODE_FORGEJO_URL` | `LAB_SCHEME://LAB_BIND:LAB_PORT_FORGEJO` | the lab's Forgejo as T3 Code reaches it (`LAB_FORGEJO_PUBLIC_URL`, when set, is rewritten to it) |

State is in the `lab-t3code` volume: T3's database, paired devices, worktrees and the agents' Claude dirs. Its
`userdata/settings.json` holds the OmniRoute key (mode 600). Telemetry is off (`T3CODE_TELEMETRY_ENABLED=false`,
`DO_NOT_TRACK=1`).

## Notes

- Instances whose id starts with `omni-`, `sbx-` or `hermes-` are rewritten on every start. Add your own instances under other
  ids. A default model you choose yourself is kept.
- T3's provider check starts each agent but sends no prompt, so it costs nothing and reaches no model.
- **The runtime is pinned.** T3's npm launcher would download its 170 MB runtime into the state volume on first start,
  checked only against a sum file from the same release. The image carries it instead, verified against the pinned
  `T3_RUNTIME_SHA256`, and `lab-t3code` links the launcher's runtime path to it (`T3CODE_RELEASE_BASE_URL` points
  nowhere, so nothing is ever downloaded at run time). Bump `T3_VERSION` and `T3_RUNTIME_SHA256` together (from the
  release's `SHA256SUMS`).
- **The status page** (`:8098`, on the stack's network only, never published) answers `GET /status` and `/healthz`:
  instance ids, names, agents, models and T3's check results. No key, environment, pairing detail or project path.
  Its agents run in the same container and could answer in its place, so the console keeps only known fields and
  lengths, and builds its own link and pairing command.
- **Codex and OpenCode models** that T3 offers on its own (OpenAI's catalog for Codex) are hidden on the lab's
  instances once T3's first check has listed them: the key's fence refuses those names.
- The headless preview browser (T3's built-in browser for HTML previews) is not set up in the image.
- To update, bump the `ARG`s in the `Dockerfile` (and the runtime's hash) and rebuild. `t3 update` inside the
  container does not persist.

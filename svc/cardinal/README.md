# svc/cardinal: the lab's AI fixer

The cardinal is the AI that judges what the lab's detectors report and proposes how to fix it. It covers what labxdr
could not fix automatically ("Needs you: no automatic remedy"), Wazuh's alerts, fixes that failed or did not hold, and
fresh CVEs on software you run. It **never changes anything itself.** Every change it wants is a proposal that a human
approves in the lab console (or with ✅ in Discord for HIGH requests). The host's own agent then runs it, with a fixed,
undoable playbook. Afterwards the cardinal reports how the fix went, and the console offers a **Reverse** button.

```
labxdr review (manual / failed / still there) ─┐
labxdr findings (Wazuh rules, by host)        ─┼─► cases ─► verdict (OmniRoute tiers, cached) ─► tasks ─► console "Fixes (AI)"
cve-intel newest records × labxdr inventory   ─┘         (debloated)                            │
                                                                                                 └─► outbox.json ─► labxdr (re-validates, asks you)
                                                                                                                         └─► agent runs a fixed playbook
                                                                     result + re-check ◄─────────────────────────────────────┘
                                                                     └─► AI report on the task, one line in Discord; Reverse = roll-back + approve
```

## How a "can't fix automatically" alert gets fixed

1. **Read.** Each pass (every 15 min) reads three things.
   - labxdr's `/api/v1/review`, from which it takes:
     - every `manual` action (no playbook, no agent, or a `notify`);
     - every `failed` action;
     - every action that ran but whose finding is `still_present`.
   - labxdr's findings, for Wazuh's rule lines per host.
   - cve-intel's newest records, matched against labxdr's generated inventory (which software runs on which host).
2. **Build cases, without a model.**
   - One case per problem, not per host: "sshd PasswordAuthentication is enabled" on gpu1 and pve is one case.
   - CVE notices are grouped per piece of software.
   - At most two Wazuh rule lines ride along, and only on a case from the same host and subject. Example: rule 5710,
     sshd brute force, rides with the sshd case.
3. **Adjudicate.** Uncached cases are batched into one `plan` call, through OmniRoute. For each case the model says:
   - `fix`, `not_applicable` (a CVE matched only by name, or for another platform) or `watch`;
   - why, in at most 25 words, and the risk;
   - up to five concrete steps for a person;
   - optionally **one agent action** from the fixed menu below.
4. **Propose, or explain.**
   - If the action passes the same allowlists the agent enforces, it goes into the outbox as a `lab.action/1`
     proposal for each host the case covers. labxdr reads the outbox each cycle, validates it again (verb, playbook,
     host, contract, an id bound to the content) and asks you. A cardinal proposal is never auto-approved.
   - Otherwise the task shows the steps for you to do by hand, plus the reason the model's action was refused.
5. **Decide.** The console's **Fixes (AI)** page shows the case, the AI's verdict and steps, and each proposed change.
   - Tier-1 changes are approved with one click.
   - Tier-2 changes, and reversing them, ask for the admin password again (`approval.console_password_from_tier` in
     labxdr's own config file, which the console cannot change).
   - HIGH requests can also be approved with ✅ in Discord.
6. **Report.** When the agent has run the fix, the `fast` tier writes a two-sentence report from the agent's result and
   labxdr's re-check (`verify`: `ok` / `still_present`). The report appears on the task and as one Discord line. If no
   model answers, a plain report is used.
   - A fix that failed, or whose finding is still there, comes back as a new case with what the agent said.
   - **Reverse** asks labxdr for the roll-back and approves it in one step. The agent then restores what it recorded
     before the change.

The fixed menu of agent actions:

| Action | Tier |
|---|---|
| `file.chmod` (tighten only) | 1 |
| `container.restart` / `container.pause` | 1 |
| `container.stop`, `service.stop`, `host.update.security` (apt, security only) | 2 |
| `config.change`, playbook `sshd.dropin` (`PasswordAuthentication no`, `PermitRootLogin prohibit-password\|no`, `PermitEmptyPasswords no`) | 2 |
| `config.change`, playbook `win.firewall.restrict` (a port, remote IPs) | 2 |

Anything else, such as rebinding Elasticsearch or removing a docker.sock mount, stays a set of steps for you. A
shell command, a free-form edit or a delete cannot be expressed.

## Tokens: what keeps it cheap

- **Only what needs a person** reaches a model. Already-fixable proposals, obsolete ones and the cardinal's own never do.
- **Cases, not findings.** Problems are de-duplicated across hosts, and CVE notices are grouped per software.
- **Compact prompts.**
  - One line per case, with short ids (`c1`), bounded fields and pipe-separated text, inside `<data>`.
  - The system prompt is about 900 characters.
  - Up to four cases go into one call, with at most `max_input_chars` (5000) of user text.
- **Rules before models (0 tokens).**
  - A known remedy that a playbook expresses exactly (the sshd settings) is proposed without asking a model.
  - A CVE group whose every match names another platform or product (Azure, Android, Windows, RHEL, Tinyauth...) is
    `not_applicable`.
- **An output budget per batch.** Each case gets about 260 tokens, so a batch is never cut off mid-answer.
  `PROMPT_V` re-asks verdicts that were made under an older prompt.
- **Cached verdicts.** A case's fingerprint ignores pids, hit counts and times, so an unchanged case keeps its verdict
  for `cache_days` (7). A quiet pass makes **no model call** (this is tested).
- **Two-stage CVE check.**
  - A free word match against the inventory drops CVEs on software you don't run, and CVEs that the bridge already
    matched (`watched`).
  - Only the remaining candidates go to the `fast` tier, as one yes/no line each. Only a "yes" or "maybe" becomes a case.
- **Tiers.**
  - `fast` (`t0-fast`): relevance and reports.
  - `plan` (`t2-brain`): fix plans.
  - `escalate` (Claude Haiku through OmniRoute): only a HIGH case the local tiers failed on twice. The text is
    masked (home paths and IPs). At most `escalate_daily_calls` (6) a day.
- **Budgets.** At most `max_calls_per_pass` (8) model calls a pass. Token use per tier and day is shown in the console
  and exported to `/metrics`.

## Running it

It is the compose profile `cardinal` (also in `full`). It needs:

- `CARDINAL_READ_TOKEN` and `CARDINAL_OPS_TOKEN`: `./gen-secrets.sh` fills them.
- `CARDINAL_OMNIROUTE_KEY`: an OmniRoute client key that may use `t0-fast`, `t1-long`, `t2-brain` and `t3-haiku`.
- In labxdr's config file, `"cardinal": {"enabled": true, "inbox": "/var/lib/lab/cardinal/proposals.json"}`. It is set
  in `deploy/config/labxdr.config.json`.

```
cd deploy && ./gen-secrets.sh
$EDITOR .env                      # CARDINAL_OMNIROUTE_KEY=...
docker compose --profile cardinal up -d cardinal
docker compose up -d --force-recreate labxdr admin   # labxdr reads the outbox; the console shows Fixes (AI)
docker compose exec cardinal lab-cardinal check       # what is set (nothing contacted)
docker compose exec cardinal lab-cardinal tasks       # the task list in a terminal
```

Configuration: `deploy/config/cardinal.config.json` covers tiers, budgets, the fresh-CVE window and notifications.
Endpoints and keys live only there and in `.env`.

## API (no published port; the console reads it in-network)

| Route | Bearer | What |
|---|---|---|
| `GET /healthz` | none | liveness |
| `GET /metrics` | `CARDINAL_METRICS_TOKEN` if set | tasks by state, AI calls, tokens and failures per tier today, escalations left |
| `GET /api/v1/tasks` | `CARDINAL_READ_TOKEN` | every task, the last pass, AI use today, labxdr's password tier |
| `POST /api/v1/tasks/ID/dismiss\|restore\|refresh` | `CARDINAL_OPS_TOKEN` | hide a task (and withdraw its proposals at once), bring it back, ask the AI again |
| `POST /api/v1/proposals` | `CARDINAL_OPS_TOKEN` | a change someone asked the console's assistant for: `{host, verb, args, why, by, dry_run?}`. It goes through the same allowlists and guardrails, plus what that host's agent says it can do, and becomes one more proposal in the outbox (at most 10 open, 24 h). `dry_run` only checks. 422 = the guardrails refuse it |
| `POST /api/v1/cycle` | `CARDINAL_OPS_TOKEN` | a pass now |

There is no approve, reject, execute or command route, and a test fails if one appears.

## Security model

- **It proposes; labxdr asks; a human approves; the agent executes fixed playbooks.** The cardinal holds no labxdr ops
  token, no Discord token, no Docker access and no host credential.
- **Prompt injection is contained.** Host text is quoted as `<data>`. Whatever the model answers, the only thing it can
  produce is an entry from the menu above, checked three times: by the cardinal, by labxdr and by the agent.
- **Hard guardrails** ([`guard.py`](cardinal/guard.py)): plain rules, no model and no setting. Even inside the menu, an AI may
  not stop what a client is reached through or protected by (SSH, network, DNS, firewall, login, storage, Docker, monitoring,
  Proxmox, the lab itself), set a file mode that locks its owner or a service out, or narrow a Windows remote-access port.
  labxdr applies the same file again to whatever it reads from the outbox, and the console to what its assistant suggests
  approving; the core test fails if the copies differ. After an edit:
  `cp svc/cardinal/cardinal/guard.py svc/xdr/labxdr/guard.py && cp svc/cardinal/cardinal/guard.py svc/admin/admin/guard.py`.
- **The outbox is a single file** that the cardinal writes and labxdr reads through a read-only mount. A malformed file
  never fails a labxdr cycle; refusals are logged once.
- **Chat is notify-only.** Messages go through labxdr's alert relay (`receiver: cardinal`), and decisions stay in the
  console.

## Tests

`bash tests/run_tests.sh cardinal` runs about 5 seconds of tests against fakes of labxdr, cve-intel and OmniRoute.
They cover:

- case building, CVE grouping, Wazuh context and the inventory prefilter;
- the action allowlists and the guardrails; changes asked for through the console;
- a full pass: tiers, batching, cache, outbox, chat;
- the life cycle: waiting, done, reported, reversed and resolved;
- escalation (HIGH only, after two failures, masked, capped) and the call budget;
- the HTTP API, and state surviving a restart.

labxdr's side (outbox validation, never auto-approved, withdrawn, the password tier) is in `svc/xdr/tests/test_xdr.py`
(`CardinalInbox`, `AdminPanel`). The console's side (password only where labxdr asks, one-click reverse, the Fixes
page) is in `svc/admin/tests/test_admin.py` (`Decisions`).

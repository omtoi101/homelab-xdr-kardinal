# Wazuh

Wazuh detects; the lab decides. labxdr **reads** what Wazuh found and puts it beside its own findings, in the console you
approve from. It writes nothing to Wazuh, and nothing runs through Wazuh's active response on the lab's behalf.

```
wazuh-agent (every host) --1514--> Wazuh manager --> indexer :9200 <-- read-only, polled -- labxdr --> findings, proposals --> console
labagent    (every host) --poll--> labxdr
            (reports its local wazuh-agent's health and identity in the poll it already makes)
```

## Connect it

You need a running Wazuh 4.x. No Wazuh yet? Follow its own [Docker guide](https://documentation.wazuh.com/current/deployment-options/docker/index.html)
(the *single-node* setup is enough for a homelab) and change its default passwords. Its dashboard takes port 443. The agent
health part works without any of the steps below; reading alerts needs them all.

1. **Two read-only users.**
   - Indexer (Wazuh dashboard, *Indexer management -> Security*): a role with `read` and `search` on
     `wazuh-alerts-4.x-*` and `wazuh-states-vulnerabilities-*`, mapped to a user `labxdr-ro`.
   - Manager API (*Server management -> Security*): a user `labxdr-ro` with the built-in `readonly` role.
2. **Their passwords and the CA.** Put each password in its own file in `deploy/secrets/`: `wazuh_indexer_password`
   and `wazuh_api_password` (mode 644; the directory itself is 0700). Find Wazuh's root certificate, `root-ca.pem`
   (wazuh-docker: `config/wazuh_indexer_ssl_certs/root-ca.pem`).
3. **`deploy/.env`:**
   ```ini
   COMPOSE_FILE=docker-compose.yml:docker-compose.wazuh.yml
   LAB_WAZUH_CA=/path/to/root-ca.pem
   LAB_WAZUH_INDEXER_IP=192.168.1.10
   LAB_WAZUH_MANAGER_IP=192.168.1.10
   LABXDR_CONFIG_FILE=./config/labxdr.local.json
   ```
4. **`deploy/config/labxdr.local.json`** (a copy of `labxdr.config.json`), section `wazuh`:
   ```json
   "wazuh": {
     "alerts": true,
     "indexer_url": "https://wazuh1.indexer:9200", "user": "labxdr-ro",
     "manager_url": "https://wazuh.master:55000", "api_user": "labxdr-ro",
     "dashboard_url": "https://wazuh.home.lan"
   }
   ```
   These names are wazuh-docker's *multi-node* ones. For *single-node* use `https://wazuh.indexer:9200` and
   `https://wazuh.manager:55000`, and set `LAB_WAZUH_NETWORK=single-node_default` in `.env` if you use the `https` profile.
   TLS checks the name, so use the one in the indexer's certificate; the two `_IP` variables map it to an address. If the
   manager API has its own self-signed certificate, pin it with `api_cert_sha256`.
5. `docker compose up -d`, then *Settings -> Threat detection -> Read Wazuh's alerts* in the console if it is not on yet.
6. **Firewall `:9200` and `:55000`** to the lab server only.

Agents enrolled from the console get a Wazuh agent too, pinned to your manager's version. One that is already there is
kept as it is ([svc/xdr/README.md](../svc/xdr/README.md#install)).

## What you get

| Setting (`wazuh.*`) | Default | Meaning |
|---|---|---|
| `enabled` | on | report a stopped or disconnected Wazuh agent as a finding |
| `expect_on` | `[]` | hosts that must run one; `["*"]` for all: a missing agent is then a finding |
| `alerts` | off | read the indexer |
| `min_level` | 7 | levels 7-9 are LOW, 10-11 MED, 12 and up HIGH |
| `quiet_hours` | 24 | a rule without a new hit for this long is resolved |
| `poll_minutes` | 5 | one bounded search per poll |
| `devices` | on | agents that are not lab hosts (a phone, a laptop) get findings under their own name |
| `aliases` | `{}` | Wazuh agent name -> lab host, only when the two cannot be matched by themselves |
| `lab_hosts` | `[]` | hosts to treat as the lab's own without a lab agent |

- One finding per host and rule, with a count, not one per alert.
- The same ATT&CK technique seen by Wazuh and by the lab's own detection within ten minutes is one finding naming both.
  Getting in, then persistence, then impact on one host is raised as a chain.
- Proposals use the existing playbooks and the normal approval. Anything without a safe fix goes to *Needs you* with
  Wazuh's description.
- Every six hours each host's Wazuh vulnerabilities are compared with cve-intel's matches (`lab_vuln_compare`).

## What is never read or kept

From an alert: the rule id, level, groups, ATT&CK ids, description, agent name and time. Never the log line, `data.*`,
file paths, command lines or addresses. Endpoints, users and the CA are in the config file only: the console cannot
change them, and TLS verification has no off switch.

# Install

## Before you start

| | Needed |
|---|---|
| Server | Linux, x86-64 or ARM64. ARM64 is untested |
| Memory | 4 GB, 8 GB with AI. The model itself runs elsewhere or needs its own |
| Disk | 15 GB free, more for backups |
| Software | Docker Engine with the compose plugin, and `curl`; `git` to build from source. The set-up uses Python 3.8+, from a container when the server has none |
| Your user | may use Docker (`docker info` works without `sudo`) |
| Free ports | 80, 443, 8090, 8787, 3000, and for HTTPS 18787, 18110, 18095, 30128; 8110 with backups; 20128 with AI; 8091 with the start page; on 127.0.0.1: 9090, 3100, and 9093 with alerts |
| Clients | Linux with systemd, Proxmox, or Windows 10/11 |

Install Docker with [its own instructions](https://docs.docker.com/engine/install/). To let your user use it:
`sudo usermod -aG docker "$USER"`, then log out and in. That group is as powerful as root.

`./install.sh --check` tells you what is missing.

## Install

```bash
curl -fsSL https://github.com/omtoi101/homelab-xdr-kardinal/releases/download/v0.1.0-beta.3/get.sh | bash
```

`get.sh` downloads the release, checks its SHA-256 and unpacks it into `./homelab-xdr-kardinal` (`LAB_DIR` picks another
place). Then it runs `./install.sh`, which downloads the ready-made images. By hand: take the `.tar.gz` and `SHA256SUMS` from the
[releases page](https://github.com/omtoi101/homelab-xdr-kardinal/releases), run `sha256sum -c --ignore-missing SHA256SUMS`, unpack, run
`./install.sh`.

An AI agent can do all of this for you: [the prompt](AGENT-INSTALL.md).

**From source.** This builds every image on your server, which takes several minutes and is the way for ARM64 when a release
has no image for it:

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal
cd homelab-xdr-kardinal
./install.sh --build
```

Without questions, for example with everything on (in the unpacked directory):

```bash
read -rs LAB_LLM_KEY && export LAB_LLM_KEY      # only if your model server wants a key
./install.sh --yes --bind 192.168.1.10 --with cve,backup,alerts,ai --llm http://192.168.1.20:8080/v1
```

`--bind` is the server's own LAN or VPN address. Set it right before you add hosts: they are told to connect there. Running
`./install.sh` again is safe. It keeps every setting and password, and `--with` adds parts.

## Credentials

**Made for you.** Nothing has a default password. Show them with `./install.sh --passwords`.

| What | User | Kept in |
|---|---|---|
| Console | `admin` | `deploy/secrets/admin_password` (its hash is in `deploy/.env`) |
| Grafana | `admin` | `deploy/.env`, `GRAFANA_ADMIN_PASSWORD` |
| OmniRoute, with AI | none | `deploy/secrets/omniroute_password` |
| Tokens between the services | | `deploy/.env` and `deploy/secrets/`; you never type them |
| Each host's key and its backup password | | the `lab_labxdr-data` Docker volume |

**Back up `deploy/.env`, `deploy/secrets/` and the `lab_labxdr-data` volume.** Without that volume you cannot open your hosts'
backups ([how](../deploy/README.md#4-day-to-day)).

**Yours to bring.** All are optional. They go in `deploy/.env`; run `cd deploy && docker compose up -d` afterwards.

| For | What you need | Setting |
|---|---|---|
| AI | an OpenAI-compatible model server and its key, if it has one | `--llm`, `LAB_LLM_KEY` (below) |
| AI | a Claude **API key** from [console.anthropic.com](https://console.anthropic.com) (paid) | `ANTHROPIC_API_KEY` (below) |
| Wazuh | two read-only Wazuh users and its root certificate | [WAZUH.md](WAZUH.md) |
| More CVE sources | a GitHub token with no permissions; a free [NVD key](https://nvd.nist.gov/developers/request-an-api-key) | `CVE_GITHUB_TOKEN`, `NVD_API_KEY` |
| Notifications | a Discord or Slack bot token, the channel and your user id | [QUICKSTART.md](QUICKSTART.md#4-the-discord-bot-or-slack) |
| Checking flagged files | VirusTotal and abuse.ch keys; only a file's hash is sent | `LABXDR_VT_KEY`, `LABXDR_ABUSECH_KEY` |

**Changing a password**
- Console: in `deploy/`, run `docker compose run --rm admin lab-admin hash-password`, put the result in
  `LAB_ADMIN_PASSWORD_HASH`, run `docker compose up -d admin`, and delete `secrets/admin_password`, which is now out of date.
- Grafana: change it in Grafana. The value in `.env` is only used the first time it starts.

## AI

You need one of these, or both:

- **Your own model server**: llama.cpp, Ollama, vLLM, LM Studio or anything else with an OpenAI-compatible API. This is what
  plans the fixes. Nothing leaves your network.
- **A Claude API key.** On its own it covers less: the AI fixer turns to Claude only for a HIGH problem that your own model has failed
  on twice, a few times a day at most. The XDR's notes can use it once you switch it on in the console's settings.

Add it to an existing installation the same way:

```bash
./install.sh --with ai --llm http://192.168.1.20:8080/v1
```

- `--model NAME` picks one when the server has several. For Ollama the address is `http://HOST:11434/v1`.
- A model on the same machine must listen on more than `127.0.0.1`: containers reach it through Docker's own network. Use a
  firewall or a key so that the rest of the LAN cannot.
- To use several servers, or change the model later: [svc/gateway/README.md](../svc/gateway/README.md).

## Trust the certificate

Everything that leaves the server is encrypted, with certificates from the lab's own authority (Caddy makes it on the first
start; nothing leaves your network). A browser warns until the device trusts it:

| Device | How |
|---|---|
| A host with the lab agent | by itself, when it is added or updates itself. `--no-system-ca` on its line leaves the system alone |
| Another Linux device | the line under *Trust this lab's certificate* on **Hosts > Add client**, or from `docker compose exec labxdr lab-xdr trust-command` in `deploy/` |
| Windows | open `http://SERVER/lab-ca.crt`, compare the fingerprint, then as administrator: `certutil -addstore Root lab-ca.crt` |
| macOS, phone | open `http://SERVER/lab-ca.crt`, compare the fingerprint, install it as a certificate authority in the settings |

The fingerprint to compare is on *Add client* and from `./lab-ca.sh fingerprint` in `deploy/`. Trusting an authority means: whoever
holds its private key can imitate any website to that device. The key stays in the server's `caddy-data` volume. Back that
volume up: if it is lost, run the update line once on every client.

## Start page

One page with every service in your lab, each with a live up or down light:

```bash
./install.sh --with home
```

Open `https://SERVER:8091`. Services on your hosts appear by themselves after each host's first audit. It has **no login**, so
anyone on your network can see the list. For machines without an agent, set `LAB_HOME_SCAN=192.168.1.0/24` (your network) in
`deploy/.env` and run `./install.sh` again. Adding, renaming and hiding: [svc/homepage/README.md](../svc/homepage/README.md).

## Add your hosts

In the console: **Hosts > Add client**, name the machine, choose its system, and paste the line it gives you there. It works once, for an hour. It
installs what is missing and starts the agent. The host appears within a minute.

Once your hosts have reported, run `cd deploy && docker compose restart cve-intel`, so CVE detection watches the software
they really run.

### Windows

The same page has a line for Windows 10 and 11: choose *Windows*, create the command, then right-click Start, open **Terminal
(Admin)** or **Windows PowerShell (Admin)**, and paste it. Nothing has to be installed first: the agent brings its own Python
(the official build, its checksum pinned) and keeps everything in `C:\ProgramData\labagent`, which only SYSTEM and
administrators can open. The PC also trusts the lab's certificate from then on.

A Windows client does **not** update itself: after you update the lab, paste the Windows line under *Update or repair a client*.

To remove it, as administrator:

```powershell
Stop-ScheduledTask labagent; Unregister-ScheduledTask labagent -Confirm:$false; Remove-Item -Recurse -Force C:\ProgramData\labagent
```

The lab's certificate stays trusted; to end that too, run `certlm.msc` and delete *Caddy Local Authority* under *Trusted Root
Certification Authorities*.

## Update

In `deploy/`:

```bash
docker compose pull && docker compose up -d
```

That fetches the newest beta of the lab's images, and newer builds of any third-party image whose tag moves (OmniRoute, unless you
set `OMNIROUTE_TAG`). To stay on one release, set `LAB_IMAGE_TAG`, for example to `v0.1.0-beta.3`, in `deploy/.env`.

The compose file and the configuration come with the download, not the images. When a release's notes say they changed, run
that release's `get.sh` line again from the same place. It keeps your settings, passwords and data; a file in
`deploy/config/` that you changed stays, with the new one beside it as `.new`.

Built from source: `git pull && ./install.sh`. It remembers `--build`.

Linux agents then update themselves. Back up first: this is a beta. On Windows, paste the update line from *Hosts > Add client*.

## Remove

In `deploy/`:

```bash
docker compose --profile '*' down        # stops it and keeps all data
docker compose --profile '*' down -v     # also DELETES all data: history, host keys, backups in its volume
```

On a Linux client: `sudo systemctl disable --now labagent`, then delete `/opt/labagent` and `/etc/labagent`.

## When something fails

| You see | Do |
|---|---|
| *this user cannot use Docker* | start Docker, join the `docker` group, log out and in |
| *port ... is in use* | set the `LAB_PORT_...` it names to a free number in `deploy/.env`, run `./install.sh` again |
| *a compose project called 'lab' already runs* | another copy is on this machine: use that one, or do what the message says |
| *an image could not be downloaded* | no internet, a full disk, or no image for this processor: then build from source |
| *an image did not build* | usually no internet or a full disk. Run `docker compose build` in `deploy/` to see it all |
| *not healthy after 4 minutes* | `docker compose ps`, then `docker compose logs NAME`, in `deploy/` |
| *the model server did not name a model* | check its address and key, or name one with `--model` |
| the console does not open from another machine | `LAB_BIND` in `deploy/.env` must be the server's LAN address, and its firewall must allow 443 |
| the browser warns about the certificate | that device does not trust the lab yet: [Trust the certificate](#trust-the-certificate) |
| *is not encrypted: agents connect over HTTPS only* | an installation from before HTTPS: run `./install.sh` again |
| a client shows *refused: not on HTTPS* | run the update line from *Hosts > Add client* on it, once |
| a host never appears | on the host: `journalctl -u labagent -n 50`. It must reach the server on 18787, with the right time |

More: [deploy/README.md](../deploy/README.md#troubleshooting).

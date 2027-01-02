# Let your AI agent install it

Any coding agent that can run commands on your server (Claude Code, Codex, OpenCode, ...) can do the installation. The
server needs Docker with its compose plugin, `curl`, and a user who may use Docker. Nothing else, and no `sudo`.

Start the agent **on the server**, as that user, and paste this:

```text
Install Homelab XDR Kardinal on this machine for me.

1. Read https://raw.githubusercontent.com/omtoi101/homelab-xdr-kardinal/main/docs/INSTALL.md first.
2. Check, without changing anything: `docker info` and `docker compose version` work without sudo, 4 GB of memory, 15 GB of
   free disk, and `docker ps -a --filter label=com.docker.compose.project=lab` is empty. If something is missing, or a
   project called "lab" already exists, stop and tell me. Do not install packages or change groups yourself.
3. Find this machine's LAN or VPN address. Ask me, in one message:
   - whether that is the address my other machines should use (never 0.0.0.0 or a public address);
   - which parts I want: cve (CVE detection), backup (backup server), alerts (alert messages). Default: all three;
   - whether I have an OpenAI-compatible model server for the AI part, and its URL. Default: no AI.
   Do not ask me for a password or an API key. If the model server needs a key, tell me to run the installer myself.
4. In my home directory, download and read the script, then run it with my answers:
     curl -fsSLo get.sh https://github.com/omtoi101/homelab-xdr-kardinal/releases/download/v0.1.0-beta.4/get.sh
     bash get.sh --yes --bind ADDRESS --with cve,backup,alerts
   With AI, add ",ai" to the parts and: --llm URL
   It downloads ready-made images, makes every password and waits until everything is healthy.
5. If it fails, show me its message and look it up under "When something fails" in INSTALL.md. Change deploy/.env only
   for what the message names (for example a port in use). Never delete a volume, a container or a file you did not make.
6. Check: `docker compose ps` in homelab-xdr-kardinal/deploy shows every service running, and
   `curl -fsSLk https://ADDRESS:8090/healthz` answers.
7. Tell me the addresses, the line the installer printed for trusting the certificate, and that `./install.sh --passwords`
   shows my logins. Do not run that yourself, and do not open, print or copy deploy/.env or deploy/secrets/: they hold my
   passwords.
   Then tell me the next step: Hosts > Add client in the console.
```

## What to know

- Membership of the `docker` group is as powerful as root. An agent that may use Docker can change anything on that machine.
- The agent only installs. Afterwards every change to a host still waits for you in the console, behind your password.
- Prefer to do it yourself? It is [one line](INSTALL.md#install).

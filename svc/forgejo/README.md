# svc/forgejo: the lab's own git server

[Forgejo](https://forgejo.org) (GPL), the self-hosted git forge, on its long-term-support line (15.x), rootless, with
SQLite. It runs in the [`deploy/`](../../deploy/README.md) stack under the profile `git` (part of `full`), and you turn
it on and off in the lab console (**Services**). It is where T3 Code's agents push their work, open pull requests and
keep repositories that should not leave the lab. GitHub stays one click away: mirror a repository there or from there.

## Turn it on

```bash
cd deploy
./gen-secrets.sh                      # once: FORGEJO_SECRET_KEY, secrets/forgejo_admin_password, forgejo_t3code_password
docker compose --profile git up -d forgejo
```

Open `http://LAB_BIND:3001` (`LAB_PORT_FORGEJO`; behind a proxy, e.g. `https://git.home.lan`) and sign in as **`labadmin`** (`LAB_FORGEJO_ADMIN`) with the
password in `deploy/secrets/forgejo_admin_password`. The console's **Coding (T3)** page links to it.

## What `lab-forgejo` sets up

[`lab-forgejo`](lab-forgejo) is the service's command. It starts Forgejo, waits for it, then on every start makes sure
of three things (each once; a restart changes nothing):

| | |
|---|---|
| your admin account | `LAB_FORGEJO_ADMIN` (default `labadmin`), password from `secrets/forgejo_admin_password` |
| T3 Code's bot | `t3code`, not an admin, password from `secrets/forgejo_t3code_password` |
| the `lab` organisation | private; its team `agents` (write, every repository of `lab`) holds the bot |

Passwords follow their files: replace a file and restart Forgejo to rotate one. Nothing secret is printed. It
refuses to start without `FORGEJO_SECRET_KEY` (made by `gen-secrets.sh`).

## Locked down

- Sign-up is off, and every page and API call needs a login (`REQUIRE_SIGNIN_VIEW`). New repositories are private.
- https only: SSH is off (no keys to manage; agents use tokens). One port, on `LAB_BIND`.
- Read-only root filesystem, every capability dropped, `no-new-privileges`, pid and memory limits.
- No Docker socket. Its data (repositories, database, `app.ini`) is the volume `lab-forgejo`.

## With T3 Code and Hermes

T3 Code signs in as `t3code` on its own (svc/t3code): `lab-t3code` asks Forgejo for a token with the bot's password
(scopes `write:repository`, `write:issue`, `write:user`, `write:organization`, `read:misc`: no admin scope; in `lab` its team decides what it may do: write, not owner), stores it
for T3's Forgejo provider (`fj`, forgejo-cli) and answers git's credential requests for this server only. So in T3:
publish a project to Forgejo, push, open and review pull requests. The Hermes coding agent gets the same login for its
sessions (written to a tmpfs file in its container, never its environment). Repositories T3 Code makes under `lab` are
yours to see and change as the admin.

T3 matches a repository to its server by the remote's host: `T3CODE_FORGEJO_URL`, by default
`LAB_SCHEME://LAB_BIND:LAB_PORT_FORGEJO`. Your browser and clone URLs use Forgejo's `ROOT_URL`, the same address unless
`LAB_FORGEJO_PUBLIC_URL` names another: git in T3 Code and Hermes then rewrites that one
to the direct address, so they need neither the other proxy nor its CA.

## GitHub

Per repository, in Forgejo: **Settings > Repository > Mirror settings**.

- **Push mirror** (Forgejo to GitHub): the GitHub repository's https URL, your GitHub user and a fine-grained token
  with Contents: read/write on that repository. Forgejo pushes on every push and on a timer.
- **Pull mirror** (GitHub to Forgejo): **New migration > GitHub**, tick "This repository will be a mirror".

## Files

| Path | What |
|---|---|
| `lab-forgejo` | the service's command: Forgejo, then the accounts, the organisation and the team |
| `tests/` | `bash tests/run_tests.sh forgejo`: hardening and secrets statically; with Docker and the image, the real Forgejo once (accounts, team, login-only, restart) |

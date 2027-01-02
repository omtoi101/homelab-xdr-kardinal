# Start page

One page with every service in your lab and whether it is up. It fills itself. Opt-in: `./install.sh --with home`, or add
`home` to `COMPOSE_PROFILES` in `deploy/.env`, then open `https://LAB_BIND:8091`.

**It has no login.** Anyone who can open the port sees service names, addresses, up/down states and, unless you switch it off, the
hosts' load. Nothing on it can change anything, and findings never appear on it.

## Where the services come from

| Source | What it adds |
|---|---|
| The lab itself | the console, Grafana and the other parts you turned on |
| Your hosts | the agent's audit lists each host's open ports. A port that answers with a web page becomes a tile. Loopback ports are left out |
| A network scan, **off by default** | the same for machines without an agent: `LAB_HOME_SCAN=192.168.1.0/24` in `deploy/.env`. Once a day it opens a connection to about 60 ports of every address, which Wazuh or a firewall may report. Private networks only, at most 1024 addresses |
| You | anything else: the settings file below, or *Customize > My links* for this browser only |

About 100 common apps get their name, group and, for some, their icon from [`homepage/catalog.json`](homepage/catalog.json), by container
image or page title. Other pages keep their own title, under *Other*.

A new service shows up after its host's next audit (*Audit now* in the console starts one). One that is gone stays for a
week, shown as down. Names for a container's port need the current agent and, on the host, Docker; without them the page's title decides.

## Settings

In the browser, *Customize* sets the look, order, pins and hidden tiles. That is kept in this browser; *Export* moves it to another.

For everyone, there is one file. Copy `deploy/config/homepage.config.json` to `homepage.local.json` beside it, set
`LAB_HOME_CONFIG_FILE=./config/homepage.local.json` in `deploy/.env`, edit the copy, then in `deploy/` run
`docker compose up -d --force-recreate homepage`. For example:

```json
{
  "title": "Our lab",
  "services": [
    {"name": "Router", "url": "http://192.168.1.1", "group": "Network"},
    {"name": "Films", "url": "https://films.home.lan", "group": "Media", "icon": "jellyfin", "description": "Films and series"}
  ],
  "change": {
    "homeserver:3000": {"name": "Notes", "url": "https://notes.home.lan"}
  },
  "hide": ["desktop", "homeserver:9000"]
}
```

A found service's id (`homeserver:3000`) is in its details: click its light. A mistake in the file never takes the page
down: the page shows what is wrong and uses the defaults.

| Setting | Default | |
|---|---|---|
| `title` | `Home` | |
| `services` | none | your own: `name`, `url`, and optionally `group`, `icon`, `description`, `check` (`false`, or another URL to check) |
| `change` | none | by id: another `name`, `url` (such as its name behind your proxy), `group`, `icon` or `description` |
| `hide` | none | ids, or whole hosts |
| `group_by` | `kind` | or `host` |
| `unknown` | `true` | list pages the catalogue does not know |
| `detect` | `true` | list what the agents report |
| `machines` | `true` | the hosts' load, memory and disks |
| `keep_days` | `7` | how long a service that is gone stays |
| `search` | DuckDuckGo | a search address the words are added to, such as `https://searxng.home.lan/search?q=` |
| `setup` | none | an exported browser setup, used by every browser that has none of its own |
| `scan` | off | `networks` (`LAB_HOME_SCAN` wins), `every_hours` (24), extra `ports` |
| `icons_from_cdn` | `false` | fetch missing icons from cdn.jsdelivr.net, which then learns which apps you run. Off: a letter instead |

An `icon` is a file name in [`web/icons`](web/icons) without its ending, or a URL.

It answers to addresses and to local names (`home.lan`, `*.local`, `*.home.arpa`). For any other name behind your own proxy, set
`LAB_HOME_PUBLIC_URL`. With profile `https` it is at `https://LAB_BIND:8091`, and at `home.` under `LAB_TLS_DOMAIN`.

## How it looks at a port

One plain `GET /` to the host's own private address, without any credential, 64 kB and a few seconds at most, no redirect to another
machine. Ports that are never web pages (databases, mail, printers, SSH) are skipped. A certificate is not checked,
since home servers sign their own and nothing secret is sent.

## Tests

`bash tests/run_tests.sh`. The browser tests need `npm i --no-save playwright-core` here and Chromium (`CHROMIUM=/path`).
Preview: `LAB_HOME_DATA=/tmp python3 lab-homepage`, then http://127.0.0.1:8091.

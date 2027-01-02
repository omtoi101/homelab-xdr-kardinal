# Contributing

Bug reports, ideas and pull requests are welcome. For a larger change, open an issue first, so that nobody builds something
that does not fit.

## Set up

Python 3.8+ and bash run nearly everything; Docker is for the stack itself.

```bash
git clone https://github.com/omtoi101/homelab-xdr-kardinal && cd homelab-xdr-kardinal
python3 svc/admin/demo.py          # the console on a made-up lab, to see a page change at once
```

## Test

```bash
bash tests/run_tests.sh            # core: contracts, bridge, cross-service rules (seconds)
bash tests/run_tests.sh xdr        # one service; `all` runs everything
bash deploy/smoke.sh               # the real stack as an isolated copy (needs Docker)
bash scripts/release-check.sh      # nothing personal or secret in the tree
```

`svc/cve-intel` has its own requirements ([how](svc/cve-intel/README.md)). A change to the console also needs the browser and
accessibility tests, and new pictures when it looks different:

```bash
npm i --no-save playwright-core axe-core
node svc/admin/tests/browser.mjs
node svc/admin/tests/screenshots.mjs
```

## The rules that matter most

[CLAUDE.md](CLAUDE.md) has them all, for people and coding agents alike. In short:

- **A person approves every change to a host.** No new way to approve, no free-form command, no setting that loosens either.
- **Premade tools first.** This repository is the glue: Python's standard library and bash.
- **Services exchange JSON documents**, described in [`contracts/`](contracts/README.md), and never import each other.
- **Nothing personal in the tree.** Use the example lab (`homeserver`, `gpu1`, `192.168.1.0/24`) in code, tests and docs.
- **The console stays accessible:** WCAG 2.2 AA on every page.

## Pull requests

Branch from `main`, keep it to one subject, say what changes for the user, and name the tests you ran. What you contribute is
under the project's licence, [AGPL-3.0](LICENSE).

Found a security hole? Please [report it privately](SECURITY.md#reporting-a-problem), not in an issue.

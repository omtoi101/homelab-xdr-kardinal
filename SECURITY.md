# Security

## What you are trusting

- **The server.** Agents run as root on your hosts and, by default, update themselves from the server's `labxdr` image. Whoever
  controls the server or that image can run code on those hosts. Unless you build it yourself, the image comes from this
  project's registry on ghcr.io, when you run `docker compose pull`; `LAB_IMAGE_TAG` pins a release. Add a host with
  `--no-auto-update` if you do not want that.
- **The console password.** It approves changes. Impactful ones ask for it again.
- **Your model.** With AI on, findings, redacted, go to the model server you name. Claude is used only with your API key, and
  home paths and addresses are masked first. A model can only propose from a fixed list; it cannot approve or run anything.

Keep the stack on a LAN or VPN. The web pages and the agents' connection are plain HTTP unless you turn on
[HTTPS](deploy/README.md#https); agents use HTTPS only, and their requests are signed as well. The full model is in
[deploy/README.md](deploy/README.md#security-model).

## Reporting a problem

This is beta software, and only the latest version gets fixes. Please report a vulnerability privately with **Security > Report a
vulnerability** on this repository, not in a public issue. Leave passwords, tokens and raw audit reports out of any report.

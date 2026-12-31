# lab-t3code: T3 Code (https://t3.codes, MIT) as a headless server, with the coding-agent CLIs it drives.
# The server and the agents run as the unprivileged user `t3`; nothing here can reach the host's Docker.
# The optional per-session sandbox talks to a separate Docker-in-Docker daemon (compose profile t3-sandbox).
FROM node:22-trixie-slim

ARG T3_VERSION=0.1.17
ARG CLAUDE_CODE_VERSION=2.1.353
ARG CODEX_VERSION=0.179.0
ARG OPENCODE_VERSION=1.19.6
# T3's npm launcher downloads its runtime on first start into the writable state volume, checked only against a sum
# file from the same release. The lab bakes it into the image instead, at a pinned hash (the release's SHA256SUMS):
# lab-t3code links the launcher's runtime path to it, so nothing executable is downloaded or writable at run time.
ARG T3_RUNTIME_SHA256=bf4f5fb427ccc44d980f67884252febc8f34f5902ac07734c1cac2b2b33f332e
# GitHub CLI for the agents and T3's terminal, from its release at a pinned hash (cli/cli's checksums.txt).
ARG GH_VERSION=2.108.0
ARG GH_SHA256=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
# forgejo-cli (`fj`), which T3's Forgejo provider drives for the lab's git server. Codeberg publishes no sums file for
# it: the hash is the release tarball's, taken when it was pinned (v0.7.0, 2026-10-16).
ARG FJ_VERSION=0.7.0
ARG FJ_SHA256=6803c12eed17bfadb40ba95da2a6ab58f9b4a7dc10eabfe3512fce7e2fe6216f

# git/ssh for the agents' repos and worktrees; openssh-server for T3's "Open in VS Code" (it runs as `t3`, with a host key
# made on first start: the package's own are removed); ripgrep for Claude Code's search; docker-cli only for the sandbox wrapper.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssh-client openssh-server ripgrep python3 \
      procps less jq curl docker-cli qrencode \
 && rm -f /etc/ssh/ssh_host_* && rm -rf /var/lib/apt/lists/*

RUN npm install -g --no-audit --no-fund \
      "t3@${T3_VERSION}" "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
      "@openai/codex@${CODEX_VERSION}" "opencode-ai@${OPENCODE_VERSION}" \
 && npm cache clean --force

RUN curl -fsSL -o /tmp/t3.tgz \
      "https://github.com/pingdotgg/t3code/releases/download/v${T3_VERSION}/t3-${T3_VERSION}-linux-x64.tar.gz" \
 && echo "${T3_RUNTIME_SHA256}  /tmp/t3.tgz" | sha256sum -c - \
 && mkdir -p /opt/t3code/runtime && tar -xzf /tmp/t3.tgz -C /opt/t3code/runtime --strip-components=1 && rm /tmp/t3.tgz \
 && /opt/t3code/runtime/t3 --version >/dev/null \
 && printf '%s\n' "${T3_VERSION}" > /opt/t3code/runtime/.install-complete

# gh signs in from GH_TOKEN (T3CODE_GH_TOKEN in .env) or else the token saved in T3's Settings > Source control (the
# lab-gh wrapper), never a login of its own; git uses it for https pushes to GitHub through gh's credential helper.
RUN curl -fsSL -o /tmp/gh.tgz \
      "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
 && echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gh.tgz -C /tmp && install -D -m 755 "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/lib/gh/gh \
 && rm -rf /tmp/gh.tgz "/tmp/gh_${GH_VERSION}_linux_amd64" && /usr/local/lib/gh/gh --version >/dev/null \
 && git config --system credential.https://github.com.helper '' \
 && git config --system --add credential.https://github.com.helper '!/usr/local/bin/gh auth git-credential' \
 && git config --system credential.https://gist.github.com.helper '' \
 && git config --system --add credential.https://gist.github.com.helper '!/usr/local/bin/gh auth git-credential'

RUN curl -fsSL -o /tmp/fj.tgz \
      "https://codeberg.org/forgejo-contrib/forgejo-cli/releases/download/v${FJ_VERSION}/forgejo-cli-x86_64-linux.tar.gz" \
 && echo "${FJ_SHA256}  /tmp/fj.tgz" | sha256sum -c - \
 && tar -xzf /tmp/fj.tgz -C /usr/local/bin fj && chmod 755 /usr/local/bin/fj && rm /tmp/fj.tgz \
 && fj version >/dev/null

# node's image ships user `node` (uid 1000); the agents run as `t3` with the same uid, so files on the volumes stay
# owned by one user whichever side (server, sandbox) wrote them.
RUN usermod -l t3 -d /var/lib/t3code/home node && groupmod -n t3 node \
 && mkdir -p /var/lib/t3code /work && chown t3:t3 /var/lib/t3code /work

COPY lab-t3code t3-sandbox /usr/local/bin/
COPY lab-gh /usr/local/bin/gh
COPY lab-hermes-acp /usr/local/bin/lab-hermes-acp
COPY sandbox/ /usr/local/share/lab-t3code/sandbox/
COPY hexstrike/kali-setup.sh /usr/local/share/lab-t3code/kali-setup.sh
RUN chmod 755 /usr/local/bin/lab-t3code /usr/local/bin/t3-sandbox /usr/local/bin/gh /usr/local/bin/lab-hermes-acp

ENV T3CODE_HOME=/var/lib/t3code \
    T3_VERSION=${T3_VERSION} \
    T3_RUNTIME=/opt/t3code/runtime \
    T3CODE_RELEASE_BASE_URL=http://127.0.0.1:9/no-runtime-downloads \
    HOME=/var/lib/t3code/home \
    T3CODE_TELEMETRY_ENABLED=false \
    DO_NOT_TRACK=1 \
    T3CODE_PORT_DISCOVERY=0 \
    T3CODE_SERVER_BROWSER_SANDBOX=0 \
    DISABLE_AUTOUPDATER=1 \
    T3CODE_CLAUDE_PROBE_TIMEOUT_MS=60000

USER t3
WORKDIR /work
EXPOSE 22 8097 8098
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
  CMD curl -fsS -o /dev/null http://127.0.0.1:8097/ || exit 1
ENTRYPOINT ["lab-t3code"]
CMD ["serve"]

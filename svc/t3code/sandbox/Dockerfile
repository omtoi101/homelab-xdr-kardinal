# The image a sandboxed T3 Code session runs in: Claude Code and the usual build tools, nothing else. Built inside the
# sandbox's own Docker daemon by `t3-sandbox --prepare`, with the same Claude Code version as the server image.
FROM node:22-trixie-slim
ARG CLAUDE_CODE_VERSION=2.1.353
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssh-client ripgrep python3 python3-venv \
      make g++ curl jq procps less \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-audit --no-fund "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force
ENV DISABLE_AUTOUPDATER=1
USER node

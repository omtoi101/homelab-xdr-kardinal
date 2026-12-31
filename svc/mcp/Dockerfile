# lab-mcp as a container, for the unified stack in deploy/ (profile `mcp`). Build context: svc/mcp/.
# stdlib only: nothing is pip-installed. It reads labxdr (read token), Prometheus and OmniRoute (its own client key);
# it has no Docker access and no write route anywhere.
FROM python:3.13-slim

WORKDIR /app
COPY . /app

RUN groupadd --system --gid 10005 labmcp \
 && useradd --system --uid 10005 --gid 10005 --home-dir /app --shell /usr/sbin/nologin labmcp \
 && install -d -o 10005 -g 10005 -m 0700 /var/lib/lab-mcp \
 && ln -s /app/lab-mcp /usr/local/bin/lab-mcp \
 && rm -rf /app/tests

ENV LAB_MCP_LISTEN=0.0.0.0:8095 \
    LAB_MCP_STATE=/var/lib/lab-mcp \
    LAB_MCP_TOKENS_FILE=/run/secrets/lab_mcp_tokens \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8095
USER labmcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8095/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/lab-mcp", "serve"]

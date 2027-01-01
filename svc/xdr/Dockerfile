# lab XDR controller (labxdr) as a container, for the unified stack in deploy/.
# Build context is the REPO ROOT (it needs bridge/ and contracts/ beside svc/xdr/), so build it as:
#     docker build -f svc/xdr/Dockerfile -t labxdr .
# or via deploy/docker-compose.yml (which sets context: ..). stdlib only: nothing is pip-installed.
# restic, for the console's read-only backup browser and sizes (labxdr/backup.py runs `snapshots`, `ls` and `stats`
# with a fixed argv): the official static binary, pinned, copied from restic's own image (nothing else from it).
FROM restic/restic:0.18.1 AS restic

FROM python:3.13-slim
COPY --from=restic /usr/bin/restic /usr/local/bin/restic

# Lay the repo out so labxdr/config.py (REPO = parents[3]) resolves /app/bridge/labbridge.py and /app/contracts/.
WORKDIR /app
COPY svc/xdr /app/svc/xdr
COPY bridge /app/bridge
COPY contracts /app/contracts
# The client files labxdr serves (svc/xdr/deploy/client-files.txt: /install.sh and the agents' automatic updates). Root-owned
# and read-only to the labxdr user: what hosts are given changes only by rebuilding this image.
COPY svc/backup/lab-backup svc/backup/lab-desktop svc/backup/fileserver-mount.sh svc/backup/desktop-deps.sh /app/svc/backup/
COPY svc/backup/lib /app/svc/backup/lib
COPY svc/backup/config /app/svc/backup/config
COPY svc/backup/claude/backup.sh svc/backup/claude/restore.sh /app/svc/backup/claude/
COPY svc/backup/claude/config/items.conf /app/svc/backup/claude/config/
COPY deploy/lab-ca.sh /app/deploy/
RUN python3 -c "import sys; sys.path.insert(0, '/app/svc/xdr'); from labxdr import client; print('client', client.build('/app')['version'][:12])"

# Unprivileged user with a FIXED uid/gid: the dashboard reads the spool (files mode 0640) through this group
# (compose: group_add 10002), so the gid must not depend on what useradd happens to allocate in this image.
# data dir, spool, the generated cve-intel watchlist and the report inbox are volumes it owns. /etc/labxdr/override is
# the admin panel's settings volume, mounted read-only here: owned by lab-admin's uid (10004) so that the volume is
# writable by the panel whichever container creates it first. /var/lib/lab/cardinal is the AI fixer's outbox (svc/cardinal,
# uid 10006), read-only here, owned the same way.
RUN groupadd --system --gid 10002 labxdr \
 && useradd --system --uid 10002 --gid 10002 --home-dir /var/lib/labxdr --shell /usr/sbin/nologin labxdr \
 && mkdir -p /var/lib/labxdr/inbox /var/lib/lab/spool /var/lib/lab/watchlist /var/lib/lab/backup-auth /etc/labxdr \
 && chown -R labxdr:labxdr /var/lib/labxdr /var/lib/lab \
 && chmod 700 /var/lib/labxdr \
 && install -d -o 10004 -g 10004 -m 0755 /etc/labxdr/override \
 && install -d -o 10006 -g 10006 -m 0755 /var/lib/lab/cardinal \
 && ln -s /app/svc/xdr/lab-xdr /usr/local/bin/lab-xdr        # docker compose exec labxdr lab-xdr agents

ENV LABXDR_CONFIG=/etc/labxdr/config.json \
    LAB_SPOOL=/var/lib/lab/spool \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
VOLUME ["/var/lib/labxdr", "/var/lib/lab/spool", "/var/lib/lab/watchlist", "/var/lib/lab/backup-auth"]
EXPOSE 8787
USER labxdr

# Liveness only (no auth): /healthz is always open. The read API and /metrics are bearer-gated.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/svc/xdr/lab-xdr", "serve"]

# lab-admin as a container, for the unified stack in deploy/ (profile `admin`). Build context: svc/admin/.
#     docker build -t lab-admin svc/admin
# stdlib only: nothing is pip-installed. It never mounts the Docker socket: it talks to the socket proxy
# (svc/admin/deploy/haproxy.cfg), which allows only listing, stats, logs, events and start/stop/restart.
FROM python:3.13-slim

WORKDIR /app
COPY . /app

# Fixed uid 10004. The overrides volume it writes is read by labxdr (10002) and the dashboard (10003): their images
# create that mountpoint owned by 10004, so the volume is writable here whichever container creates it first.
RUN groupadd --system --gid 10004 labadmin \
 && useradd --system --uid 10004 --gid 10004 --home-dir /app --shell /usr/sbin/nologin labadmin \
 && install -d -o 10004 -g 10004 -m 0700 /var/lib/lab-admin \
 && install -d -o 10004 -g 10004 -m 0755 /var/lib/lab/overrides \
 && mkdir -p /etc/lab-admin/base \
 && ln -s /app/lab-admin /usr/local/bin/lab-admin

ENV LAB_ADMIN_CONFIG=/etc/lab-admin/config.json \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8090
USER labadmin

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/lab-admin", "serve"]

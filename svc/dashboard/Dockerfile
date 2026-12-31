# lab-dashboard as a container, for the unified stack in deploy/. Self-contained: build context is svc/dashboard/.
#     docker build -t lab-dashboard svc/dashboard
# stdlib only: nothing is pip-installed.
FROM python:3.13-slim

WORKDIR /app
COPY . /app

# Fixed uid/gid. It reads the spool through labxdr's group (gid 10002, added by compose: group_add), never as owner.
# /etc/lab-dashboard/override is the admin panel's settings volume (read-only here), owned by lab-admin's uid 10004 so
# the volume is writable by the panel whichever container creates it first.
RUN groupadd --system --gid 10003 dash \
 && useradd --system --uid 10003 --gid 10003 --home-dir /app --shell /usr/sbin/nologin dash \
 && mkdir -p /etc/lab-dashboard \
 && install -d -o 10004 -g 10004 -m 0755 /etc/lab-dashboard/override \
 && ln -s /app/lab-dashboard /usr/local/bin/lab-dashboard

ENV LAB_DASHBOARD_CONFIG=/etc/lab-dashboard/config.json \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8089
USER dash

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8089/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/lab-dashboard", "serve"]

# The lab's start page as a container, for the stack in deploy/. Build context: svc/homepage/.
# stdlib only: nothing is pip-installed.
FROM python:3.13-slim

WORKDIR /app
COPY . /app

RUN groupadd --system --gid 10007 homepage \
 && useradd --system --uid 10007 --gid 10007 --home-dir /app --shell /usr/sbin/nologin homepage \
 && install -d -o 10007 -g 10007 -m 0750 /var/lib/lab-homepage \
 && mkdir -p /etc/lab-homepage

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LAB_HOME_LISTEN=0.0.0.0:8091
EXPOSE 8091
USER homepage

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8091/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/lab-homepage"]

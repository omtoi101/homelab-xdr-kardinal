# lab-cardinal (the AI fixer) as a container, for the unified stack in deploy/ (profile `cardinal`, and `full`).
# Build context: svc/cardinal/. stdlib only: nothing is pip-installed. It reads labxdr (read token), cve-intel (read
# token) and the generated watchlist; it talks to models only through OmniRoute (its own client key); it writes its
# state and one outbox file that labxdr reads. No Docker access, no host access, no published port, no decisions.
FROM python:3.13-slim

WORKDIR /app
COPY . /app

# The outbox volume is also mounted (read-only) by labxdr, whose image creates the same dir with this uid: whichever
# container creates the volume first, it stays writable here.
RUN groupadd --system --gid 10006 cardinal \
 && useradd --system --uid 10006 --gid 10006 --home-dir /app --shell /usr/sbin/nologin cardinal \
 && install -d -o 10006 -g 10006 -m 0700 /var/lib/lab-cardinal \
 && install -d -o 10006 -g 10006 -m 0755 /var/lib/lab-cardinal/outbox \
 && ln -s /app/lab-cardinal /usr/local/bin/lab-cardinal \
 && rm -rf /app/tests

ENV CARDINAL_LISTEN=0.0.0.0:8097 \
    CARDINAL_DATA=/var/lib/lab-cardinal \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
EXPOSE 8097
USER cardinal

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8097/healthz', timeout=3).status==200 else 1)"]

STOPSIGNAL SIGTERM
CMD ["python3", "/app/lab-cardinal", "serve"]

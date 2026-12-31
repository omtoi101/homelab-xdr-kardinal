# deploy/caddy/sites.d

Extra Caddy sites for this host only (not in git): one `NAME.caddy` file each, imported by `../Caddyfile`. Example,
a service that runs on the Docker host itself (bound to 0.0.0.0) behind a name your DNS points at `LAB_BIND`:

    https://jellyfin.{$LAB_TLS_DOMAIN:invalid} {
    	reverse_proxy host.docker.internal:8096
    }

Then `docker compose up -d --force-recreate caddy`. A new IP:port site also needs its port added to the caddy service.

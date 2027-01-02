#!/usr/bin/env bash
# lab-ca.sh on a device: only the certificate whose fingerprint was checked is trusted, and openssl is not needed for it.
# Nothing real is touched: sudo, id, openssl and the store's update command are stand-ins on PATH.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
m=$(mktemp -d); trap 'rm -rf "$m"' EXIT; mkdir "$m/bin" "$m/home"; out=$m/installed
fail() { echo "FAIL: $*" >&2; exit 1; }
cat > "$m/bin/sudo" <<X
#!/bin/sh
[ "\$1 \$2 \$3" = "install -m 644" ] && cp "\$4" "$out"; exit 0
X
printf '#!/bin/sh\necho 1000\n' > "$m/bin/id"; printf '#!/bin/sh\nexit 127\n' > "$m/bin/openssl"; printf '#!/bin/sh\nexit 1\n' > "$m/bin/certutil"
printf '#!/bin/sh\nexit 0\n' > "$m/bin/update-ca-certificates"; chmod +x "$m"/bin/*
ca() { HOME=$m/home PATH="$m/bin:$PATH" bash ./lab-ca.sh "$@"; }
# two made-up "certificates": the script only needs their bytes (DER starts with 0x30)
pem() { echo "-----BEGIN ${2:-CERTIFICATE}-----"; { printf '0'; printf '%s' "$1" | sha512sum; } | base64 -w 64; echo "-----END ${2:-CERTIFICATE}-----"; }
want=$({ printf '0'; printf lab | sha512sum; } | sha256sum | cut -c1-64)
pem lab > "$m/lab.crt"; pem evil > "$m/evil.crt"
ok() { rm -f "$out"; ca install "file://$1" "$want" >/dev/null 2>"$m/err" || fail "$2: $(cat "$m/err")"; cmp -s "$out" "$m/lab.crt" || fail "$2: something else was installed"; }
no() { rm -f "$out"; if ca install "file://$1" "$want" >/dev/null 2>&1; then fail "$2: accepted"; fi; [ ! -e "$out" ] || fail "$2: installed"; }
ok "$m/lab.crt" "the right certificate, without openssl"
sed 's/$/\r/' "$m/lab.crt" > "$m/crlf.crt"; ok "$m/crlf.crt" "the same with Windows line ends"
cat "$m/lab.crt" "$m/evil.crt" > "$m/both.crt"; ok "$m/both.crt" "a second certificate behind the right one is left out"
cat "$m/evil.crt" "$m/lab.crt" > "$m/swap.crt"; no "$m/swap.crt" "another certificate in front"
{ pem lab "TRUSTED CERTIFICATE"; cat "$m/evil.crt"; } > "$m/kind.crt"; no "$m/kind.crt" "the right bytes under another label"
no "$m/evil.crt" "another certificate"
echo "<html>not a certificate</html>" > "$m/page"; no "$m/page" "a web page"; : > "$m/empty"; no "$m/empty" "an empty file"
echo "lab-ca: all passed"

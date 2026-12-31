#!/usr/bin/env bash
# release-check.sh - is there anything personal or secret in the files git tracks? Exits 1 and names each file:line.
#
#   bash scripts/release-check.sh [DIR]     # DIR: a checkout (default: this one)
#
# Fixed rules: private files that must never be tracked, real-looking credentials, addresses outside the example lab,
# mail addresses, photos. Your own names (hosts, domains, users) go in .private-terms (gitignored), one regular expression
# per line, matched case-insensitively.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${1:-$here}" || exit 2
terms="${LAB_PRIVATE_TERMS:-$here/.private-terms}"
bad=0
flag(){ [ -z "$2" ] && return; bad=1; printf 'release-check: %s\n%s\n' "$1" "$(printf '%s\n' "$2" | cut -c1-160 | head -20 | sed 's/^/  /')"; }
g(){ git grep -nIE "$@" 2>/dev/null; }

flag "private files are tracked" "$(git ls-files | grep -E '(^|/)(\.env|CLAUDE\.local\.md|\.private-terms|hosts\.txt|MANIFEST\.txt|SOURCE\.json)$|\.local\.(json|conf|yml)$|^local/|^deploy/secrets/.|^svc/backup/(home|system|packages|secrets|backups)/|\.(pem|key|crt|kdbx)$|authorized_keys$')"
flag "photos are tracked (screenshots go in as .png)" "$(git ls-files | grep -iE '\.(jpe?g|heic|mp4|mov)$')"
# Tests plant fake credentials on purpose, so they are left to tests/test_integration.py and each service's own scan.
flag "a credential" "$(g 'sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|AKIA[0-9A-Z]{16}|xox[bp]-[0-9]{8,}|discord(app)?\.com/api/webhooks/[0-9]{17,}/[A-Za-z0-9_-]{60,}|BEGIN [A-Z ]*PRIVATE KEY-----$' -- . ':!*tests/*' ':!scripts/release-check.sh')"
flag "an address outside the example lab (192.168.1.0/24)" "$(g '192\.168\.([02-9]|1[0-9]|[2-9][0-9]|[12][0-9][0-9])\.[1-9][0-9]*' -- . ':!*tests/*')"
flag "a mail address" "$(g '[A-Za-z0-9._%+-]+@(gmail|googlemail|outlook|hotmail|yahoo|icloud|proton|protonmail)\.[a-z]+' | grep -v 'your-email@')"
if [ -s "$terms" ]; then
  flag "a term of yours (.private-terms)" "$(git grep -niIEf <(grep -vE '^[[:space:]]*(#|$)' "$terms") 2>/dev/null)"
  flag "a file named after a term of yours" "$(git ls-files | grep -iEf <(grep -vE '^[[:space:]]*(#|$)' "$terms"))"
fi
[ "$bad" = 0 ] && echo "release-check: clean ($(git ls-files | wc -l) files$([ -s "$terms" ] || echo '; no .private-terms, so your own names were not checked'))"
exit "$bad"

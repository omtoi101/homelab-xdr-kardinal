# shellcheck shell=bash
# python.sh -- sourced by install.sh and gen-secrets.sh: a server without Python 3.8+ runs their few lines of it in a
# throwaway container instead, so Docker is all it needs. The container sees this directory tree and the directories of
# the files it is given, runs as you, and is removed at once.
if ! python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
  LAB_PY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"; LAB_PY_USER="$(id -u):$(id -g)"
  # rootless Docker: root in the container is you outside it
  case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" in *rootless*) LAB_PY_USER=0:0 ;; esac
  export LAB_PY_ROOT LAB_PY_USER
  python3() {
    local a d run=(docker run --rm -i --network host --user "$LAB_PY_USER" --security-opt label=disable -v "$LAB_PY_ROOT:$LAB_PY_ROOT" -w "$(pwd -P)"
      -e PYTHONDONTWRITEBYTECODE=1 -e LAB_LLM_KEY -e OMNIROUTE_BOOTSTRAP_TOKEN -e ANTHROPIC_API_KEY)      # names only: values stay off the command line
    for a in "$@"; do
      case "$a" in "$LAB_PY_ROOT"/*) ;; /*) d=$(dirname "$a"); if [ "$d" != / ] && [ -d "$d" ]; then run+=(-v "$d:$d"); fi ;; esac
    done
    "${run[@]}" "${LAB_PY_IMAGE:-python:3.13-slim}" python3 "$@"
  }
  export -f python3
fi

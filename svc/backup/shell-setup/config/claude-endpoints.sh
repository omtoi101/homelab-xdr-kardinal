# shellcheck shell=bash
# ~/.config/shell/claude-endpoints.sh      (user-editable; sourced by ~/.bashrc)
#
# Claude Code endpoint profiles + switcher.
# Sourcing this file only defines functions and exports the variables of the
# current profile. It never starts claude.
#
# Claude is reached by API key only (ANTHROPIC_API_KEY direct, or a gateway
# token). Never subscription OAuth: launches are refused when a profile has no
# credential, and CLAUDE_CODE_OAUTH_TOKEN is cleared on every switch.
#
# NO SECRETS LIVE HERE. Keys come from env vars, normally exported by files in
# ~/.config/secrets/*.env (mode 600, sourced by ~/.bashrc before this file):
#   LOCAL_LLAMA_KEY         token for the llama.cpp server (optional; a
#                           placeholder is sent when the server has no --api-key)
#   OMNIROUTE_KEY           OmniRoute gateway key (default hybrid key)
#   OMNIROUTE_ESCALATE_KEY  only used by `claude-endpoint hybrid escalate`
#   ANTHROPIC_API_KEY       direct Anthropic API key
#
# Profiles:  local  = llama.cpp direct      hybrid = OmniRoute gateway + Claude
#            direct = Anthropic API key     + any extras (see EXTRA PROFILES)
#
# Quick use (try `claude-endpoint help`):
#   claude-endpoint hybrid --model t3-sonnet   switch this shell, main model override
#   claude-with direct -p "hi"                 one shot, this shell is untouched
#   claude-endpoint list | ping [all] | edit | reload
#
# Every variable below can also be set before this file loads (environment, or
# a drop-in such as ~/.config/shell/00-overrides.sh, which sorts first).

# ---- EDIT HERE ------------------------------------------------------------
# Which profile `claude` uses: local | hybrid | direct | an extra profile name
: "${CLAUDE_ENDPOINT:=hybrid}"

# local: direct llama.cpp server
: "${LOCAL_LLAMA_URL:=http://127.0.0.1:8080}"
: "${LOCAL_MODEL:=local}"      # used for all four model slots

# hybrid: OmniRoute gateway (svc/gateway) (tiers: t0-fast t1-long t2-brain t3-haiku t3-sonnet; no Opus tier)
: "${OMNIROUTE_URL:=http://127.0.0.1:20128}"
: "${OMNIROUTE_DEFAULT_TIER:=t2-brain}"          # main model. NOT t5-apex (human-requested only)
: "${OMNIROUTE_OPUS_TIER:=t3-sonnet}"
: "${OMNIROUTE_SONNET_TIER:=t3-sonnet}"
: "${OMNIROUTE_HAIKU_TIER:=t0-fast}"

# direct: Anthropic API. Leave empty to let Claude Code pick its own defaults.
: "${DIRECT_MODEL:=}"

# ---- EXTRA PROFILES (declarative; no code change needed) -------------------
# One line per profile, fields separated by |  (spaces around | are ignored):
#   name | base_url | KEY_ENV_VAR_NAME | model | opus | sonnet | haiku | auth
# - KEY_ENV_VAR_NAME is the NAME of the variable holding the key (never the key).
#   Use - for none.
# - opus/sonnet/haiku default to model; empty or - means "same as model".
# - auth is token (default, ANTHROPIC_AUTH_TOKEN, Bearer) or apikey (ANTHROPIC_API_KEY).
# Define them here, in the array below, and/or in the profiles file
# (default ~/.config/shell/claude-profiles.conf, same line format, # comments).
: "${CLAUDE_PROFILES_FILE:=$HOME/.config/shell/claude-profiles.conf}"
declare -p CLAUDE_EXTRA_PROFILES >/dev/null 2>&1 || CLAUDE_EXTRA_PROFILES=()
# CLAUDE_EXTRA_PROFILES+=( "lab-gpu1 | http://192.168.1.20:8080 | GPU1_KEY | qwen3-4b" )
# ---------------------------------------------------------------------------

__CE_SRC=${CLAUDE_ENDPOINTS_FILE:-${BASH_SOURCE[0]:-}}
case $__CE_SRC in /*|"") ;; *) __CE_SRC=$PWD/$__CE_SRC ;; esac

# Re-sourcing (bashrc twice, `claude-endpoint reload`): forget values that came
# from the defaults above so an edited default takes effect, but keep anything
# that was already set (environment / drop-in) when this file first loaded.
__CE_CONF=(LOCAL_LLAMA_URL LOCAL_MODEL OMNIROUTE_URL OMNIROUTE_DEFAULT_TIER
  OMNIROUTE_OPUS_TIER OMNIROUTE_SONNET_TIER OMNIROUTE_HAIKU_TIER DIRECT_MODEL)
if [[ -z ${__CE_LOADED:-} ]]; then
  __CE_PINNED=" "
  for __ce_v in "${__CE_CONF[@]}"; do
    # shellcheck disable=SC2154  # indirect lookup
    [[ -n ${!__ce_v+x} ]] && __CE_PINNED+="$__ce_v "
  done
  __CE_LOADED=1
else
  for __ce_v in "${__CE_CONF[@]}"; do
    [[ $__CE_PINNED == *" $__ce_v "* ]] || unset "$__ce_v"
  done
  : "${LOCAL_LLAMA_URL:=http://127.0.0.1:8080}"
  : "${LOCAL_MODEL:=local}"
  : "${OMNIROUTE_URL:=http://127.0.0.1:20128}"
  : "${OMNIROUTE_DEFAULT_TIER:=t2-brain}"
  : "${OMNIROUTE_OPUS_TIER:=t3-sonnet}"
  : "${OMNIROUTE_SONNET_TIER:=t3-sonnet}"
  : "${OMNIROUTE_HAIKU_TIER:=t0-fast}"
  : "${DIRECT_MODEL:=}"
fi
unset __ce_v

# Every variable this file manages; all are unset before a profile is applied.
__CE_VARS=(ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN ANTHROPIC_API_KEY ANTHROPIC_MODEL
  ANTHROPIC_DEFAULT_OPUS_MODEL ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL
  CLAUDE_CODE_OAUTH_TOKEN)

# Remember the real Anthropic key (gateway profiles blank ANTHROPIC_API_KEY).
# Refreshed on re-source when the secrets files exported a non-empty key.
if [[ -n ${ANTHROPIC_API_KEY-} ]]; then
  __CE_DIRECT_KEY=$ANTHROPIC_API_KEY
else
  : "${__CE_DIRECT_KEY:=}"
fi

__CE_BUILTIN="local hybrid direct"
__CE_RESERVED=" local hybrid direct all list status print ping edit reload with use help escalate "
__CE_TIERS="t0-fast t1-long t2-brain t3-haiku t3-sonnet"

# ------------------------------------------------------------ extra profiles
declare -gA __CE_EXTRA=()
__CE_EXTRA_ORDER=()

__ce_trim() { local s=$1; s=${s#"${s%%[![:space:]]*}"}; s=${s%"${s##*[![:space:]]}"}; printf '%s' "$s"; }

__ce_add_extra() {   # <line> <source label>
  local line=$1 src=$2 name url keyvar model opus sonnet haiku auth _
  line=${line%%#*}
  [[ -n $(__ce_trim "$line") ]] || return 0
  IFS='|' read -r name url keyvar model opus sonnet haiku auth _ <<<"$line"
  name=$(__ce_trim "$name"); url=$(__ce_trim "$url"); keyvar=$(__ce_trim "$keyvar")
  model=$(__ce_trim "$model"); opus=$(__ce_trim "$opus"); sonnet=$(__ce_trim "$sonnet")
  haiku=$(__ce_trim "$haiku"); auth=$(__ce_trim "$auth")
  [[ -z $keyvar ]] && keyvar=-
  [[ -z $auth ]] && auth=token
  if [[ ! $name =~ ^[a-z][a-z0-9_-]*$ || $__CE_RESERVED == *" $name "* ]]; then
    echo "claude-endpoints: $src: bad or reserved profile name '$name' (skipped)" >&2; return 0; fi
  if [[ ! $url =~ ^https?://[^[:space:]]+$ ]]; then
    echo "claude-endpoints: $src: profile '$name': base_url must be http(s)://... (skipped)" >&2; return 0; fi
  if [[ $keyvar != - && ! $keyvar =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "claude-endpoints: $src: profile '$name': key field must be a variable NAME or - (skipped)" >&2; return 0; fi
  if [[ $auth != token && $auth != apikey ]]; then
    echo "claude-endpoints: $src: profile '$name': auth must be token or apikey (skipped)" >&2; return 0; fi
  [[ -n ${__CE_EXTRA[$name]+x} ]] || __CE_EXTRA_ORDER+=("$name")
  __CE_EXTRA[$name]="$url|$keyvar|$model|$opus|$sonnet|$haiku|$auth"
  # claude-<name> shortcut, unless that name is already some other command.
  if [[ -z $(type -t "claude-$name" 2>/dev/null) || $(type -t "claude-$name") == function ]]; then
    eval "claude-$name() { claude-endpoint $name >/dev/null && __ce_launch \"\$@\"; }"
  fi
}

__ce_load_extras() {
  local n l f=${CLAUDE_PROFILES_FILE:-}
  for n in "${__CE_EXTRA_ORDER[@]}"; do unset -f "claude-$n" 2>/dev/null; done
  __CE_EXTRA=(); __CE_EXTRA_ORDER=()
  for l in "${CLAUDE_EXTRA_PROFILES[@]}"; do __ce_add_extra "$l" "CLAUDE_EXTRA_PROFILES"; done
  if [[ -n $f && -r $f ]]; then
    while IFS= read -r l || [[ -n $l ]]; do __ce_add_extra "$l" "$f"; done <"$f"
  fi
  return 0
}

__ce_profiles() {   # all profile names, one per line
  local n; printf '%s\n' local hybrid direct
  for n in "${__CE_EXTRA_ORDER[@]}"; do printf '%s\n' "$n"; done
}
__ce_known() { [[ " $__CE_BUILTIN " == *" $1 "* || -n ${__CE_EXTRA[$1]+x} ]]; }

# --------------------------------------------------------------- resolve/apply
# __ce_resolve <profile> [escalate] [model]  fills __R_* without touching ANTHROPIC_*.
__ce_resolve() {
  local p=$1 esc=${2:-} mo=${3:-} m f tok kv
  __R_BASE=""; __R_TOKEN=""; __R_TOKEN_SET=0; __R_KEY=""; __R_KEY_SET=0
  __R_MODEL=""; __R_OPUS=""; __R_SONNET=""; __R_HAIKU=""
  if [[ -n $esc && $p != hybrid ]]; then
    echo "claude-endpoint: 'escalate' only applies to hybrid (ignored)" >&2; esc=""; fi
  case $p in
    local)
      __R_BASE=$LOCAL_LLAMA_URL
      tok=${LOCAL_LLAMA_KEY-}
      __R_TOKEN=${tok:-local}; __R_TOKEN_SET=1; __R_KEY_SET=1
      __R_MODEL=${mo:-$LOCAL_MODEL}; __R_OPUS=$__R_MODEL; __R_SONNET=$__R_MODEL; __R_HAIKU=$__R_MODEL ;;
    hybrid)
      tok=${OMNIROUTE_KEY:-}
      [[ $esc == escalate ]] && tok=${OMNIROUTE_ESCALATE_KEY:-}
      __R_BASE=$OMNIROUTE_URL; __R_TOKEN=$tok; __R_TOKEN_SET=1; __R_KEY_SET=1
      __R_MODEL=${mo:-$OMNIROUTE_DEFAULT_TIER}
      __R_OPUS=$OMNIROUTE_OPUS_TIER; __R_SONNET=$OMNIROUTE_SONNET_TIER; __R_HAIKU=$OMNIROUTE_HAIKU_TIER ;;
    direct)
      __R_MODEL=${mo:-$DIRECT_MODEL}
      if [[ -n $__CE_DIRECT_KEY ]]; then __R_KEY=$__CE_DIRECT_KEY; __R_KEY_SET=1; fi ;;
    *)
      if [[ -z ${__CE_EXTRA[$p]+x} ]]; then
        echo "claude-endpoint: unknown profile '$p' ($(__ce_profiles | tr '\n' ' ' | sed 's/ $//; s/ /|/g'))" >&2
        return 2; fi
      local url keyvar model opus sonnet haiku auth
      IFS='|' read -r url keyvar model opus sonnet haiku auth <<<"${__CE_EXTRA[$p]}"
      kv=""
      if [[ $keyvar == ANTHROPIC_API_KEY ]]; then kv=$__CE_DIRECT_KEY   # live var is blanked by gateway profiles
      elif [[ $keyvar != - ]]; then kv=${!keyvar-}; fi
      __R_BASE=$url
      if [[ $auth == apikey ]]; then __R_KEY=$kv; __R_KEY_SET=1
      else __R_TOKEN=$kv; __R_TOKEN_SET=1; __R_KEY_SET=1; fi
      __R_MODEL=${mo:-$model}
      __R_OPUS=${opus:--}; __R_SONNET=${sonnet:--}; __R_HAIKU=${haiku:--}
      [[ $__R_OPUS == - ]] && __R_OPUS=$model
      [[ $__R_SONNET == - ]] && __R_SONNET=$model
      [[ $__R_HAIKU == - ]] && __R_HAIKU=$model ;;
  esac
  if [[ -z ${OMNIROUTE_ALLOW_APEX:-} ]]; then
    for m in "$__R_MODEL" "$__R_OPUS" "$__R_SONNET" "$__R_HAIKU"; do
      if [[ $m == t5-* || $m == *apex* ]]; then
        echo "claude-endpoint: t5-apex is human-requested only (set OMNIROUTE_ALLOW_APEX=1 to override)" >&2
        return 1
      fi
    done
  fi
  return 0
}

# __ce_apply <profile> [escalate] [model]   (a refused/failed switch changes nothing)
__ce_apply() {
  __ce_resolve "$@" || return $?
  unset "${__CE_VARS[@]}"
  if [[ -n $__R_BASE ]]; then export ANTHROPIC_BASE_URL=$__R_BASE; fi
  if (( __R_TOKEN_SET )); then export ANTHROPIC_AUTH_TOKEN=$__R_TOKEN; fi
  if (( __R_KEY_SET )); then export ANTHROPIC_API_KEY=$__R_KEY; fi
  if [[ -n $__R_MODEL ]]; then export ANTHROPIC_MODEL=$__R_MODEL; fi
  if [[ -n $__R_OPUS ]]; then export ANTHROPIC_DEFAULT_OPUS_MODEL=$__R_OPUS; fi
  if [[ -n $__R_SONNET ]]; then export ANTHROPIC_DEFAULT_SONNET_MODEL=$__R_SONNET; fi
  if [[ -n $__R_HAIKU ]]; then export ANTHROPIC_DEFAULT_HAIKU_MODEL=$__R_HAIKU; fi
  CLAUDE_ENDPOINT=$1
  CLAUDE_ENDPOINT_ESCALATED=""; [[ ${2:-} == escalate ]] && CLAUDE_ENDPOINT_ESCALATED=1
  CLAUDE_ENDPOINT_MODEL=${3:-}
  return 0
}

__ce_mask_url() { local u=$1; if [[ $u == *://*@* ]]; then u="${u%%://*}://***@${u#*@}"; fi; printf '%s' "$u"; }

__ce_dump() {   # masked: key/token values are never printed
  local v val
  for v in "${__CE_VARS[@]}"; do
    case $v in
      *KEY|*TOKEN)
        if [[ -z ${!v+x} ]]; then printf '%s=<unset>\n' "$v"
        elif [[ -z ${!v} ]]; then printf '%s=<empty>\n' "$v"
        else val=${!v}; printf '%s=<set, %d chars, masked>\n' "$v" "${#val}"; fi ;;
      ANTHROPIC_BASE_URL)
        if [[ -z ${!v+x} ]]; then printf '%s=<unset>\n' "$v"; else printf '%s=%s\n' "$v" "$(__ce_mask_url "${!v}")"; fi ;;
      *) if [[ -z ${!v+x} ]]; then printf '%s=<unset>\n' "$v"; else printf '%s=%s\n' "$v" "${!v}"; fi ;;
    esac
  done
}

# Parse "[escalate|--escalate] [--model M | --model=M]" then (with `with`) claude args.
# Sets __P_ESC __P_MODEL __P_REST. $1 = "strict" (no rest allowed) or "rest".
__ce_parse() {
  local mode=$1; shift
  __P_ESC=""; __P_MODEL=""; __P_REST=()
  while (( $# )); do
    case $1 in
      escalate|--escalate) __P_ESC=escalate ;;
      --model=*) __P_MODEL=${1#--model=} ;;
      --model)
        if (( $# < 2 )); then echo "claude-endpoint: --model needs a value" >&2; return 2; fi
        __P_MODEL=$2; shift ;;
      --) shift; [[ $mode == rest ]] && __P_REST=("$@"); return 0 ;;
      *) if [[ $mode == rest ]]; then __P_REST=("$@"); return 0; fi
         echo "claude-endpoint: unexpected argument '$1'" >&2; return 2 ;;
    esac
    shift
  done
  return 0
}

# Refuse to launch without any key or token, since claude would then fall back to an OAuth login.
__ce_launch() {
  if [[ -z ${ANTHROPIC_AUTH_TOKEN-}${ANTHROPIC_API_KEY-} && -z ${CLAUDE_ENDPOINT_ALLOW_NOAUTH:-} ]]; then
    echo "claude-endpoint: profile '${CLAUDE_ENDPOINT:-?}' has no API key/token; refusing to start claude (API key only, never OAuth). Check ~/.config/secrets." >&2
    return 3
  fi
  command "${CLAUDE_BIN:-claude}" "$@"
}

__ce_keyvar() {   # name of the variable that supplies a profile's key
  local kv
  case $1 in local) echo LOCAL_LLAMA_KEY ;; hybrid) echo OMNIROUTE_KEY ;; direct) echo ANTHROPIC_API_KEY ;;
    *) IFS='|' read -r _ kv _ <<<"${__CE_EXTRA[$1]-}"; echo "${kv:--}" ;; esac
}
__ce_keystate() {   # set|missing for a profile, no value
  local kv; kv=$(__ce_keyvar "$1")
  [[ $kv == - ]] && { echo "none"; return; }
  if [[ $kv == ANTHROPIC_API_KEY ]]; then [[ -n $__CE_DIRECT_KEY ]] && echo set || echo MISSING
  else [[ -n ${!kv:-} ]] && echo set || echo MISSING; fi
}

__ce_list() {
  local p mark url model
  printf '%-2s%-12s %-40s %-18s %s\n' "" PROFILE ENDPOINT MODEL KEY
  while read -r p; do
    mark=""; [[ $p == "${CLAUDE_ENDPOINT:-}" ]] && mark="*"
    (
      __ce_resolve "$p" "" "" 2>/dev/null || { __R_BASE="(refused)"; __R_MODEL="-"; }
      printf '%-2s%-12s %-40s %-18s %s (%s)\n' "$mark" "$p" \
        "$(__ce_mask_url "${__R_BASE:-https://api.anthropic.com}")" "${__R_MODEL:-<default>}" \
        "$(__ce_keyvar "$p")" "$(__ce_keystate "$p")"
    )
  done < <(__ce_profiles)
  echo "(* = current; secrets live in ~/.config/secrets/*.env, extras in ${CLAUDE_PROFILES_FILE:-<none>})"
}

# ---------------------------------------------------------------- ping
# __ce_ping_one <profile>: GET <base>/v1/models with short timeouts. The key is
# handed to curl on stdin (--config -), so it is neither printed nor in argv.
__ce_ping_one() {
  local p=$1 out
  if ! command -v curl >/dev/null 2>&1; then echo "ping: curl not installed" >&2; return 2; fi
  out=$(
    __ce_apply "$p" "" "" 2>/dev/null || { echo "cannot apply"; exit 2; }
    base=${ANTHROPIC_BASE_URL:-https://api.anthropic.com}
    url=${base%/}/v1/models
    cfg=""
    esc() { local s=$1; s=${s//\\/\\\\}; printf '%s' "${s//\"/\\\"}"; }
    if [[ -n ${ANTHROPIC_AUTH_TOKEN-} ]]; then
      cfg+=$(printf 'header = "Authorization: Bearer %s"\n' "$(esc "$ANTHROPIC_AUTH_TOKEN")")$'\n'
    fi
    if [[ -n ${ANTHROPIC_API_KEY-} ]]; then
      cfg+=$(printf 'header = "x-api-key: %s"\n' "$(esc "$ANTHROPIC_API_KEY")")$'\n'
      cfg+='header = "anthropic-version: 2023-06-01"'$'\n'
    fi
    res=$(printf '%s' "$cfg" | curl -s --config - -o /dev/null --connect-timeout 2 --max-time 5 \
      -w '%{http_code} %{time_total}' "$url" 2>/dev/null) || true
    code=${res%% *}; t=${res#* }
    case $code in
      2??) st="OK"; rc=0 ;;
      401|403) st="reachable, auth REJECTED (HTTP $code) - check key"; rc=1 ;;
      404|405) st="reachable (HTTP $code on /v1/models)"; rc=0 ;;
      000|"") st="UNREACHABLE (no response within 5s)"; rc=1 ;;
      *) st="HTTP $code"; rc=1 ;;
    esac
    printf '%s\t%s\t%ss\t%s\n' "$(__ce_mask_url "$url")" "$st" "${t:-?}" "$rc"
  )
  local rc=${out##*$'\t'} body=${out%$'\t'*}
  if [[ $out != *$'\t'* ]]; then printf '%-9s %s\n' "$p" "$out"; return 2; fi
  printf '%-9s %s\n' "$p" "${body//$'\t'/  }"
  return "$rc"
}

__ce_ping() {
  local t=${1:-${CLAUDE_ENDPOINT:-hybrid}} p rc=0
  if [[ $t == all ]]; then
    while read -r p; do __ce_ping_one "$p" || rc=1; done < <(__ce_profiles)
    return $rc
  fi
  __ce_known "$t" || { echo "claude-endpoint: unknown profile '$t'" >&2; return 2; }
  __ce_ping_one "$t"
}

__ce_edit() {
  local target=$__CE_SRC ed=${VISUAL:-${EDITOR:-nano}}
  if [[ ${1:-} == profiles ]]; then
    target=${CLAUDE_PROFILES_FILE:-$HOME/.config/shell/claude-profiles.conf}
    if [[ ! -e $target ]]; then
      mkdir -p "$(dirname "$target")" && cat >"$target" <<'T'
# Extra Claude Code endpoint profiles. No keys here: name the env var that holds the key.
# name | base_url | KEY_ENV_VAR_NAME | model | opus | sonnet | haiku | auth(token|apikey)
# lab-gpu1 | http://192.168.1.20:8080 | GPU1_KEY | qwen3-4b
T
    fi
  elif [[ -z $target || ! -w $target ]]; then
    echo "claude-endpoint: cannot edit '${target:-<unknown>}' (not writable)" >&2; return 1
  fi
  # shellcheck disable=SC2086  # $ed may carry arguments, e.g. "code -w"
  $ed "$target" || return $?
  __ce_reload
}

__ce_reload() {
  if [[ -n $__CE_SRC && -r $__CE_SRC ]]; then
    # shellcheck disable=SC1090
    . "$__CE_SRC" && echo "claude-endpoint: reloaded (profile ${CLAUDE_ENDPOINT:-?})"
  else __ce_load_extras; fi
}

__ce_help() {
  cat <<'H'
claude-endpoint [status]                  current profile, endpoint, model (keys masked)
claude-endpoint <profile> [escalate] [--model M]
                                          switch THIS shell (unsets managed ANTHROPIC_* first)
claude-endpoint list                      profiles, endpoints, models, key variable + set/MISSING
claude-endpoint ping [profile|all]        GET /v1/models, 2s connect / 5s total, never prints keys
claude-endpoint print <profile> [...]     masked dry run, changes nothing
claude-endpoint edit [profiles]           edit this file (or the extra-profiles file), then reload
claude-endpoint reload                    re-read this file and the profiles file
claude-with <profile> [escalate] [--model M] [-- claude args]
                                          run claude once on a profile; this shell is untouched
claude-local|claude-hybrid|claude-direct|claude-<extra> [args]
                                          switch this shell, then run claude
claude [args]                             run claude on the current profile
profiles: local hybrid direct + extras.  --model sets the main model (all slots for local).
t5-apex is refused unless OMNIROUTE_ALLOW_APEX=1.  Claude: API key only, never OAuth.
H
}

claude-endpoint() {
  local cmd=${1:-status} p
  case $cmd in
    status)
      echo "profile : ${CLAUDE_ENDPOINT:-<none>}${CLAUDE_ENDPOINT_ESCALATED:+ (escalated)}"
      echo "endpoint: $(__ce_mask_url "${ANTHROPIC_BASE_URL:-https://api.anthropic.com (default)}")"
      echo "model   : ${ANTHROPIC_MODEL:-<claude code default>}${CLAUDE_ENDPOINT_MODEL:+ (override)}"
      __ce_dump
      local f mode
      for f in "$HOME"/.config/secrets/*.env; do
        [[ -e $f ]] || continue
        mode=$(stat -c %a "$f" 2>/dev/null) || continue
        [[ $mode == 600 || $mode == 400 ]] || echo "warning: $f mode $mode (should be 600)" >&2
      done ;;
    list|ls) __ce_list ;;
    ping) __ce_ping "${2:-}" ;;
    edit) __ce_edit "${2:-}" ;;
    reload) __ce_reload ;;
    help|-h|--help) __ce_help ;;
    with) shift; claude-with "$@" ;;
    print|--dry-run)
      p=${2:-$CLAUDE_ENDPOINT}
      __ce_parse strict "${@:3}" || return $?
      ( __ce_apply "$p" "$__P_ESC" "$__P_MODEL" && echo "# profile: $p (dry run, nothing changed)" && __ce_dump ) ;;
    *)
      if __ce_known "$cmd"; then
        __ce_parse strict "${@:2}" || return $?
        __ce_apply "$cmd" "$__P_ESC" "$__P_MODEL" || return $?
        echo "claude endpoint: $CLAUDE_ENDPOINT${CLAUDE_ENDPOINT_ESCALATED:+ (escalated key)} -> $(__ce_mask_url "${ANTHROPIC_BASE_URL:-https://api.anthropic.com (default)}")${CLAUDE_ENDPOINT_MODEL:+ model=$CLAUDE_ENDPOINT_MODEL}"
        if [[ -z ${ANTHROPIC_AUTH_TOKEN-}${ANTHROPIC_API_KEY-} ]]; then
          echo "warning: no key/token for '$cmd' (check ~/.config/secrets)" >&2; fi
      else
        echo "usage: claude-endpoint <$(__ce_profiles | tr '\n' '|' | sed 's/|$//')|status|list|ping|print|edit|reload|help>" >&2
        return 2
      fi ;;
  esac
}

# One-shot: apply a profile in a subshell and run claude; the live shell is untouched.
claude-with() {
  local p=${1:-}
  if [[ -z $p || $p == -h || $p == --help ]]; then
    echo "usage: claude-with <profile> [escalate] [--model M] [-- claude args...]" >&2; return 2; fi
  shift
  __ce_known "$p" || { echo "claude-endpoint: unknown profile '$p'" >&2; return 2; }
  __ce_parse rest "$@" || return $?
  local -a rest=("${__P_REST[@]}")
  ( __ce_apply "$p" "$__P_ESC" "$__P_MODEL" || exit $?
    __ce_launch "${rest[@]}" )
}

# Run claude with the current profile (escalation and model override are kept).
claude() {
  __ce_apply "${CLAUDE_ENDPOINT:-hybrid}" "${CLAUDE_ENDPOINT_ESCALATED:+escalate}" "${CLAUDE_ENDPOINT_MODEL:-}" || return $?
  __ce_launch "$@"
}
claude-local()  { claude-endpoint local  >/dev/null && __ce_launch "$@"; }
claude-hybrid() { claude-endpoint hybrid >/dev/null && __ce_launch "$@"; }
claude-direct() { claude-endpoint direct >/dev/null && __ce_launch "$@"; }

# ---------------------------------------------------------------- completion
__ce_complete() {   # claude-endpoint / claude-with
  local cur=${COMP_WORDS[COMP_CWORD]:-} prev="" words="" first=${COMP_WORDS[0]:-}
  (( COMP_CWORD > 0 )) && prev=${COMP_WORDS[COMP_CWORD-1]}
  local profs; profs=$(__ce_profiles | tr '\n' ' ')
  if [[ $prev == --model ]]; then
    words="$__CE_TIERS ${OMNIROUTE_DEFAULT_TIER:-} ${LOCAL_MODEL:-}"
  elif [[ $first == claude-with ]]; then
    if (( COMP_CWORD == 1 )); then words=$profs; else words="escalate --model --"; fi
  elif (( COMP_CWORD == 1 )); then
    words="status list ping print edit reload with help $profs"
  else
    case ${COMP_WORDS[1]} in
      ping) words="$profs all" ;;
      edit) words="profiles" ;;
      print|with) if (( COMP_CWORD == 2 )); then words=$profs; else words="escalate --model"; fi ;;
      *) words="escalate --model" ;;
    esac
  fi
  mapfile -t COMPREPLY < <(compgen -W "$words" -- "$cur")
}
complete -F __ce_complete claude-endpoint claude-with 2>/dev/null || true

# Short aliases (only if the name is free).
for __ce_a in "ce=claude-endpoint" "ces=claude-endpoint status" "cel=claude-endpoint list" "cep=claude-endpoint ping"; do
  if [[ -z $(type -t "${__ce_a%%=*}" 2>/dev/null) || $(type -t "${__ce_a%%=*}") == alias ]]; then
    # shellcheck disable=SC2139  # expanding at definition time is the point
    alias "${__ce_a%%=*}=${__ce_a#*=}"
  fi
done
unset __ce_a

__ce_load_extras

# Apply the current profile on source (exports only; never launches claude).
__ce_apply "$CLAUDE_ENDPOINT" "${CLAUDE_ENDPOINT_ESCALATED:+escalate}" "${CLAUDE_ENDPOINT_MODEL:-}" \
  || __ce_apply hybrid 2>/dev/null || true

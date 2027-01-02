#!/usr/bin/env bash
# lab-audit.sh - one-file, READ-ONLY host audit for the homelab. Writes ONE markdown report
# (tldr'd, redacted, token-budgeted) that you paste/attach to Claude. Run it on every machine.
#
#   screen -S audit ./lab-audit.sh                  # sudo asks for YOUR password once (sudo reads it, not us)
#   ./lab-audit.sh --screen                         # same, self-launches screen
#   ./lab-audit.sh --no-sudo                        # no password prompt; root-only checks are skipped
#   ./lab-audit.sh --llama desktop-brain=http://192.168.1.40:8080   # probe another host's server too (default: this host's own only)
#   ./lab-audit.sh --llama-log /path/to/llama.log   # extra llama log (repeatable); logs are auto-discovered too
#   ./lab-audit.sh --brief                          # half the line budgets (cheapest report)
#
# Design: never modifies anything, never installs anything, never sends data anywhere (only probes the llama
# endpoints you list). Every byte written to the report passes a redactor (tokens, keys, passwords, URL creds,
# private keys, hashes, long blobs). .env files print NAME=<set,N chars> unless the name is a known non-secret.
# Deliberately NOT `set -e`: one failing collector must not kill the audit.
set -uo pipefail
umask 077

VERSION="1.1"
START=$(date +%s)
OUT_DIR="${LAB_AUDIT_OUT:-./lab-audit-out}"
NO_SUDO=0; BRIEF=0; NO_PROBE=0
LLAMA_EPS="${LLAMA_ENDPOINTS:-}"           # "name=url,name=url"
LLAMA_LOGS=()
HOME_DIR=""
ARGS=("$@")

usage() { sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
while [ $# -gt 0 ]; do
  case "$1" in
    -o|--out) OUT_DIR="$2"; shift 2;;
    --llama) LLAMA_EPS="${LLAMA_EPS:+$LLAMA_EPS,}$2"; shift 2;;
    --llama-log) LLAMA_LOGS+=("$2"); shift 2;;
    --home) HOME_DIR="$2"; shift 2;;
    --no-sudo) NO_SUDO=1; shift;;
    --no-probe) NO_PROBE=1; shift;;
    --brief) BRIEF=1; shift;;
    --screen)
      command -v screen >/dev/null || { echo "screen not installed (apt install screen)"; exit 2; }
      rest=(); for a in "${ARGS[@]}"; do [ "$a" = "--screen" ] || rest+=("$a"); done
      exec screen -S lab-audit bash -c 'bash "$0" "$@"; echo; echo "[lab-audit] finished - Enter to close this screen"; read -r _' "$0" "${rest[@]}";;
    -h|--help) usage 0;;
    *) echo "unknown option: $1" >&2; usage 2;;
  esac
done

command -v perl >/dev/null || { echo "lab-audit needs perl (redaction engine). apt install perl" >&2; exit 2; }

# ---- home dir: when launched via sudo, audit the invoking user's home, not root's -------------------------
if [ -z "$HOME_DIR" ]; then
  if [ -n "${SUDO_USER:-}" ] && [ "$(id -u)" -eq 0 ]; then HOME_DIR=$(getent passwd "$SUDO_USER" | cut -d: -f6); fi
  HOME_DIR="${HOME_DIR:-${HOME:-/root}}"
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/lab-audit.XXXXXX") || exit 1
BODY="$WORK/body.md"; FIND="$WORK/findings.tsv"; : > "$BODY"; : > "$FIND"
KEEPALIVE=""
cleanup() { [ -n "$KEEPALIVE" ] && kill "$KEEPALIVE" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
trap 'echo; echo "[lab-audit] interrupted"; exit 130' INT TERM

# A minimal system (Debian's perl-base, Fedora's perl) has no JSON::PP or Digest::MD5. Nothing is installed: small stand-ins
# with the few calls used below are written to $WORK, so the report and its finding ids are the same everywhere.
if ! perl -MJSON::PP -e 1 2>/dev/null; then
  mkdir -p "$WORK/perl/JSON"; export PERL5LIB="$WORK/perl${PERL5LIB:+:$PERL5LIB}"
  cat > "$WORK/perl/JSON/PP.pm" <<'PERL'
package JSON::PP; use strict;
sub import { no strict 'refs'; *{caller().'::decode_json'} = \&decode_json }
sub new { bless {}, shift } sub canonical { $_[0] } sub pretty { $_[0] } sub relaxed { $_[0]{relaxed} = 1; $_[0] }
my %esc = ("\n"=>'\n', "\r"=>'\r', "\t"=>'\t', "\f"=>'\f', "\b"=>'\b', '"'=>'\"', '\\'=>'\\\\');
sub str { my $s = shift; $s =~ s/(["\\\x00-\x1f\x7f])/$esc{$1} || sprintf('\u%04x', ord $1)/ge; "\"$s\"" }
sub num { my $v = shift; no warnings; length((my $d = '') & $v) && 0 + $v eq $v && $v * 0 == 0 }
sub enc { my ($v, $in) = @_; my $n = "$in   ";
  return 'null' unless defined $v;
  if (ref $v eq 'HASH') { return %$v ? "{\n".join(",\n", map { $n.str($_).' : '.enc($v->{$_}, $n) } sort keys %$v)."\n$in}" : '{}' }
  if (ref $v eq 'ARRAY') { return @$v ? "[\n".join(",\n", map { $n.enc($_, $n) } @$v)."\n$in]" : '[]' }
  num($v) ? "$v" : str($v) }
sub encode { enc($_[1], '')."\n" }
sub bad { die "$_[0], at character offset ".(pos() // 0)."\n" }
sub ws { my $r = shift; 1 while /\G\s+/gc || ($r && /\G#[^\n]*/gc) }
sub val { my ($r, $deep) = @_; bad('nested too deeply') if $deep > 500; ws($r);
  if (/\G\{/gc) { my %h;
    while (1) { ws($r); last if (!%h || $r) && /\G\}/gc; /\G(?=")/gc or bad('expected a name in quotes or }'); my $k = val($r, $deep + 1);
      ws($r); /\G:/gc or bad("':' expected"); $h{$k} = val($r, $deep + 1); ws($r); next if /\G,/gc; /\G\}/gc or bad(', or } expected'); last }
    return \%h }
  if (/\G\[/gc) { my @a;
    while (1) { ws($r); last if (!@a || $r) && /\G\]/gc; push @a, val($r, $deep + 1); ws($r); next if /\G,/gc; /\G\]/gc or bad(', or ] expected'); last }
    return \@a }
  if (/\G"((?:[^"\\\x00-\x1f]|\\(?:["\\\/bfnrt]|u[0-9a-fA-F]{4}))*)"/gc) { my $s = $1; my %u = (b=>"\b", f=>"\f", n=>"\n", r=>"\r", t=>"\t");
    $s =~ s/\\(?:u(....)|(.))/defined $1 ? chr hex $1 : $u{$2} \/\/ $2/ge; return $s }
  return $1 + 0 if /\G(-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?)/gc;
  return 1 if /\Gtrue/gc; return 0 if /\Gfalse/gc; return undef if /\Gnull/gc;
  bad('malformed JSON') }
sub decode { my ($o, $t) = @_; local $_ = $t // ''; pos() = 0; my $v = val($o->{relaxed}, 0); ws($o->{relaxed}); bad('garbage after the JSON') if pos() < length; $v }
sub decode_json { JSON::PP->new->decode($_[0]) }
1;
PERL
fi
if ! perl -MDigest::MD5 -e 1 2>/dev/null; then
  mkdir -p "$WORK/perl/Digest"; case ":${PERL5LIB:-}:" in *":$WORK/perl:"*) ;; *) export PERL5LIB="$WORK/perl${PERL5LIB:+:$PERL5LIB}";; esac
  cat > "$WORK/perl/Digest/MD5.pm" <<'PERL'
package Digest::MD5; use strict;
sub import { no strict 'refs'; *{caller().'::md5_hex'} = \&md5_hex }
sub md5_hex { my $f = "$ENV{LAB_AUDIT_WORK}/md5"; open(my $o, '>', $f) or die "md5: $!"; print $o $_[0]; close $o; my $h = `md5sum < '$f'`; $h =~ /^([0-9a-f]{32})/ or die "md5sum failed"; $1 }
1;
PERL
  export LAB_AUDIT_WORK="$WORK"
fi

# ============================================================================================================
# helper programs (perl, core modules only) written to $WORK
# ============================================================================================================
cat > "$WORK/redact.pl" <<'PERL'
undef $/; my $t = <STDIN>; $t = '' unless defined $t;
$t =~ s/\b(NO)?PASSWD:/${1}PASSWD__TAG/g;
$t =~ s/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)/[REDACTED PRIVATE KEY]/gs;
$t =~ s/\bsk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_\-]{16,}/[REDACTED:sk]/g;
$t =~ s/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/[REDACTED:github]/g;
$t =~ s/\bglpat-[A-Za-z0-9_\-]{16,}/[REDACTED:gitlab]/g;
$t =~ s/\bxox[abprs]-[A-Za-z0-9\-]{10,}/[REDACTED:slack]/g;
$t =~ s/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/[REDACTED:aws]/g;
$t =~ s/\bAIza[0-9A-Za-z_\-]{30,}/[REDACTED:gcp]/g;
$t =~ s/\bhf_[A-Za-z0-9]{20,}/[REDACTED:hf]/g;
$t =~ s/\bnpm_[A-Za-z0-9]{30,}/[REDACTED:npm]/g;
$t =~ s/\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*/[REDACTED:jwt]/g;
$t =~ s/\$(?:1|5|6|y|2[aby])\$[A-Za-z0-9.\/\$]{8,}/[REDACTED:hash]/g;
$t =~ s{(discord(?:app)?\.com/api(?:/v\d+)?/webhooks/)\d+/[A-Za-z0-9_\-]+}{$1\[REDACTED:webhook]}gi;
$t =~ s{(hooks\.slack\.com/services/)[A-Za-z0-9/]+}{$1\[REDACTED:webhook]}gi;
$t =~ s{(api\.telegram\.org/bot)\d+:[A-Za-z0-9_\-]+}{$1\[REDACTED:tg]}gi;
$t =~ s{([?&](?:token|key|apikey|api_key|access_token|secret|password|sig|signature)=)[^&\s"']+}{$1\[REDACTED]}gi;
$t =~ s{(\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:)[^@\s/]+@}{$1\[REDACTED]@}gi;
$t =~ s/\bBearer([ \t]+)(?!\[REDACTED)[A-Za-z0-9._~+\/=\-]{12,}/Bearer$1\[REDACTED]/gi;
$t =~ s/(\bAuthorization["']?[ \t]*[:=][ \t]*["']?(?:Bearer|Basic|Token)?[ \t]*)(?!\[REDACTED)[^\s"',;]+/$1\[REDACTED]/gi;
# command-line flags: --api-key X / --password=X / -p style long flags
$t =~ s/(?<![A-Za-z0-9\-])(--?[A-Za-z0-9\-]*(?:api-?key|token|password|passwd|secret)[A-Za-z0-9\-]*)([ =]+)(?!\[REDACTED)("[^"]*"|'[^']*'|[^\s"']+)/$1$2\[REDACTED]/gi;
# key = value / key: value / "key": "value"   (booleans, empty and plural 'tokens' are left alone)
my $keys = qr/[A-Za-z0-9_.\-]*?(?:pass(?:word|wd|phrase)?|secret|token(?![sA-Za-z])|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|authorization|auth[_\-]?(?:token|key|header|secret|password|pass)|auth(?![A-Za-z])|cred(?:ential)?s?|cookie|jwt|salt|webhook|dsn|bearer|master[_\-]?key|signing[_\-]?key|encryption[_\-]?key)[A-Za-z0-9_.\-]*/i;
$t =~ s/(^|[\s"'{,;(])((?:$keys)["']?[ \t]*[:=][ \t]*)(?!\[REDACTED)(?!(?:yes|no|true|false|on|off|none|null|nil|disabled|enabled|0|1)(?:["',;\s]|$))(?!<(?:set|empty))("[^"\n]*"|'[^'\n]*'|[^\s,;"'&]+)/$1$2\[REDACTED]/gim;
$t =~ s/\b[A-Fa-f0-9]{40,}\b/[HEX]/g;
$t =~ s/(?<![A-Za-z0-9_\/.\-])[A-Za-z0-9+_]{40,}={0,2}(?![A-Za-z0-9_\/.\-])/[BLOB]/g;
$t =~ s/PASSWD__TAG/PASSWD:/g;
print $t;
PERL

cat > "$WORK/tldr.pl" <<'PERL'
my $re = qr/$ENV{TL_RE}/i;
my $ne = (defined $ENV{TL_NOISE} && length $ENV{TL_NOISE}) ? qr/$ENV{TL_NOISE}/i : undef;
my $top = $ENV{TL_TOP} || 8;
my (%cnt,%last,%lts,%ord); my ($n,$m)=(0,0);
while (my $l = <STDIN>) {
  $n++; chomp $l;
  next unless $l =~ $re;
  next if $ne && $l =~ $ne;
  $m++;
  my ($ts) = $l =~ /^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d)?|[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)/;
  my $k = $l;
  $k =~ s/^\d{4}-\d\d-\d\dT[\d:.]+[+-]\d{2}:?\d{2}\s+\S+\s+//;
  $k =~ s/^\[?\d{4}-\d\d-\d\d[T ][\d:.,]+(?:Z|[+-]\d\d:?\d\d)?\]?\s*//;
  $k =~ s/^[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d\s+\S+\s+//;
  $k =~ s/^\[\s*[\d.]+\]\s*//;
  $k =~ s/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/UUID/gi;
  $k =~ s/0x[0-9a-f]+/0xN/gi; $k =~ s/\b\d{1,3}(?:\.\d{1,3}){3}\b/IP/g; $k =~ s/\d+/N/g; $k =~ s/\s+/ /g;
  $k = substr($k,0,170);
  $cnt{$k}++; $last{$k}=$l; $lts{$k}=$ts // ''; $ord{$k} //= $m;
}
exit 0 unless $m;
print "scanned $n lines, $m matches, ".scalar(keys %cnt)." distinct signatures\n";
my $i=0;
for my $k (sort { $cnt{$b} <=> $cnt{$a} || $ord{$a} <=> $ord{$b} } keys %cnt) {
  last if ++$i > $top;
  printf "%5dx %s%s\n", $cnt{$k}, $k, ($lts{$k} ? "  [last $lts{$k}]" : '');
}
PERL

cat > "$WORK/llama.pl" <<'PERL'
# llama-server / llama.cpp log digest: startup config (latest), tok/s, http, context events, errors.
my $n=0; my $o=0;
my %cfg;                       # cat -> sig -> [order, raw]
my (@gen,@pp,%st,%path,%cli,%ctx,%err);
my @cfgre = (
 ['gpu/offload', qr/ggml_cuda_init: found|Device \d+: .*compute capability|CUDA\d+ (?:model )?buffer size|offloaded \d+\/\d+ layers|using device CUDA/i],
 ['model',       qr/print_info: (?:model (?:type|params|size)|n_ctx_train|n_layer|n_expert|general\.name)|llm_load_print_meta: (?:model (?:type|params|size)|n_ctx_train|n_layer|n_expert)|general\.name/i],
 ['context/kv',  qr/\bn_ctx(?:_seq|_slot|_per_seq)?\s*=|new slot.*n_ctx|KV (?:self|buffer) size|kv_unified|flash_attn\s*=|\bn_u?batch\s*=|type_[kv]\s*=/i],
 ['rope/yarn',   qr/rope|yarn|n_ctx_orig|freq_(?:base|scale)/i],
 ['server',      qr/server is listening|listening on|api.?key|total_slots|chat template|jinja|metrics/i],
);
my $errre = qr/CUDA error|cudaMalloc|out of memory|failed to allocate|GGML_ASSERT|failed to load|error loading|unable to load|terminate called|segmentation|SIGSEGV|aborted|failed to (?:decode|process|find|start|bind)|couldn't bind|address already in use|decode.*failed|llama_decode|\berror\b|\bERR\b|\bfatal\b|illegal memory access|device-side assert|\bXid\b/i;
my $errno = qr/errors?=0|0 errors|no errors?/i;
my $ctxre = qr/truncat|context shift|exceeds the available context|prompt is too long|failed to find free slot|context size exceeded|n_ctx.*exceed|exceed_context|cache.*full|kv cache.*(?:full|fail)/i;
sub sig { my $k=shift; $k =~ s/^\d{4}-\d\d-\d\d[T ][\d:.,]+\S*\s*//; $k =~ s/0x[0-9a-f]+/0xN/gi; $k =~ s/\b\d{1,3}(?:\.\d{1,3}){3}\b/IP/g; $k =~ s/\d+(?:\.\d+)?/N/g; $k =~ s/\s+/ /g; substr($k,0,150) }
while (my $l = <STDIN>) {
  $n++; chomp $l; $o++;
  for my $c (@cfgre) { if ($l =~ $c->[1]) { my $s = sig($l); $cfg{$c->[0]}{$s} = [$o, substr($l,0,200)]; last } }
  if ($l =~ /(prompt )?eval time\s*=\s*([\d.]+) ms\s*\/\s*(\d+) (?:tokens|runs).*?([\d.]+) tokens per second/) {
    my @r = ($3+0, $2+0, $4+0); if ($1) { push @pp, \@r } else { push @gen, \@r }
  }
  if ($l =~ /request:\s+(GET|POST|PUT|DELETE|OPTIONS)\s+(\S+)\s+(\S+)\s+(\d{3})/) { $st{$4}++; $path{"$1 $2"}++; $cli{$3}++; }
  if ($l =~ $ctxre) { $ctx{sig($l)}++ }
  if ($l =~ $errre && $l !~ $errno && $l !~ /request:\s+(?:GET|POST)/) { $err{sig($l)}++ }
}
print "lines scanned: $n\n";
for my $c (map {$_->[0]} @cfgre) {
  next unless $cfg{$c};
  my @k = sort { $cfg{$c}{$a}[0] <=> $cfg{$c}{$b}[0] } keys %{$cfg{$c}};
  @k = @k[-7..-1] if @k > 7;
  print "[$c]\n"; print "  $cfg{$c}{$_}[1]\n" for @k;
}
sub stats { my ($name,$a)=@_; return unless @$a; my ($tk,$ms)=(0,0); my @v;
  for (@$a) { $tk+=$_->[0]; $ms+=$_->[1]; push @v,$_->[2] if $_->[0] >= 8 }
  my @s = sort { $a <=> $b } @v; my $w = $ms ? $tk/$ms*1000 : 0;
  my $med = @s ? $s[int(@s/2)] : 0;
  my @l5 = map { sprintf "%.1f", $_->[2] } @{$a}[-5..-1 > @$a ? 0 : -5 ..-1] if 0;
  my @last = map { sprintf "%.1f", $_->[2] } (@$a > 5 ? @{$a}[-5..-1] : @$a);
  printf "%s: %d reqs, weighted %.1f tok/s, median %.1f, min %.1f, max %.1f; last: %s\n", $name, scalar(@$a), $w, $med, ($s[0]//0), ($s[-1]//0), join(' ',@last); }
print "[speed]\n"; stats('  generation', \@gen); stats('  prompt-eval', \@pp);
if (%st) {
  print "[http]\n  status: ".join(' ', map {"$_=$st{$_}"} sort keys %st)."\n";
  my @p = sort { $path{$b} <=> $path{$a} } keys %path; @p=@p[0..($#p>3?3:$#p)];
  print "  paths: ".join(', ', map {"$_ x$path{$_}"} @p)."\n";
  my @c = sort { $cli{$b} <=> $cli{$a} } keys %cli; @c=@c[0..($#c>4?4:$#c)];
  print "  clients: ".join(', ', map {"$_ x$cli{$_}"} @c)."\n";
}
sub top { my ($t,$h)=@_; return unless %$h; print "[$t]\n"; my $i=0;
  for (sort { $h->{$b} <=> $h->{$a} } keys %$h) { last if ++$i>6; printf "  %5dx %s\n", $h->{$_}, $_ } }
top('context/truncation events', \%ctx); top('errors', \%err);
PERL

cat > "$WORK/llproc.pl" <<'PERL'
# stdin: "pid args..." ; prints key llama-server params per process
while (<STDIN>) {
  chomp; my ($pid,$a) = /^\s*(\d+)\s+(.*)$/ or next;
  my @o;
  my %f = (model=>qr/(?:^|\s)(?:-m|--model)[ =](\S+)/, ctx=>qr/(?:^|\s)(?:-c|--ctx-size)[ =](\d+)/, ngl=>qr/(?:^|\s)(?:-ngl|--n-gpu-layers|--gpu-layers)[ =](\S+)/,
    port=>qr/--port[ =](\d+)/, host=>qr/--host[ =](\S+)/, parallel=>qr/(?:^|\s)(?:-np|--parallel)[ =](\d+)/, batch=>qr/(?:^|\s)(?:-b|--batch-size)[ =](\d+)/,
    ubatch=>qr/(?:^|\s)(?:-ub|--ubatch-size)[ =](\d+)/, ctk=>qr/(?:^|\s)(?:-ctk|--cache-type-k)[ =](\S+)/, ctv=>qr/(?:^|\s)(?:-ctv|--cache-type-v)[ =](\S+)/,
    threads=>qr/(?:^|\s)(?:-t|--threads)[ =](\d+)/, split=>qr/(?:^|\s)(?:-ts|--tensor-split)[ =](\S+)/, moe=>qr/(--n-cpu-moe[ =]\d+|(?:-ot|--override-tensor)[ =]\S+)/);
  for my $k (qw(model ctx ngl port host parallel batch ubatch ctk ctv threads split moe)) { if ($a =~ $f{$k}) { my $v=$1; $v =~ s{.*/}{} if $k eq 'model'; push @o, "$k=$v" } }
  push @o, 'host=127.0.0.1(default)' unless $a =~ /--host/;
  push @o, ($a =~ /(?:^|\s)(?:-fa|--flash-attn)(?:[ =](\S+))?/ ? 'flash-attn='.($1 // 'on') : 'flash-attn=off/unset');
  my @r = $a =~ /(--(?:rope|yarn)-[a-z\-]+[ =]\S+)/g; push @o, @r if @r;
  push @o, map { $a =~ /\Q$_\E(?:\s|$)/ ? ($_) : () } qw(--jinja --mlock --no-mmap --metrics --no-webui --slots);
  push @o, ($a =~ /--api-key(?:-file)?[ =]\S+/ ? 'PROTECTED-BY-API-KEY' : 'NO-API-KEY(open to any caller)');
  print "pid $pid: ".join(' ',@o)."\n";
}
PERL

cat > "$WORK/jprops.pl" <<'PERL'
use JSON::PP; my $mode = shift; local $/; my $raw = <STDIN>; my $j = eval { decode_json($raw) }; if (!$j) { print "(non-JSON response)\n"; exit }
sub s80 { my $v=shift; $v = defined $v ? "$v" : ''; $v =~ s/\s+/ /g; length($v)>80 ? substr($v,0,80).'...' : $v }
if ($mode eq 'props') {
  my $g = $j->{default_generation_settings} || {}; my $p = $g->{params} || {};
  my @o; push @o, "n_ctx=".($g->{n_ctx}//$p->{n_ctx}//'?');
  for my $k (qw(total_slots model_alias model_path build_info)) { push @o, "$k=".s80($j->{$k}) if defined $j->{$k} }
  push @o, "chat_template=".(length($j->{chat_template}//'')?'yes':'no');
  push @o, "modalities=".join('+',map {$_ eq 'JSON::PP::true'?'':$_} keys %{$j->{modalities}}) if ref $j->{modalities} eq 'HASH';
  print join(' ',@o)."\n";
} elsif ($mode eq 'slots') {
  my $a = ref $j eq 'ARRAY' ? $j : []; print join(' ', map { "slot".($_->{id}//'?').":n_ctx=".($_->{n_ctx}//'?').($_->{is_processing}?"(busy)":"(idle)") } @$a)."\n";
} elsif ($mode eq 'models') {
  my $d = $j->{data} || $j->{models} || []; print join(', ', map { s80($_->{id}//$_->{name}//$_->{model}) } @$d)."\n";
}
PERL

cat > "$WORK/auth.pl" <<'PERL'
my (%f,%fu,%fi,%ai,%au,%am); my ($sudo_fail,$sudo_ok)=(0,0); my $n=0;
while (<STDIN>) { $n++;
  if (/Failed (?:password|none|publickey) for (?:invalid user )?(\S+) from (\S+)/) { $f{total}++; $fu{$1}++; $fi{$2}++ }
  elsif (/Invalid user (\S*) from (\S+)/) { $f{invalid}++; $fu{$1}++; $fi{$2}++ }
  elsif (/Accepted (\S+) for (\S+) from (\S+)/) { $am{$1}++; $au{$2}++; $ai{$3}++ }
  if (/sudo:.*(?:authentication failure|incorrect password)/) { $sudo_fail++ }
  if (/sudo:\s+\S+ : .*COMMAND=/) { $sudo_ok++ }
}
sub top { my ($h,$k)=@_; my @s = sort { $h->{$b} <=> $h->{$a} } keys %$h; @s=@s[0..($#s>$k-1?$k-1:$#s)]; join(', ', map {"$_ x$h->{$_}"} @s) }
printf "#stats failed=%d invalid=%d acc_pw=%d acc_pk=%d fail_ips=%d sudo_fail=%d\n", $f{total}//0, $f{invalid}//0, $am{password}//0, $am{publickey}//0, scalar(keys %fi), $sudo_fail;
exit 0 unless $n;
print "lines scanned: $n\n";
print "failed/invalid logins: ".(($f{total}//0)+($f{invalid}//0))." from ".scalar(keys %fi)." sources; top users: ".top(\%fu,5)."; top sources: ".top(\%fi,5)."\n" if %fi;
print "accepted: ".join(' ', map {"$_=$am{$_}"} sort keys %am)."; users: ".top(\%au,5)."; sources: ".top(\%ai,6)."\n" if %am;
print "sudo: $sudo_ok commands logged, $sudo_fail auth failures\n" if $sudo_ok || $sudo_fail;
PERL

cat > "$WORK/envnames.pl" <<'PERL'
# stdin: env-style lines. Allow-listed non-secret names (and any boolean) show values; everything else shows only its length.
my $allow = qr/(?:HOST|PORT|BIND|URL|URI|ENABLE|DISABLE|REQUIRE|TAG|IMAGE|TZ|LOG|DEBUG|MODE|DIR|PATH|NAME|CTX|MODEL|REPLICAS|WORKERS|TIMEOUT|LIMIT|MAX|MIN|PUID|PGID|ORIGIN|CORS|LEVEL|STORE|SIGNUP|ROLE)/i;
my $deny  = qr/KEY|SECRET|TOKEN|PASS|CRED|SALT|PRIVATE|COOKIE|DSN/i;
while (<STDIN>) { chomp; next unless /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/; my ($k,$v)=($1,$2); $v =~ s/^(["'])(.*)\1$/$2/;
  if ($v =~ m{://[^/]+/.{12,}}) { print "$k=<url with long path hidden:".length($v)."ch>\n" }
  elsif ($v =~ /^(?:true|false|yes|no|on|off|0|1|none)$/i || ($k =~ $allow && $k !~ $deny)) { print "$k=$v\n" } else { print "$k=<".(length $v ? "set:".length($v)."ch" : "empty").">\n" } }
PERL

# ============================================================================================================
# generic helpers
# ============================================================================================================
have() { command -v "$1" >/dev/null 2>&1; }
to()   { local s=$1; shift; if declare -F "$1" >/dev/null || ! have timeout; then "$@"; else timeout "$s" "$@"; fi; }   # timeout cannot wrap shell functions
redact() { perl "$WORK/redact.pl"; }
log()  { printf '[lab-audit %3ds] %s\n' "$(( $(date +%s) - START ))" "$*" >&2; }

SUDO_OK=0; PRIV_NOTE=""; SKIPPED=()
is_priv() { [ "$(id -u)" -eq 0 ] || [ "$SUDO_OK" = 1 ]; }
priv() { if [ "$(id -u)" -eq 0 ] || [ "$SUDO_OK" != 1 ]; then "$@"; else sudo -n "$@"; fi; }
need_root_note() { is_priv || SKIPPED+=("$1"); }

setup_priv() {
  if [ "$NO_SUDO" = 1 ]; then PRIV_NOTE="--no-sudo: root-only checks skipped"; return; fi
  if [ "$(id -u)" -eq 0 ]; then SUDO_OK=1; PRIV_NOTE="running as root"; return; fi
  if ! have sudo; then PRIV_NOTE="sudo not installed: root-only checks skipped"; return; fi
  if sudo -n true 2>/dev/null; then SUDO_OK=1
  elif ! id -nG 2>/dev/null | tr ' ' '\n' | grep -qxE 'sudo|wheel|admin'; then PRIV_NOTE="user $(id -un) is not in a sudo group: root-only checks skipped"; return
  else
    echo "[lab-audit] Auth logs, firewall, shadow checks and docker need root. sudo will ask for YOUR password" >&2
    echo "[lab-audit] (sudo reads it; this script never sees or stores it). Press Enter 3x to continue without root." >&2
    sudo -v && SUDO_OK=1
  fi
  if [ "$SUDO_OK" = 1 ]; then
    PRIV_NOTE="sudo (read-only commands only)"
    ( while kill -0 "$$" 2>/dev/null; do sudo -n true 2>/dev/null; sleep 45; done ) & KEEPALIVE=$!
  else PRIV_NOTE="no root: root-only checks skipped"; fi
}

clip() { # clip N  (stdin->stdout): long lines cut, N lines max (head 1/4 + tail 3/4, with an omission marker)
  local n=$1; [ "$BRIEF" = 1 ] && n=$(( n / 2 < 6 ? 6 : n / 2 ))
  cut -c1-300 | awk -v n="$n" '{a[NR]=$0} END{ if(NR<=n){for(i=1;i<=NR;i++)print a[i]; exit}
    h=int(n/4); t=n-h-1; for(i=1;i<=h;i++)print a[i]; printf "... [%d lines omitted] ...\n", NR-h-t; for(i=NR-t+1;i<=NR;i++)print a[i]}'
}
out()  { printf '%s\n' "$@" >> "$BODY"; }
sec()  { printf '\n## %s\n' "$1" >> "$BODY"; log "$1"; }
sub()  { printf '\n### %s\n' "$1" >> "$BODY"; }
blk()  { # stdin -> fenced, redacted, clipped block with a label. Empty input prints nothing.
  local label=$1 n=${2:-30} t="$WORK/blk.$$"
  cat > "$t"; [ -s "$t" ] || return 0
  { printf '\n**%s**\n```\n' "$label"; redact < "$t" | clip "$n" | sed 's/```/'"'''"'/g'; printf '```\n'; } >> "$BODY"
}
kv() { printf -- '- **%s:** %s\n' "$1" "$2" >> "$BODY"; }
finding() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >> "$FIND"; }  # SEV AREA TEXT [FIX]
tldr() { # tldr TOP REGEX [NOISE]  (stdin->stdout) top recurring signatures of matching lines
  TL_TOP=$1 TL_RE=$2 TL_NOISE="${3:-}" perl "$WORK/tldr.pl"
}
ERR_RE='error|fail(ed|ure)?|fatal|panic|segfault|\boom\b|out of memory|killed process|denied|refused|time(d)? ?out|unable to|cannot|can.t |couldn.t|exception|traceback|critical|corrupt|unauthorized|forbidden|\bxid\b|nvrm|throttl|assert|abort|i/o error|call trace|hung task'
NOISE_RE='errors?=0|\b0 errors|no errors?|failed=0|error_count=0|level=debug|\bDEBUG\b|failed to get (?:the )?(?:hostname|nss)'
HW_RE='\bXid\b|NVRM|thermal|throttl|out of memory|oom-kill|Killed process|I/O error|EXT4-fs error|XFS.*error|BTRFS.*error|blk_update_request|nvme.*(?:timeout|reset|error)|ata[0-9.]+.*(?:error|failed|exception)|\bMCE\b|machine check|segfault|link is down|hung task|BUG:|call trace|usb .*disconnect|temperature above threshold|PCIe Bus Error'

HW_NOISE='thermal governor|thermal_sys: Registered|ACPI.*thermal'
size_lines() { # size_lines BYTES -> how many tail lines to show for a log of that size
  local b=$1
  if   [ "$b" -lt 8192 ];     then echo 120
  elif [ "$b" -lt 262144 ];   then echo 60
  elif [ "$b" -lt 5242880 ];  then echo 40
  elif [ "$b" -lt 52428800 ]; then echo 30
  else echo 20; fi
}
human() { awk -v b="$1" 'BEGIN{ s="B K M G T"; split(s,u," "); i=1; while (b>=1024 && i<5) { b/=1024; i++ } printf (i==1?"%d%s":"%.1f%s"), b, u[i] }'; }
perm_loose() { local m; m=$(stat -c %a "$1" 2>/dev/null) || return 1; [ $(( 8#$m & 8#077 )) -ne 0 ]; }

JUNK_DIR_RE='^(node_modules|\.cache|\.git|__pycache__|\.venv|venv|\.npm|\.cargo|\.rustup|\.gradle|\.m2|\.local|snap|\.var|\.mozilla|\.ollama|models?|huggingface|\.nvm|\.pyenv|\.conda|miniconda3|anaconda3|\.thumbnails|\.Trash.*|go|\.vscode-server|\.vscode|\.docker|\.steam|\.wine|Steam)$'
JUNK_FILE_RE='(\.(gguf|bin|iso|img|qcow2|vmdk|ova|tar|tgz|gz|xz|zst|bz2|zip|7z|deb|rpm|AppImage|pyc|swp|png|jpe?g|gif|mp[34]|mkv|pdf|bak|old|orig|save|tmp|state)$)|(\.bak[-.])|(\.deb\.[0-9]+$)|^nohup\.out$|^\.(bash_history|zsh_history|lesshst|viminfo|wget-hsts|sudo_as_admin_successful|Xauthority|ICEauthority|xsession-errors.*|python_history|node_repl_history|mysql_history|psql_history|zcompdump.*|DS_Store)$'
PRUNE=( \( -name node_modules -o -name .git -o -name .cache -o -name venv -o -name .venv -o -name site-packages -o -name models -o -name .local -o -name __pycache__ -o -name .npm -o -name .cargo \) -prune -o )

# dk: docker with sudo fallback
DK_MODE=none
DK_ERR=""
detect_docker() {
  have docker || return 0
  DK_ERR=$(to 10 docker info 2>&1 >/dev/null | head -2)
  if to 10 docker info >/dev/null 2>&1; then DK_MODE=plain
  elif is_priv && [ "$(id -u)" -ne 0 ] && to 10 sudo -n docker info >/dev/null 2>&1; then DK_MODE=sudo
  elif printf '%s' "$DK_ERR" | grep -qi 'permission denied'; then DK_MODE=denied
  else DK_MODE=down; fi
}
dk() { if [ "$DK_MODE" = sudo ]; then sudo -n docker "$@"; else docker "$@"; fi; }
dkt() { local s=$1; shift; if [ "$DK_MODE" = sudo ]; then to "$s" sudo -n docker "$@"; else to "$s" docker "$@"; fi; }

# ============================================================================================================
# 1. SYSTEM
# ============================================================================================================
HOST=$(hostname 2>/dev/null || echo unknown); OS_PRETTY=unknown; OS_ID=""; OS_VER=""; KERNEL=""; CPU_MODEL=""; CORES=""
DOCKER_VER=""; MEM_H=""; IPS=""; ROLE="${LAB_ROLE:-}"; GPU_SUM="none detected"; DOCKER_SUM="not installed"; LLAMA_SUM="none running locally"

sec_system() {
  sec "System"
  OS_PRETTY=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")
  OS_ID=$(. /etc/os-release 2>/dev/null; echo "${ID:-}"); OS_VER=$(. /etc/os-release 2>/dev/null; echo "${VERSION_ID:-}")
  KERNEL=$(uname -r); CORES=$(nproc 2>/dev/null || echo '?')
  CPU_MODEL=$(awk -F: '/model name/{gsub(/^ +/,"",$2);print $2;exit}' /proc/cpuinfo 2>/dev/null); [ -n "$CPU_MODEL" ] || CPU_MODEL=$(lscpu 2>/dev/null | awk -F: '/Model name/{gsub(/^ +/,"",$2);print $2;exit}')
  local mt ma st; mt=$(awk '/^MemTotal/{print $2*1024}' /proc/meminfo); ma=$(awk '/^MemAvailable/{print $2*1024}' /proc/meminfo); st=$(awk '/^SwapTotal/{print $2*1024}' /proc/meminfo)
  MEM_H="$(human "${mt:-0}") total, $(human "${ma:-0}") available, swap $(human "${st:-0}")"
  IPS=$(ip -4 -br a 2>/dev/null | awk '$1!="lo"{print $1"="$3}' | tr '\n' ' ')
  if [ -z "$ROLE" ]; then
    [ -z "$ROLE" ] && [ "$OS_ID" = kali ] && ROLE="kali pentest VM"
    [ -z "$ROLE" ] && ROLE="unknown (set LAB_ROLE=... to label)"
  fi
  kv Hostname "$HOST"; kv Role "$ROLE"; kv OS "$OS_PRETTY"; kv Kernel "$KERNEL ($(uname -m))"
  local virt; virt=$(systemd-detect-virt 2>/dev/null); kv Virtualization "${virt:-unknown}"; kv CPU "$CPU_MODEL x$CORES"; kv Memory "$MEM_H"
  kv Uptime "$(uptime -p 2>/dev/null) | load $(cut -d' ' -f1-3 /proc/loadavg)"; kv "IPv4" "$IPS"
  kv "Default route / DNS" "$(ip route show default 2>/dev/null | head -1 | cut -d' ' -f1-5) | $(awk '/^nameserver/{printf "%s ",$2}' /etc/resolv.conf 2>/dev/null)"
  [ -f /var/run/reboot-required ] && { kv "Reboot required" yes; finding LOW updates "Reboot pending (/var/run/reboot-required)" "reboot in a maintenance window"; }
  local oom; oom=$(awk '/^oom_kill /{print $2}' /proc/vmstat 2>/dev/null); [ "${oom:-0}" -gt 0 ] && { kv "OOM kills since boot" "$oom"; finding MED stability "$oom OOM kills since boot" "check memory limits / model sizes; see Logs section"; }
  # root-fs / disks
  df -PhT -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null | blk "Disks (df)" 20
  df -P -x tmpfs -x devtmpfs -x overlay -x squashfs -x efivarfs 2>/dev/null | awk 'NR>1{gsub("%","",$5); if ($5+0>=85) print $6" "$5}' | while read -r m p; do finding MED disk "$m is ${p}% full" "free space / prune docker images and logs"; done
  df -iP -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null | awk 'NR>1{gsub("%","",$5); if ($5+0>=85) print $6" "$5}' | while read -r m p; do finding MED disk "$m inodes ${p}% used"; done
  lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null | blk "Block devices" 25
  { ps -eo pid,user:12,pcpu,pmem,rss,etime,args --sort=-rss 2>/dev/null | grep -v 'lab-audit\|ps -eo' | head -9 | cut -c1-170; } | blk "Top processes by RSS" 10
  # updates
  if have apt-get; then
    local up sec_up stamp inst; inst=$(timeout 10 apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst'); up=$(grep -c '^Inst' <<<"$inst"); sec_up=$(grep -ci 'security' <<<"$inst"); up=${up:-0}; sec_up=${sec_up:-0}
    stamp=$(stat -c %y /var/lib/apt/periodic/update-success-stamp 2>/dev/null | cut -d' ' -f1); kv "Pending apt upgrades" "$up (security: $sec_up; package lists refreshed ${stamp:-unknown})"
    [ "${sec_up:-0}" -gt 0 ] && finding MED updates "$sec_up pending security package updates" "apt update && apt upgrade"
    [ "${up:-0}" -gt 25 ] && finding LOW updates "$up pending package upgrades" "apt upgrade"
  elif have checkupdates; then kv "Pending pacman updates" "$(checkupdates 2>/dev/null | wc -l)"
  elif have dnf; then kv "Pending dnf updates" "$(dnf -q check-update 2>/dev/null | grep -cE '^[A-Za-z0-9]')"; fi
  case "$OS_ID:$OS_VER" in
    debian:[0-9]|debian:10|ubuntu:1[0-8].*|ubuntu:20.04) finding HIGH os "$OS_PRETTY is end-of-life" "upgrade the OS";;
    debian:11) finding MED os "Debian 11 LTS support ended Aug 2026 - verify and plan an upgrade" "upgrade to Debian 12/13";;
  esac
  if have pveversion; then
    sub "Proxmox"; { pveversion 2>&1; echo; qm list 2>&1; echo; pct list 2>&1; echo; pvesm status 2>&1; } | blk "pveversion / VMs / CTs / storage" 30
    have zpool && zpool status -x 2>&1 | blk "zpool status -x" 8
  fi
  if have timedatectl; then [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = no ] && finding LOW time "NTP not synchronized" "enable systemd-timesyncd/chrony"; fi
}

# ============================================================================================================
# 2. GPU + thermals   (nvidia-smi, then fallbacks: /proc/driver, lspci, sysfs, rocm-smi, dmesg)
# ============================================================================================================
sec_gpu() {
  sec "GPU and temperatures"
  local ok=0 q1 q2 tr
  if have nvidia-smi; then
    to 20 nvidia-smi -L 2>&1 | blk "nvidia-smi -L" 8
    q1='index,name,driver_version,memory.total,memory.used,temperature.gpu,utilization.gpu,power.draw,power.limit,clocks.sm,clocks.max.sm,pstate,fan.speed'
    q2='index,name,driver_version,memory.total,memory.used,temperature.gpu,utilization.gpu'
    if to 20 nvidia-smi --query-gpu=$q1 --format=csv >"$WORK/smi.csv" 2>/dev/null || to 20 nvidia-smi --query-gpu=$q2 --format=csv >"$WORK/smi.csv" 2>/dev/null; then
      ok=1; blk "GPU state (query)" 12 < "$WORK/smi.csv"
      for tr in clocks_event_reasons clocks_throttle_reasons; do
        if to 15 nvidia-smi --query-gpu=index,$tr.active,$tr.hw_thermal_slowdown,$tr.sw_thermal_slowdown,$tr.sw_power_cap,$tr.hw_slowdown --format=csv >"$WORK/smi.thr" 2>/dev/null; then
          blk "Throttle reasons ($tr)" 10 < "$WORK/smi.thr"
          awk -F', *' 'NR>1 && ($3=="Active" || $4=="Active") {print $1}' "$WORK/smi.thr" | while read -r g; do finding MED gpu "GPU $g is thermally throttling right now" "airflow/repaste/power-limit (nvidia-smi -pl)"; done
          break
        fi
      done
      to 15 nvidia-smi --query-gpu=index,temperature.gpu --format=csv,noheader,nounits 2>/dev/null | while IFS=', ' read -r i t; do
        [ -n "${t:-}" ] || continue
        if [ "$t" -ge 85 ]; then finding HIGH gpu "GPU $i at ${t}C" "cooling; lower power limit"; elif [ "$t" -ge 78 ]; then finding MED gpu "GPU $i at ${t}C under current load" "watch; consider power limit"; fi
      done
      to 15 nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv 2>/dev/null | blk "GPU compute processes" 12
      to 20 nvidia-smi -q -d TEMPERATURE,PERFORMANCE,POWER 2>/dev/null | grep -Ei 'slowdown|shutdown|target|gpu current temp|power limit|persistence|performance state' | sed 's/  */ /g' | blk "Temp thresholds / limits" 14
      GPU_SUM=$(nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader 2>/dev/null | paste -sd';' | sed 's/, /, /g')
      [ "$(nvidia-smi --query-gpu=persistence_mode --format=csv,noheader 2>/dev/null | head -1)" = Disabled ] && finding INFO gpu "NVIDIA persistence mode off (cold-start latency after idle)" "nvidia-persistenced"
    else
      to 20 nvidia-smi 2>&1 | head -30 | blk "nvidia-smi (plain fallback)" 30
      to 20 nvidia-smi 2>&1 | grep -qi 'couldn.t communicate\|failed' && finding MED gpu "nvidia-smi fails (driver/kernel module mismatch?)" "reinstall/reload nvidia driver"
    fi
  fi
  if [ "$ok" = 0 ]; then   # fallback chain
    { echo "# lspci"; lspci -nn 2>/dev/null | grep -Ei 'vga|3d|display|nvidia|amd/ati'
      echo "# kernel modules"; lsmod 2>/dev/null | grep -Ei 'nvidia|nouveau|amdgpu|radeon|i915|xe '
      echo "# /dev"; ls /dev/nvidia* /dev/dri 2>&1 | head -12
      echo "# /proc/driver/nvidia"; for f in /proc/driver/nvidia/gpus/*/information; do [ -r "$f" ] && { echo "$f"; head -6 "$f"; }; done
      echo "# sysfs drm"; for c in /sys/class/drm/card[0-9]; do [ -r "$c/device/vendor" ] && echo "$c vendor=$(cat "$c/device/vendor") device=$(cat "$c/device/device" 2>/dev/null)"; done
      have rocm-smi && { echo "# rocm-smi"; rocm-smi --showproductname --showtemp --showmeminfo vram 2>&1 | head -20; }
      echo "# dmesg (gpu)"; priv dmesg 2>/dev/null | grep -Ei 'nvrm|nvidia|amdgpu|xid' | tail -8
    } | blk "GPU fallback probes (no working nvidia-smi)" 45
    if lspci 2>/dev/null | grep -qi nvidia && ! have nvidia-smi; then finding MED gpu "NVIDIA GPU present but nvidia-smi is not installed (no driver?)" "install the NVIDIA driver"; fi
    lspci 2>/dev/null | grep -Ei 'vga|3d' | head -2 | sed 's/^[^ ]* //' | paste -sd';' | { read -r g; [ -n "$g" ] && GPU_SUM="$g (no nvidia-smi)"; }
  fi
  # CPU / board temps
  { for z in /sys/class/thermal/thermal_zone*; do [ -r "$z/temp" ] && echo "$(cat "$z/type" 2>/dev/null): $(( $(cat "$z/temp" 2>/dev/null || echo 0) / 1000 ))C"; done; } 2>/dev/null | blk "Thermal zones" 12
  have sensors && sensors 2>/dev/null | grep -Ei 'temp|fan|Package|Core 0|Tctl|composite' | head -14 | blk "sensors" 14
  for z in /sys/class/thermal/thermal_zone*; do [ -r "$z/temp" ] || continue; local t=$(( $(cat "$z/temp" 2>/dev/null || echo 0) / 1000 )); [ "$t" -ge 95 ] && finding HIGH thermal "$(cat "$z/type") at ${t}C" "cooling"; [ "$t" -ge 85 ] && [ "$t" -lt 95 ] && finding MED thermal "$(cat "$z/type") at ${t}C"; done
  return 0
}

# ============================================================================================================
# 3. NETWORK: listeners + firewall
# ============================================================================================================
sec_net() {
  sec "Network exposure"
  have ss || { out "(ss not installed)"; return; }
  priv ss -H -tulpn 2>/dev/null | awk '{ a=$5; p=a; sub(/.*:/,"",p); h=a; sub(/:[^:]*$/,"",h);
    s=(h ~ /^127\./ || h=="[::1]") ? "loopback" : (h=="0.0.0.0"||h=="*"||h=="[::]"||h=="::") ? "ALL-IFACES" : "lan:" h;
    pr=""; if (match($0,/users:\(\("[^"]+"/)) pr=substr($0,RSTART+9,RLENGTH-10); print $1"\t"p"\t"s"\t"pr }' | sort -u -k1,1 -k2,2n -k3,3 > "$WORK/listen.tsv"
  need_root_note "process names for listening sockets"
  { printf '%-5s %-6s %-22s %s\n' PROTO PORT SCOPE PROCESS; awk -F'\t' '{printf "%-5s %-6s %-22s %s\n",$1,$2,$3,$4}' "$WORK/listen.tsv"; } | blk "Listening sockets (loopback / specific IP / ALL-IFACES)" 50
  local w; w=$(awk -F'\t' '$3=="ALL-IFACES"{print $2}' "$WORK/listen.tsv" | sort -un | tr '\n' ' ')
  kv "Wildcard-bound ports" "${w:-none}"
  local port desc sev
  while IFS=: read -r port sev desc; do
    grep -qP "^(tcp|udp)\t$port\tALL-IFACES" "$WORK/listen.tsv" 2>/dev/null && finding "$sev" network "$desc (port $port) listens on ALL interfaces" "bind to the LAN IP/127.0.0.1, firewall it, require auth"
  done <<'PORTS'
2375:HIGH:Docker API without TLS
23:HIGH:telnet
27017:HIGH:MongoDB
9200:HIGH:Elasticsearch
6379:MED:Redis
5432:MED:PostgreSQL
3306:MED:MySQL/MariaDB
11211:MED:memcached
11434:MED:Ollama (no auth by default)
5900:MED:VNC
21:MED:FTP
445:MED:SMB
2049:MED:NFS
8888:MED:HexStrike MCP / Jupyter default port
111:LOW:rpcbind
631:LOW:CUPS
9100:LOW:node_exporter (unauthenticated metrics)
9090:LOW:Prometheus (unauthenticated)
PORTS
  # firewall
  { have ufw && priv ufw status 2>&1 | head -12
    have nft && { echo "# nft rule count: $(priv nft list ruleset 2>/dev/null | grep -c '^\s*\(ip\|ip6\|tcp\|udp\|iif\|ct\|counter\|accept\|drop\|reject\)')"; }
    have iptables && { echo "# iptables policies:"; priv iptables -S 2>/dev/null | grep -E '^-P' ; priv iptables -S 2>/dev/null | grep -c '^-A' | sed 's/^/# iptables rules: /'; }
    have firewall-cmd && firewall-cmd --state 2>&1; } 2>&1 | blk "Firewall" 25
  local fw_active=0
  have ufw && priv ufw status 2>/dev/null | grep -qi '^Status: active' && fw_active=1
  have nft && [ "$(priv nft list ruleset 2>/dev/null | grep -c 'chain')" -gt 1 ] && fw_active=1
  have iptables && [ "$(priv iptables -S 2>/dev/null | grep -c '^-A')" -gt 3 ] && fw_active=1
  have firewall-cmd && firewall-cmd --state 2>/dev/null | grep -q running && fw_active=1
  if is_priv; then
    local nw; nw=$(awk -F'\t' '$3=="ALL-IFACES"{c++} END{print c+0}' "$WORK/listen.tsv")
    [ "$fw_active" = 0 ] && [ "$nw" -gt 2 ] && finding MED firewall "No active host firewall found and $nw services listen on all interfaces" "ufw default deny incoming; allow LAN only"
  fi
  have docker && [ "$fw_active" = 1 ] && finding INFO firewall "Docker-published ports bypass ufw/iptables INPUT rules" "bind published ports to a specific IP or use DOCKER-USER chain"
  have wg && priv wg show interfaces 2>/dev/null | blk "WireGuard interfaces" 3
}

# ============================================================================================================
# 4. DOCKER
# ============================================================================================================
COMPOSE_FILES=""
sec_docker() {
  sec "Docker"
  detect_docker
  case "$DK_MODE" in
    none) out "(docker not installed)"; return;;
    denied) out "docker is installed but this user cannot reach the daemon (permission denied). Re-run with sudo available (or add the user to the docker group)."; SKIPPED+=("docker (permission denied)"); finding INFO docker "docker present but not inspectable by this user"; return;;
    down) out "docker CLI is installed but the daemon is not reachable: $(printf '%s' "$DK_ERR" | head -1 | cut -c1-160)"; return;;
  esac
  kv "Access" "$DK_MODE"
  dk info --format 'Server {{.ServerVersion}} | storage {{.Driver}} | cgroup {{.CgroupDriver}} v{{.CgroupVersion}} | runtimes {{range $k,$v := .Runtimes}}{{$k}} {{end}}| rootless-opts: {{.SecurityOptions}} | live-restore {{.LiveRestoreEnabled}} | logdriver {{.LoggingDriver}}' 2>&1 | blk "docker info" 4
  DOCKER_VER=$(dk info --format '{{.ServerVersion}}' 2>/dev/null); DOCKER_SUM="v$DOCKER_VER"
  dk ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>&1 | blk "Containers" 45
  local total running; total=$(dk ps -aq 2>/dev/null | wc -l); running=$(dk ps -q 2>/dev/null | wc -l); DOCKER_SUM="$DOCKER_SUM, $running running / $total total"
  dk compose ls 2>&1 | blk "Compose projects" 12
  dk system df 2>&1 | blk "Disk usage (docker system df)" 8
  dk system df -v 2>/dev/null | awk '/^Local Volumes space usage/{f=1;next} /^Build cache/{f=0} f && NF' | head -25 | blk "Volumes (name, size)" 20
  dk network ls --format '{{.Name}} ({{.Driver}})' 2>/dev/null | paste -sd' ' | blk "Networks" 3
  # per-container posture
  local tpl='{{.Name}}|{{.Config.Image}}|priv={{.HostConfig.Privileged}}|user={{.Config.User}}|net={{.HostConfig.NetworkMode}}|pid={{.HostConfig.PidMode}}|cap={{.HostConfig.CapAdd}}|mem={{.HostConfig.Memory}}|ro={{.HostConfig.ReadonlyRootfs}}|rst={{.HostConfig.RestartPolicy.Name}}|restarts={{.RestartCount}}|oom={{.State.OOMKilled}}|state={{.State.Status}}|health={{if .State.Health}}{{.State.Health.Status}}{{end}}|binds={{.HostConfig.Binds}}|ports={{range $p,$c := .HostConfig.PortBindings}}{{$p}}>{{range $c}}{{if .HostIp}}{{.HostIp}}{{else}}ALL{{end}}:{{.HostPort}} {{end}}{{end}}|compose={{index .Config.Labels "com.docker.compose.project.config_files"}}'
  local ids; ids=$(dk ps -aq 2>/dev/null)
  : > "$WORK/containers.tsv"
  local id line name image priv user net pid cap mem ro rst restarts oom state health binds ports comp
  for id in $ids; do
    line=$(dk inspect --format "$tpl" "$id" 2>/dev/null) || continue
    IFS='|' read -r name image priv user net pid cap mem ro rst restarts oom state health binds ports comp <<<"$line"
    name=${name#/}; priv=${priv#priv=}; user=${user#user=}; net=${net#net=}; pid=${pid#pid=}; cap=${cap#cap=}; mem=${mem#mem=}; ro=${ro#ro=}; rst=${rst#rst=}
    restarts=${restarts#restarts=}; oom=${oom#oom=}; state=${state#state=}; health=${health#health=}; binds=${binds#binds=}; ports=${ports#ports=}; comp=${comp#compose=}
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$image" "$state" "$ports" "$binds" >> "$WORK/containers.tsv"
    [ -n "$comp" ] && COMPOSE_FILES="$COMPOSE_FILES"$'\n'"${comp//,/$'\n'}"
    [ "$priv" = true ] && finding HIGH docker "container $name runs --privileged" "drop privileged; grant only the needed devices/caps"
    case "$binds" in *docker.sock*) finding HIGH docker "container $name mounts docker.sock (= root on the host)" "use a socket proxy (tecnativa/docker-socket-proxy) with read-only API";; esac
    case "$binds" in *"[/:"*|*" /:"*) finding HIGH docker "container $name bind-mounts the host root /" ;; esac
    case "$binds" in *"/etc:"*|*"/root:"*|*"/var/run:"*) finding MED docker "container $name bind-mounts sensitive host paths ($binds)";; esac
    [ "$net" = host ] && finding MED docker "container $name uses host networking" "publish only needed ports"
    [ "$pid" = host ] && finding MED docker "container $name shares the host PID namespace"
    [ "$cap" != "[]" ] && [ "$cap" != "<no value>" ] && [ -n "$cap" ] && finding LOW docker "container $name adds capabilities $cap"
    [ -z "$user" ] && [ "$state" = running ] && finding INFO docker "container $name runs as root (no USER set)"
    case "$image" in *:latest|*[!:]) [[ "$image" == *:* && "$image" != *:latest ]] || finding INFO docker "container $name uses an unpinned image ($image)" "pin tags/digests so updates are deliberate";; esac
    [ "${restarts:-0}" -ge 3 ] 2>/dev/null && finding MED docker "container $name restarted $restarts times" "docker logs $name"
    [ "$oom" = true ] && finding MED docker "container $name was OOM-killed" "raise mem limit or reduce load"
    [ "$health" = unhealthy ] && finding MED docker "container $name is unhealthy"
    [ "$mem" = 0 ] && [ "$state" = running ] && finding INFO docker "container $name has no memory limit"
    # published ports on all interfaces (ALL = HostIp empty)
    local pp; for pp in $ports; do
      case "$pp" in *">ALL:"*|*">0.0.0.0:"*) local hp=${pp##*:}
        case "$hp" in 6379|5432|3306|27017|9200|2375|11211|8888) finding MED docker "container $name publishes sensitive port $hp on all interfaces" "publish as 127.0.0.1:$hp:... or LAN IP";; esac;; esac
    done
    # notable env flags (allow-listed values only; secrets show length only)
    local envs; envs=$(dk inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" 2>/dev/null | perl "$WORK/envnames.pl")
    case "$envs" in *WEBUI_AUTH=False*|*WEBUI_AUTH=false*) finding HIGH docker "container $name has WEBUI_AUTH=False (no login)" "set WEBUI_AUTH=True";; esac
    case "$envs" in *REQUIRE_API_KEY=false*|*REQUIRE_API_KEY=False*) finding HIGH docker "container $name has REQUIRE_API_KEY=false (open gateway)" "set REQUIRE_API_KEY=true";; esac
    case "$envs" in *APP_BIND_HOST=0.0.0.0*) finding MED docker "container $name binds APP_BIND_HOST=0.0.0.0" "bind the LAN IP";; esac
    case "$envs" in *ENABLE_SIGNUP=True*|*ENABLE_SIGNUP=true*) finding LOW docker "container $name allows open signup";; esac
    case "$name $image" in *open-terminal*|*open_terminal*) printf '%s' "$envs" | grep -qi 'API_KEY\|PASSWORD' || finding MED docker "open-terminal container $name: no API-key/password env var seen" "set an API key; it grants a full shell";; esac
    case "$name $image" in *litellm*) printf '%s' "$envs" | grep -qi 'MASTER_KEY' || finding MED docker "litellm container $name: no LITELLM_MASTER_KEY env (verify master_key in config)" ;; esac
    printf '%s %s\n' "$name" "$envs" | grep -o 'NAME_DUMMY' >/dev/null 2>&1
  done
  # postures table (one line per container)
  awk -F'\t' '{printf "%-28s %-9s %s\n",$1,$3,$4}' "$WORK/containers.tsv" | blk "Container -> state -> published ports (ALL = every interface)" 40
  # compose files: validate
  COMPOSE_FILES=$(printf '%s\n' "$COMPOSE_FILES" | sed '/^$/d' | sort -u)
  if [ -n "$COMPOSE_FILES" ]; then
    local f d res bad=0
    : > "$WORK/compose.chk"
    while IFS= read -r f; do
      [ -r "$f" ] || { echo "UNREADABLE $f" >> "$WORK/compose.chk"; continue; }
      d=$(dirname "$f")
      res=$(cd "$d" && to 30 docker compose -f "$f" config -q 2>&1 | head -4)
      if [ -n "$res" ]; then echo "WARN $f: $res" >> "$WORK/compose.chk"; bad=$((bad+1)); else echo "OK   $f" >> "$WORK/compose.chk"; fi
    done <<<"$COMPOSE_FILES"
    blk "Compose files behind running containers (config validation)" 25 < "$WORK/compose.chk"
    [ "$bad" -gt 0 ] && finding MED config "$bad compose file(s) fail 'docker compose config' (missing env vars or syntax)" "see Docker section"
  fi
  # daemon.json + exposure
  [ -r /etc/docker/daemon.json ] && blk "/etc/docker/daemon.json" 25 < /etc/docker/daemon.json
  ls -l /var/run/docker.sock 2>/dev/null | blk "docker.sock perms" 2
  getent group docker 2>/dev/null | cut -d: -f4 | tr ',' ' ' | { read -r u; [ -n "$u" ] && finding INFO docker "Users in the docker group (root-equivalent): $u"; }
  # container log tldr (running only, bounded)
  sub "Container logs (last 48h / 800 lines): top error signatures"
  local c cn shown=0
  for c in $(dk ps --format '{{.Names}}' 2>/dev/null | head -30); do
    case "$c" in *llama*|*ollama*|*vllm*|*kobold*) continue;; esac
    dk logs --since 48h --tail 800 "$c" 2>&1 | tldr 4 "$ERR_RE" "$NOISE_RE" | blk "$c" 7
  done
  for c in $(dk ps --format '{{.Names}}' 2>/dev/null | grep -Ei 'llama|ollama|vllm|kobold'); do
    dk logs --tail 4000 "$c" 2>&1 | perl "$WORK/llama.pl" | blk "llama container $c" 45
  done
  # litellm supply-chain check (README: PyPI 1.82.7/1.82.8 were malware)
  for c in $(dk ps --format '{{.Names}}' 2>/dev/null | grep -i litellm); do
    local v; v=$(dkt 15 exec "$c" python -c 'import importlib.metadata as m; print(m.version("litellm"))' 2>/dev/null)
    [ -n "$v" ] && { kv "litellm version in $c" "$v"; case "$v" in 1.82.7|1.82.8) finding HIGH supply-chain "litellm $v in container $c is a known-malicious release" "rotate EVERY key reachable from that host, rebuild from a clean version";; esac; }
  done
  # memory-store candidates for the shared-memory design
  awk -F'\t' '{print $1" "$2}' "$WORK/containers.tsv" | grep -Ei 'qdrant|chroma|weaviate|milvus|pgvector|postgres|redis|neo4j|mem0|letta|zep|lancedb|valkey|meilisearch|open-?webui|hermes|litellm|omniroute|grafana|prometheus|wazuh' | blk "Memory/observability-relevant containers already running" 20
  [ "${LLAMA_SUM:-}" = "" ] || true
}

# ============================================================================================================
# 5. LLAMA endpoints, processes, logs
# ============================================================================================================
# ============================================================================================================
# 4b. RUNNING ENVIRONMENTS AND THEIR LOAD  (containers by project, VMs, services, venv/node procs, sessions)
# ============================================================================================================
ENV_SUM=""
sec_envs() {
  sec "Running environments and load"
  # --- load, sampled (not lifetime averages)
  { echo "loadavg $(cut -d' ' -f1-3 /proc/loadavg) on ${CORES:-?} cores"
    for p in cpu memory io; do [ -r "/proc/pressure/$p" ] && echo "PSI $p: $(head -1 "/proc/pressure/$p")"; done
    free -m 2>/dev/null | awk 'NR==2{printf "mem used %dM of %dM, available %dM\n",$3,$2,$7} NR==3{printf "swap used %dM of %dM\n",$3,$2}'; } | blk "Load snapshot" 8
  have vmstat && vmstat 1 3 2>/dev/null | blk "vmstat 3s sample (r=runnable, b=blocked, si/so=swap, wa=iowait)" 6
  have iostat && iostat -dxz 1 2 2>/dev/null | awk '/^Device/{n++} n==2' | blk "iostat (2nd sample)" 10
  COLUMNS=200 top -b -n 2 -d 2 2>/dev/null | awk '/^top - /{n++} n==2' | sed -n '3,4p;6,14p' | blk "Top by CPU (2s sampled)" 14
  have systemd-cgtop && to 20 systemd-cgtop -b -n 2 -d 2 --depth=2 -c 2>/dev/null | awk '/^(Control Group|CGroup)/{n++} n==2' | head -14 | blk "systemd cgroups by CPU (services/slices)" 14
  local load1 cores; load1=$(cut -d' ' -f1 /proc/loadavg); cores=${CORES:-1}
  awk -v l="$load1" -v c="$cores" 'BEGIN{exit !(l > c*1.5)}' && finding MED load "1-min load $load1 on $cores cores (CPU saturated)" "find the culprit in 'Top by CPU'"
  [ -r /proc/pressure/memory ] && awk '/^some/{split($2,a,"="); exit !(a[2]+0 > 10)}' /proc/pressure/memory && finding MED load "Memory pressure (PSI some avg10 above 10%): the host is stalling on memory" "lower model ctx/parallel slots or move a container"
  # --- containers grouped by compose project with load + IO
  local nrun=0
  if [ "$DK_MODE" = plain ] || [ "$DK_MODE" = sudo ]; then
    dk ps --format '{{.Names}}\t{{.Label "com.docker.compose.project"}}\t{{.Status}}\t{{.Image}}' 2>/dev/null > "$WORK/dk.ps"
    dk stats --no-stream --format '{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}\t{{.PIDs}}' 2>/dev/null > "$WORK/dk.stats"
    nrun=$(wc -l < "$WORK/dk.ps")
    awk -F'\t' 'NR==FNR{proj[$1]=($2==""?"-":$2); img[$1]=$4; next}
      {cpu=$2; gsub("%","",cpu); printf "%07.2f\t%-14s %-26s cpu %6s mem %-22s (%s) net %-18s blk %-18s pids %s | %s\n", cpu, proj[$1], $1, $2, $3, $4, $5, $6, $7, img[$1]}' "$WORK/dk.ps" "$WORK/dk.stats" \
      | sort -rn | cut -f2- | blk "Containers: project / name / load (sorted by CPU)" 40
    awk -F'\t' '{m=$4; gsub("%","",m); if (m+0 > 90) print $1" "$4}' "$WORK/dk.stats" | while read -r n m; do finding MED load "container $n is at $m of its memory limit" "raise the limit or reduce load"; done
  fi
  # --- virtual machines / LXC
  { have qm && { echo "# Proxmox QEMU (qm list)"; priv qm list 2>&1 | head -20; }
    have pct && { echo "# Proxmox LXC (pct list)"; priv pct list 2>&1 | head -20; }
    have virsh && { echo "# libvirt"; priv virsh -c qemu:///system list --all 2>&1 | head -15; }
    have lxc-ls && { echo "# LXC"; lxc-ls -f 2>&1 | head -15; }; } | blk "VMs / system containers" 40
  ps -eo pid=,pcpu=,rss=,args= 2>/dev/null | grep -E 'qemu-system|/kvm( |$)' | grep -v grep | perl -ne '
      my ($pid,$cpu,$rss,$a)=/^\s*(\d+)\s+([\d.]+)\s+(\d+)\s+(.*)$/ or next;
      my ($id)=$a=~/-id\s+(\d+)/; my ($n)=$a=~/-name\s+(?:guest=)?([^,\s]+)/;
      printf "vm %s %-22s cpu %5s%% (lifetime avg) rss %dM\n", $id//"?", $n//"?", $cpu, $rss/1024;' | blk "Running VM processes (QEMU/KVM)" 20
  # --- non-docker runtimes: venvs, conda, node, java, python apps
  ps -eo pid=,user:12=,pcpu=,rss=,args= 2>/dev/null | grep -E '/(\.?venv|\.?env|conda|miniconda3|anaconda3|\.nvm|fnm_multishells|site-packages|node_modules/\.bin)/|(^| )(python3?|node|java|uvicorn|gunicorn|npm|npx|ruby|php-fpm[0-9.]*|dotnet) ' | grep -v 'lab-audit\|grep' \
    | awk '{pid=$1; u=$2; cpu=$3; rss=$4; $1=$2=$3=$4=""; sub(/^ +/,""); printf "%7d %-10s cpu %5s%% rss %5dM  %.150s\n", pid,u,cpu,rss/1024,$0}' | sort -k6 -nr | head -25 | blk "Python / Node / Java app processes (venv, conda, nvm aware)" 25
  { have screen && screen -ls 2>&1 | grep -E '^\s+[0-9]+\.'; have tmux && tmux ls 2>&1 | grep -v 'no server\|error connecting'; for d in /run/screen/S-* /tmp/tmux-*; do [ -d "$d" ] && priv ls "$d" 2>/dev/null | sed "s#^#$d/#"; done; } 2>/dev/null | blk "screen / tmux sessions" 10
  # --- services
  local nsvc=0
  if have systemctl; then
    nsvc=$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | wc -l)
    systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{sub(/\.service$/,"",$1); printf "%s ", $1}' | fold -w 160 -s | blk "Running services ($nsvc)" 8
    systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'llama|ollama|vllm|litellm|omniroute|hermes|open-?webui|grafana|prometheus|node_exporter|wazuh|qdrant|redis|postgres|nginx|caddy|traefik|wg-quick|frp|docker|containerd|libvirt|pve' | paste -sd' ' | blk "Lab-relevant services running" 3
  fi
  local nvenv; nvenv=$(ps -eo args= 2>/dev/null | grep -cE '/(\.?venv|conda|miniconda3|\.nvm)/')
  ENV_SUM="$nrun containers running; ${nsvc} systemd services; ${nvenv} venv/conda/nvm processes; load $load1 on $cores cores"
  return 0
}


probe_endpoint() { # name url
  local name=$1 u=${2%/} key="${LLAMA_API_KEY:-}" auth=() code props slots models metrics
  [ -n "$key" ] && auth=(-H "Authorization: Bearer $key")
  code=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 5 "${auth[@]}" "$u/health" 2>/dev/null)
  if [ -z "$code" ] || [ "$code" = 000 ]; then echo "$name $u -> UNREACHABLE (off, wrong port, or firewalled)"; return; fi
  echo "$name $u -> /health HTTP $code"
  # llama-server keeps /health, /models and /v1/models public even with --api-key; /props needs the key.
  # So: /props WITHOUT a key -> 200 = open, 401 = protected, 404 (old build without /props) = unknown, no finding.
  # That one request is the check. The details below only run with a key, or when the server is open anyway: an
  # authed server is never sent a stream of keyless requests it can only refuse.
  local open; open=$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 5 "$u/props" 2>/dev/null)
  if [ "$open" = 200 ]; then
    local host; host=$(printf '%s' "$u" | sed -E 's#https?://([^:/]+).*#\1#')
    case "$host" in 127.*|localhost) :;; *) finding MED llama "llama endpoint $name ($u) answers WITHOUT an API key from this host" "enable llama-server api-key auth (LiteLLM/OmniRoute then hold the key) or firewall the port to your gateway host only";; esac
  fi
  if [ -z "$key" ] && [ "$open" != 200 ]; then
    echo "  protected (/props HTTP $open without a key): details skipped; LLAMA_API_KEY=... shows them"
    return
  fi
  props=$(curl -s --connect-timeout 2 --max-time 5 "${auth[@]}" "$u/props" 2>/dev/null | perl "$WORK/jprops.pl" props 2>/dev/null); [ -n "$props" ] && echo "  props: $props"
  slots=$(curl -s --connect-timeout 2 --max-time 5 "${auth[@]}" "$u/slots" 2>/dev/null | perl "$WORK/jprops.pl" slots 2>/dev/null); [ -n "$slots" ] && echo "  slots: $slots"
  models=$(curl -s --connect-timeout 2 --max-time 5 "${auth[@]}" "$u/v1/models" 2>/dev/null | perl "$WORK/jprops.pl" models 2>/dev/null); [ -n "$models" ] && echo "  models: $models"
  metrics=$(curl -s --connect-timeout 2 --max-time 5 "${auth[@]}" "$u/metrics" 2>/dev/null | awk '
    /^llamacpp:prompt_tokens_total /{pt=$2} /^llamacpp:tokens_predicted_total /{gt=$2} /^llamacpp:tokens_predicted_seconds_total /{gs=$2}
    /^llamacpp:prompt_seconds_total /{ps=$2} /^llamacpp:kv_cache_usage_ratio /{kv=$2} /^llamacpp:requests_processing /{rp=$2} /^llamacpp:requests_deferred /{rd=$2} /^llamacpp:n_busy_slots_per_decode /{bs=$2}
    END{ if (pt!=""||gt!="") printf "prompt_tokens=%d gen_tokens=%d gen_avg=%.1f tok/s prompt_avg=%.1f tok/s kv_usage=%s processing=%s deferred=%s", pt, gt, (gs>0?gt/gs:0), (ps>0?pt/ps:0), kv, rp, rd }')
  [ -n "$metrics" ] && echo "  metrics: $metrics" || echo "  metrics: not enabled (start llama-server with --metrics to feed Prometheus/Grafana)"
  [ "$code" = 401 ] && echo "  (auth required: export LLAMA_API_KEY=... to see details)"
}

llama_log_digest() { # label file|-   (stdin when file is -)
  local label=$1 f=$2 sz lines
  if [ "$f" != "-" ]; then
    sz=$(stat -c %s "$f" 2>/dev/null || echo 0); lines=$(size_lines "$sz")
    { echo "file: $f ($(human "$sz"), modified $(stat -c %y "$f" 2>/dev/null | cut -d. -f1)); scanning last 4 MB"; priv tail -c 4194304 "$f" 2>/dev/null | perl "$WORK/llama.pl"; } | blk "llama log: $label" 55
  else
    perl "$WORK/llama.pl" | blk "llama log: $label" 55
  fi
}

sec_llama() {
  sec "Local llama endpoints / processes / logs"
  # processes
  ps -eo pid=,args= 2>/dev/null | grep -Ei '(llama-server|llama\.cpp|llama-cli|llama_cpp|/server .*--(model|port)|ollama serve|vllm|koboldcpp)' | grep -v 'grep\|lab-audit' > "$WORK/llama.ps"
  if [ -s "$WORK/llama.ps" ]; then
    perl "$WORK/llproc.pl" < "$WORK/llama.ps" | blk "Running inference servers (parsed flags)" 12
    redact < "$WORK/llama.ps" | cut -c1-420 | blk "Full command lines (redacted)" 10
    LLAMA_SUM="$(wc -l < "$WORK/llama.ps") inference process(es)"
    grep -q 'api-key' "$WORK/llama.ps" || finding MED llama "llama-server process(es) run without --api-key" "enable api-key auth so the port is useless to other LAN hosts (LiteLLM holds the key)"
    grep -E 'llama-server|llama\.cpp' "$WORK/llama.ps" | grep -vq -- '--host' || true
    grep -E -- '--host[ =](0\.0\.0\.0|::)' "$WORK/llama.ps" >/dev/null && finding MED llama "llama-server bound to 0.0.0.0" "bind the LAN IP only"
    grep -qE -- '(--rope-scaling|--yarn|--rope-scale)' "$WORK/llama.ps" && kv "Context extension" "rope/yarn flags in use (see parsed flags)"
  else
    out "No llama-server/ollama/vllm process on this host."
  fi
  # systemd units
  have systemctl && { for u in $(systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'llama|ollama|vllm|kobold|litellm|hermes|omniroute'); do echo "## $u ($(systemctl is-enabled "$u" 2>/dev/null)/$(systemctl is-active "$u" 2>/dev/null))"; systemctl cat "$u" 2>/dev/null | grep -E '^(ExecStart|Environment|User|WorkingDirectory|Restart)=' | cut -c1-300; done; } | blk "systemd units (llama/litellm/hermes/omniroute)" 30
  # endpoint probes
  if [ "$NO_PROBE" = 0 ]; then
    # Only what you name (--llama) and this host's own servers: each host audits its own llama-server, and the lab's
    # models are reached through OmniRoute, which holds their keys (no LAN-wide probing from every host).
    local eps="$LLAMA_EPS" list=() e
    [ -n "$eps" ] && IFS=',' read -r -a list <<<"$eps"
    # local ports from processes
    local lp; for lp in $(grep -oE -- '--port[ =][0-9]+' "$WORK/llama.ps" 2>/dev/null | grep -oE '[0-9]+'); do list+=("local:$lp=http://127.0.0.1:$lp"); done
    { [ ${#list[@]} -eq 0 ] && echo "no llama endpoint on this host (others: --llama NAME=URL)"
      for e in "${list[@]+"${list[@]}"}"; do probe_endpoint "${e%%=*}" "${e#*=}"; done; } | tee "$WORK/probe.out" | blk "Endpoint probes (health/props/slots/models/metrics)" 40
  fi
  # logs: explicit, discovered files, process stdout/stderr targets, journald, screen/tmux-less
  : > "$WORK/llama.logs"
  local p; for p in "${LLAMA_LOGS[@]+"${LLAMA_LOGS[@]}"}"; do [ -r "$p" ] && echo "$p" >> "$WORK/llama.logs"; done
  for pid in $(awk '{print $1}' "$WORK/llama.ps" 2>/dev/null); do for fd in 1 2; do local tgt; tgt=$(priv readlink "/proc/$pid/fd/$fd" 2>/dev/null); [ -f "$tgt" ] && echo "$tgt" >> "$WORK/llama.logs"; done; done
  to 25 find "$HOME_DIR" /var/log /opt /srv /tmp -maxdepth 4 "${PRUNE[@]}" -type f \( -iname '*llama*.log' -o -iname '*llama*.txt' -o -iname 'server*.log' -o -iname '*ollama*.log' \) -mtime -30 -size +0 -print 2>/dev/null | head -12 >> "$WORK/llama.logs"
  sort -u "$WORK/llama.logs" -o "$WORK/llama.logs"
  local f seen=0; while IFS= read -r f; do [ -n "$f" ] && { llama_log_digest "$(basename "$f")" "$f"; seen=1; }; done < "$WORK/llama.logs"
  have journalctl && for u in $(systemctl list-units --all --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'llama|ollama|vllm|kobold'); do
    priv journalctl -u "$u" --since '72 hours ago' --no-pager -o cat 2>/dev/null | tail -n 6000 | llama_log_digest "journal:$u" -; seen=1; done
  [ "$seen" = 0 ] && out $'\n(No llama log found. If it runs inside screen/tmux, redirect with `| tee ~/llama-desktop.log` or pass --llama-log FILE.)'
  # llama-related kernel / thermal evidence
  priv dmesg 2>/dev/null | grep -Ei 'nvrm|xid|nvidia.*(error|fail)|out of memory.*llama|llama.*killed' | tail -n 400 | tldr 5 '.' | blk "dmesg: GPU/OOM events touching llama" 8
}

# ============================================================================================================
# 6. HOME directory (top level, < 600 MB, junk ignored)
# ============================================================================================================
check_cfg_syntax() { # file -> prints "BROKEN: ..." or nothing
  local f=$1 r
  case "$f" in
    *.json) r=$(perl -MJSON::PP -e 'local $/; open F,"<",$ARGV[0] or exit; my $d=<F>; eval { JSON::PP->new->relaxed->decode($d) }; print $@ if $@' "$f" 2>&1 | head -1 | cut -c1-160);;
    *.yml|*.yaml) if have python3 && python3 -I -c 'import yaml' 2>/dev/null; then r=$(python3 -I -c 'import sys,yaml; list(yaml.safe_load_all(open(sys.argv[1])))' "$f" 2>&1 | tail -1 | cut -c1-160); else return 0; fi;;
    *) return 0;;
  esac
  [ -n "$r" ] && echo "BROKEN $f: $r"
}

sec_home() {
  sec "Home directory: $HOME_DIR (top level, files < 600 MB)"
  [ -d "$HOME_DIR" ] || { out "(not found)"; return; }
  local nbig; nbig=$(find "$HOME_DIR" -maxdepth 1 -type f -size +614399k 2>/dev/null | wc -l)
  find "$HOME_DIR" -maxdepth 1 -type f -size -614400k -printf '%m\t%u\t%s\t%TY-%Tm-%Td\t%f\n' 2>/dev/null | sort -t$'\t' -k5 \
    | awk -F'\t' -v re="$JUNK_FILE_RE" '$5 ~ re {j++; next} {printf "%s %-8s %9d %s %s\n",$1,$2,$3,$4,$5} END{if (j) printf "(%d junk files hidden: archives, models, media, shell history, caches)\n", j}' | blk "Files" 60
  [ "$nbig" -gt 0 ] && out "($nbig files >= 600 MB skipped)"
  # directories
  : > "$WORK/home.dirs"; local d n
  while IFS= read -r d; do n=$(basename "$d"); local sz="-"
    [[ "$n" =~ $JUNK_DIR_RE ]] || sz=$(to 4 du -sxh "$d" 2>/dev/null | cut -f1)
    printf '%-28s %s  %s\n' "$n/" "$(stat -c %y "$d" | cut -d' ' -f1)" "${sz:-?(timeout)}" >> "$WORK/home.dirs"
  done < <(find "$HOME_DIR" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | head -60)
  blk "Directories (name, modified, size; junk dirs not sized)" 50 < "$WORK/home.dirs"
  # project/config discovery
  to 25 find "$HOME_DIR" /opt /srv -maxdepth 4 "${PRUNE[@]}" -type f \( -name 'docker-compose*.y*ml' -o -name 'compose*.y*ml' -o -name 'litellm*.y*ml' -o -name 'config.yaml' -o -name '.env' -o -name '.env.*' -o -name '*.service' \) -print 2>/dev/null | grep -v '\.env\.example$' | head -40 > "$WORK/proj.files"
  blk "Config/compose/.env files found (depth<=4 under home, /opt, /srv)" 40 < "$WORK/proj.files"
  # content of small, interesting top-level files (budgeted)
  local budget=24000 used=0 f sz base lines raw red nsec
  sub "Top-level config files (comments stripped, secrets redacted, size-based clipping)"
  while IFS= read -r f; do
    [ "$used" -gt "$budget" ] && { out "(content budget reached; remaining files listed above only)"; break; }
    base=$(basename "$f"); sz=$(stat -c %s "$f"); [[ "$base" =~ $JUNK_FILE_RE ]] && continue
    [ "$sz" -le 65536 ] || continue; grep -Iq . "$f" 2>/dev/null || continue
    lines=$([ "$sz" -le 4096 ] && echo 60 || echo 40)
    case "$base" in
      .env|.env.*|*.env) perl "$WORK/envnames.pl" < "$f" > "$WORK/f.out"
          nsec=$(grep -c '<set:' "$WORK/f.out"); finding INFO secrets "$f holds $nsec secret-valued variables (names listed in report, values never)" ;;
      .bashrc|.zshrc|.profile|.bash_aliases|.zprofile) grep -E '^\s*(export|alias|source|\.|eval|PATH)|curl|wget|ssh |docker|llama|hermes' "$f" > "$WORK/f.out";;
      .makepkg.conf|.dir_colors|.Xresources|.gtkrc*|.xinitrc|.xprofile|.Xclients|.dmenurc) continue;;
      *.yml|*.yaml|*.conf|*.cfg|*.ini|*.toml|*.service|.gitconfig|.tmux.conf|.screenrc) grep -vE '^\s*(#|;|$)' "$f" > "$WORK/f.out";;
      *.json|*.md|*.txt) cat "$f" > "$WORK/f.out";;
      *) continue;;
    esac
    [ -s "$WORK/f.out" ] || continue
    redact < "$f" | cmp -s - "$f" || { nsec=$(diff <(cat "$f") <(redact < "$f") | grep -c '^<'); [ "$nsec" -gt 0 ] && case "$base" in .env*|*.env) :;; *) finding LOW secrets "$f has $nsec secret-like lines (plaintext credentials at rest)" "move to an env file with mode 600 / secret manager";; esac; }
    used=$(( used + $(wc -c < "$WORK/f.out") ))
    blk "$base ($(human "$sz"), $(stat -c '%a %U' "$f"))" "$lines" < "$WORK/f.out"
    check_cfg_syntax "$f" >> "$WORK/cfg.broken"
  done < <(find "$HOME_DIR" -maxdepth 1 -type f -size -64k 2>/dev/null | sort)
  # secrets / perms hygiene (names + modes only)
  local s
  for s in .netrc .git-credentials .pgpass .my.cnf .npmrc .pypirc .vault-token .kube/config .aws/credentials .config/gh/hosts.yml .docker/config.json .hermes/.env .claude/.credentials.json .env; do
    [ -e "$HOME_DIR/$s" ] && perm_loose "$HOME_DIR/$s" && finding MED perms "$HOME_DIR/$s is readable by group/other (mode $(stat -c %a "$HOME_DIR/$s"))" "chmod 600 $HOME_DIR/$s"
  done
  [ -f "$HOME_DIR/.docker/config.json" ] && grep -q '"auth"' "$HOME_DIR/.docker/config.json" 2>/dev/null && finding LOW secrets "~/.docker/config.json holds a base64 registry credential" "use a credential helper"
  [ -f "$HOME_DIR/.git-credentials" ] && finding MED secrets "~/.git-credentials stores git tokens in plaintext" "use a credential helper / gh auth"
  if [ -d "$HOME_DIR/.ssh" ]; then
    perm_loose "$HOME_DIR/.ssh" && [ "$(stat -c %a "$HOME_DIR/.ssh")" != 700 ] && finding MED perms "~/.ssh mode is $(stat -c %a "$HOME_DIR/.ssh") (want 700)" "chmod 700 ~/.ssh"
    local k r; for k in "$HOME_DIR"/.ssh/id_*; do [ -f "$k" ] || continue; case "$k" in *.pub) continue;; esac
      perm_loose "$k" && finding HIGH perms "SSH private key $k has mode $(stat -c %a "$k")" "chmod 600"
      have ssh-keygen && { r=$(ssh-keygen -y -P '' -f "$k" 2>&1 >/dev/null); [ -z "$r" ] && finding MED ssh "SSH private key $k has NO passphrase" "ssh-keygen -p -f $k (or use an agent / hardware key)"; }
    done
    [ -f "$HOME_DIR/.ssh/authorized_keys" ] && kv "authorized_keys entries" "$(grep -cvE '^\s*(#|$)' "$HOME_DIR/.ssh/authorized_keys")"
  fi
  local h c; for h in .bash_history .zsh_history .python_history; do [ -f "$HOME_DIR/$h" ] || continue
    c=$(grep -cEi 'sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|(password|passwd|api[_-]?key|token|secret)[= ]+[^ ]{6,}|Bearer [A-Za-z0-9._-]{16,}' "$HOME_DIR/$h" 2>/dev/null)
    [ "${c:-0}" -gt 0 ] && finding LOW secrets "$h contains $c lines that look like secrets typed on the command line" "scrub with: sed -i '/pattern/d' $h; use env files / read -s"
  done
  # config syntax across found files + known paths
  local cf; for cf in $(cat "$WORK/proj.files" 2>/dev/null) "$HOME_DIR/.hermes/config.yaml" "$HOME_DIR/.claude/settings.json" /etc/docker/daemon.json; do
    [ -r "$cf" ] && [ "$(stat -c %s "$cf")" -lt 1048576 ] && check_cfg_syntax "$cf" >> "$WORK/cfg.broken"
  done
  sort -u "$WORK/cfg.broken" 2>/dev/null | blk "Broken config syntax (JSON/YAML parse failures)" 12
  [ -s "$WORK/cfg.broken" ] && finding MED config "$(sort -u "$WORK/cfg.broken" | wc -l) config file(s) fail to parse (see Home section)" "fix syntax"
  { have python3 && python3 -I -c 'import yaml' 2>/dev/null; } || out "(YAML syntax checks skipped: PyYAML not importable by python3 -I; compose files are still validated by docker compose)"
  return 0
}

# ============================================================================================================
# 7. LOGS (system), privileged where needed
# ============================================================================================================
sec_logs() {
  sec "System logs (tldr)"
  need_root_note "full journal / auth log / dmesg"
  if have journalctl; then
    priv journalctl -p warning -b --no-pager -o short-iso -n 4000 2>/dev/null | tldr 10 '.' '^-- |systemd\[[0-9]+\]: .*(Started|Stopped|Starting)' | blk "journal: warnings+ this boot (top signatures)" 14
    priv journalctl --list-boots --no-pager 2>/dev/null | tail -3 | blk "Boots" 3
    priv journalctl -k --no-pager -o short-iso -n 6000 2>/dev/null | tldr 8 "$HW_RE" "$HW_NOISE" | blk "kernel: hardware/oom/thermal/disk events" 10
  fi
  { priv dmesg 2>/dev/null || true; } | tail -n 5000 | tldr 8 "$HW_RE" "$HW_NOISE" | blk "dmesg: hardware/oom/thermal/disk events" 10
  last -x -n 8 reboot shutdown 2>/dev/null | head -8 | blk "Recent reboots/shutdowns (crash = 'crash' or unexpected reboot)" 8
  # auth
  local src=""
  local AUTH_LOG="${LAB_AUTH_LOG:-/var/log/auth.log}"
  if [ -e "$AUTH_LOG" ]; then src=file; elif have journalctl; then src=journal; fi
  { if [ "$src" = file ]; then priv tail -c 6000000 "$AUTH_LOG" 2>/dev/null; [ -e "$AUTH_LOG.1" ] && priv tail -c 2000000 "$AUTH_LOG.1" 2>/dev/null
    elif [ -e /var/log/secure ]; then priv tail -c 6000000 /var/log/secure 2>/dev/null
    else priv journalctl -u ssh -u sshd -t sudo --since '14 days ago' --no-pager -o short-iso 2>/dev/null | tail -n 40000; fi; } > "$WORK/auth.raw"
  if [ -s "$WORK/auth.raw" ] && [ "$(grep -vc '^-- ' "$WORK/auth.raw")" -gt 1 ]; then
    perl "$WORK/auth.pl" < "$WORK/auth.raw" > "$WORK/auth.out"
    local st; st=$(head -1 "$WORK/auth.out"); sed -i 1d "$WORK/auth.out"; blk "Auth log (ssh/sudo) summary" 10 < "$WORK/auth.out"
    local failed acc_pw sf; failed=$(sed -E 's/.*failed=([0-9]+).*/\1/' <<<"$st"); acc_pw=$(sed -E 's/.*acc_pw=([0-9]+).*/\1/' <<<"$st"); sf=$(sed -E 's/.*sudo_fail=([0-9]+).*/\1/' <<<"$st")
    [ "${failed:-0}" -ge 50 ] && finding MED auth "$failed failed SSH logins in the retained auth log" "fail2ban/crowdsec; key-only auth; restrict source IPs"
    [ "${acc_pw:-0}" -gt 0 ] && finding MED auth "$acc_pw SSH logins succeeded by PASSWORD" "PasswordAuthentication no"
    [ "${sf:-0}" -ge 5 ] && finding LOW auth "$sf sudo authentication failures logged"
  else out $'\n(no sshd/sudo auth entries found: no sshd here, no auth.log, or root needed)'; fi
  # SMART / raid / zfs
  if have smartctl && is_priv; then
    { for d in $(priv smartctl --scan 2>/dev/null | awk '{print $1}'); do echo "== $d"; priv smartctl -H -A "$d" 2>/dev/null | grep -Ei 'overall-health|result:|temperature|reallocated|pending|uncorrect|wear|percentage used|media and data|critical warning|power_on' | head -9; done; } | blk "SMART health" 30
    priv smartctl --scan 2>/dev/null | awk '{print $1}' | while read -r d; do priv smartctl -H "$d" 2>/dev/null | grep -qiE 'FAILED' && finding HIGH disk "SMART health FAILED on $d" "replace the disk, back up now"; done
  else have smartctl || out $'\n(smartmontools not installed - `apt install smartmontools` for disk health)'; fi
  [ -r /proc/mdstat ] && grep -q '^md' /proc/mdstat && blk "mdstat" 10 < /proc/mdstat
  # biggest logs
  { find /var/log -xdev -type f -size +50M -printf '%s\t%p\n' 2>/dev/null | sort -rn | head -6 | awk -F'\t' '{printf "%8.0f MB  %s\n",$1/1048576,$2}'; } | blk "Oversized logs in /var/log (>50 MB)" 8
  have journalctl && journalctl --disk-usage 2>/dev/null | blk "journal disk usage" 2
  # cron
  { crontab -l 2>/dev/null | grep -vE '^\s*(#|$)'; ls /etc/cron.d 2>/dev/null | sed 's/^/\/etc\/cron.d\//'; systemctl list-timers --no-legend 2>/dev/null | wc -l | sed 's/^/systemd timers: /'; } | blk "Scheduled jobs (user crontab, /etc/cron.d, timers)" 15
  have systemctl && systemctl --failed --no-legend 2>/dev/null | blk "Failed systemd units" 12 && systemctl --failed --no-legend 2>/dev/null | awk '{print $2}' | head -10 | while read -r u; do [ -n "$u" ] && finding MED services "systemd unit failed: $u" "journalctl -u $u"; done
}

# ============================================================================================================
# 8. SECURITY HARDENING
# ============================================================================================================
sec_hardening() {
  sec "Security hardening"
  # ---- sshd effective config ----
  local ssh_ok=0
  if have sshd && is_priv; then priv sshd -T 2>/dev/null > "$WORK/sshd.eff" && [ -s "$WORK/sshd.eff" ] && ssh_ok=1; fi
  if [ "$ssh_ok" = 0 ] && [ -r /etc/ssh/sshd_config ]; then
    cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sed 's/#.*//' | awk 'NF{k=tolower($1); if(!(k in s)){s[k]=1; print}}' > "$WORK/sshd.eff"; ssh_ok=2
  fi
  if [ -s "$WORK/sshd.eff" ]; then
    sv() { awk -v k="$1" 'tolower($1)==k{print tolower($2); exit}' "$WORK/sshd.eff"; }
    local prl pa pe mt x11 gp tf pk; prl=$(sv permitrootlogin); pa=$(sv passwordauthentication); pe=$(sv permitemptypasswords); mt=$(sv maxauthtries); x11=$(sv x11forwarding); gp=$(sv gatewayports); pk=$(sv pubkeyauthentication)
    [ "$ssh_ok" = 2 ] && { prl=${prl:-prohibit-password}; pa=${pa:-yes}; }
    local ssh_src="effective, sshd -T"; [ "$ssh_ok" = 2 ] && ssh_src="parsed from files, defaults assumed"
    [ "$ssh_ok" = 2 ] && { pk=${pk:-yes}; mt=${mt:-6}; x11=${x11:-no}; gp=${gp:-no}; }
    kv "sshd ($ssh_src)" "PermitRootLogin ${prl:-?} | PasswordAuthentication ${pa:-?} | PubkeyAuthentication ${pk:-?} | MaxAuthTries ${mt:-?} | X11 ${x11:-?} | GatewayPorts ${gp:-?} | AllowUsers/Groups $(grep -ciE '^(allowusers|allowgroups)' "$WORK/sshd.eff")"
    [ "$prl" = yes ] && finding HIGH ssh "sshd allows root login with a password (PermitRootLogin yes)" "PermitRootLogin prohibit-password (key only) or no"
    [ "$prl" = prohibit-password ] || [ "$prl" = without-password ] && finding INFO ssh "sshd allows root login by key (needed for Hermes -> Kali?). Restrict with 'Match Address 192.168.1.10' / forced command"
    [ "$pa" = yes ] && finding MED ssh "sshd PasswordAuthentication is enabled" "set PasswordAuthentication no after confirming key login"
    [ "$pe" = yes ] && finding HIGH ssh "sshd PermitEmptyPasswords is yes" "set to no"
    [ "${mt:-6}" -gt 4 ] 2>/dev/null && finding LOW ssh "sshd MaxAuthTries is ${mt:-6}" "MaxAuthTries 3"
    [ "$gp" = yes ] || [ "$gp" = clientspecified ] && finding MED ssh "sshd GatewayPorts is $gp (tunnels can expose internal ports)"
    [ "$x11" = yes ] && finding LOW ssh "sshd X11Forwarding is enabled"
    [ "$pk" = no ] && finding MED ssh "sshd PubkeyAuthentication is disabled"
  else have sshd && out "(sshd config not readable)" ; fi
  # ---- users / sudo ----
  awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | while read -r u; do finding HIGH accounts "Extra UID-0 account: $u" "remove or lock it"; done
  if is_priv; then
    priv awk -F: '($2=="" ){print $1}' /etc/shadow 2>/dev/null | while read -r u; do finding HIGH accounts "Account $u has an EMPTY password" "passwd -l $u"; done
    priv grep -rhE '^\s*[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | sed 's/\s\+/ /g' | head -8 | blk "sudoers NOPASSWD entries" 8
    priv grep -rhE '^\s*[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null | head -1 | grep -q . && finding LOW sudo "NOPASSWD sudo rules exist (fine for automation; make sure they are narrow)" "restrict to specific commands"
    priv visudo -c 2>&1 | grep -vi 'parsed OK' | blk "visudo -c problems" 5
  else need_root_note "shadow / sudoers checks"; fi
  { echo "logins: $(awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ {printf "%s(%s) ",$1,$3}' /etc/passwd)"; getent group sudo wheel adm docker 2>/dev/null | awk -F: '{print $1": "$4}'; } | blk "Login-capable users and privileged groups" 8
  # ---- sysctl ----
  local k v want sev note
  while IFS=: read -r k want sev note; do v=$(sysctl -n "$k" 2>/dev/null) || continue
    [ "$v" = "$want" ] && continue; [ "$k" = kernel.unprivileged_bpf_disabled ] && [ "$v" = 2 ] && continue
    finding "$sev" kernel "sysctl $k is $v (want $want): $note" "sysctl -w $k=$want (persist in /etc/sysctl.d/)"
  done <<'SYSCTL'
kernel.randomize_va_space:2:MED:ASLR
kernel.kptr_restrict:1:LOW:hides kernel pointers
kernel.dmesg_restrict:1:LOW:unprivileged dmesg
kernel.yama.ptrace_scope:1:LOW:ptrace restriction
kernel.unprivileged_bpf_disabled:1:LOW:unprivileged eBPF
fs.protected_symlinks:1:MED:symlink attacks in /tmp
fs.protected_hardlinks:1:MED:hardlink attacks
fs.suid_dumpable:0:LOW:suid core dumps
net.ipv4.conf.all.accept_redirects:0:LOW:ICMP redirects
net.ipv4.conf.all.send_redirects:0:LOW:ICMP redirects
net.ipv4.conf.all.rp_filter:1:LOW:spoofed source addresses
net.ipv4.tcp_syncookies:1:LOW:SYN flood
net.ipv4.conf.all.accept_source_route:0:LOW:source routing
SYSCTL
  [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" = 1 ] && kv "ip_forward" "1 (expected if docker/wireguard/router role)"
  # ---- mandatory access control / agents ----
  local mac="none"; have aa-status && aa-status --enabled 2>/dev/null && mac=apparmor; have getenforce && mac="selinux:$(getenforce)"; kv "MAC" "$mac"
  local svc; for svc in fail2ban crowdsec wazuh-agent auditd unattended-upgrades; do
    local sa se; sa=$(systemctl is-active "$svc" 2>/dev/null); se=$(systemctl is-enabled "$svc" 2>/dev/null)
    kv "service $svc" "${sa:-absent} / ${se:-not installed}"
  done
  systemctl is-active wazuh-agent >/dev/null 2>&1 || finding MED monitoring "No active wazuh-agent on this host (you run a Wazuh manager)" "install/enroll the agent"
  systemctl is-active fail2ban >/dev/null 2>&1 || systemctl is-active crowdsec >/dev/null 2>&1 || { [ "$(awk -F'\t' '$3=="ALL-IFACES" && $2==22{c++} END{print c+0}' "$WORK/listen.tsv" 2>/dev/null || echo 0)" -gt 0 ] 2>/dev/null && finding LOW auth "sshd on all interfaces without fail2ban/crowdsec" "apt install fail2ban"; }
  if have apt-get && ! dpkg -s unattended-upgrades >/dev/null 2>&1; then finding LOW updates "unattended-upgrades not installed" "apt install unattended-upgrades"; fi
  # ---- file permissions ----
  [ "$(stat -c %a /etc/shadow 2>/dev/null)" -gt 640 ] 2>/dev/null && finding HIGH perms "/etc/shadow mode is $(stat -c %a /etc/shadow)" "chmod 640 /etc/shadow"
  find /etc -xdev -maxdepth 3 -type f -perm -0002 2>/dev/null | head -8 | blk "World-writable files in /etc" 8
  find /etc -xdev -maxdepth 3 -type f -perm -0002 2>/dev/null | head -1 | grep -q . && finding HIGH perms "World-writable files exist in /etc" "chmod o-w"
  local std='(chrome-sandbox|cdrecord|readcd|rscsi|cdda2wav|mail-dotlock|libgtop_server2|qemu-bridge-helper|mount\.ecryptfs_private|fusermount-glusterfs|xf86-video-intel-backlight-helper|passwd|sudo|su|mount|umount|ping|ping6|chsh|chfn|newgrp|gpasswd|pkexec|fusermount3?|ssh-keysign|dbus-daemon-launch-helper|polkit-agent-helper-1|mount\.nfs|unix_chkpwd|chage|expiry|crontab|at|bwrap|Xorg\.wrap|snap-confine|newuidmap|newgidmap|sudoedit|umount\.nfs|fusermount|su-exec|ntfs-3g|mount\.cifs|pppd|chromium-sandbox|screen|doas|ksu|opensm|traceroute6\.iputils|vmware-user-suid-wrapper|VBoxHeadless|unix2_chkpwd|mtr-packet|pam_extrausers_chkpwd|ssh-agent|wall|write|expiry|ld\.so|lppasswd|staprun|arping|bsd-write|dotlockfile|procmail|lockfile|sg|login|passwd)'
  to 40 find /usr /opt /home /srv /tmp /var -xdev -type f -perm -4000 2>/dev/null | grep -Ev "/$std\$" | head -12 | blk "Unusual SUID binaries" 12
  # ---- OmniRoute / LiteLLM / WebUI env files in compose dirs ----
  local ef; for ef in $(grep -E '/\.env$' "$WORK/proj.files" 2>/dev/null); do
    [ -r "$ef" ] || continue
    perm_loose "$ef" && finding MED perms "$ef is readable by group/other (mode $(stat -c %a "$ef"))" "chmod 600 $ef"
    grep -qiE '^REQUIRE_API_KEY=false' "$ef" && finding HIGH config "$ef: REQUIRE_API_KEY=false" "set true"
    grep -qE '^APP_BIND_HOST=0\.0\.0\.0' "$ef" && finding MED config "$ef: APP_BIND_HOST=0.0.0.0" "bind the LAN IP"
    perl "$WORK/envnames.pl" < "$ef" | blk ".env: $ef (values hidden unless non-secret)" 20
  done
  # ---- litellm via pip (host install) ----
  local lv; lv=$( (python3 -c 'import importlib.metadata as m; print(m.version("litellm"))' || pip3 show litellm 2>/dev/null | awk '/^Version/{print $2}') 2>/dev/null | head -1)
  if [ -n "$lv" ]; then kv "litellm (host python)" "$lv"; case "$lv" in 1.82.7|1.82.8) finding HIGH supply-chain "Host litellm $lv is a known-malicious release" "rotate every key on this host";; esac; fi
  # ---- optional premade scanners (used only if already installed; nothing is installed for you) ----
  if have lynis && is_priv; then
    if [ "$(id -u)" -eq 0 ]; then to 300 lynis audit system --quick --no-colors --quiet >/dev/null 2>&1; else to 300 sudo -n lynis audit system --quick --no-colors --quiet >/dev/null 2>&1; fi
    if [ -r /var/log/lynis-report.dat ]; then
      { grep -E '^hardening_index=' /var/log/lynis-report.dat; grep -E '^warning\[\]=' /var/log/lynis-report.dat | cut -c1-160; grep -E '^suggestion\[\]=' /var/log/lynis-report.dat | head -12 | cut -c1-140; } | blk "Lynis (hardening index, warnings, top suggestions)" 30
    fi
  fi
  if have debsecan; then
    local cn; cn=$(. /etc/os-release; echo "${VERSION_CODENAME:-}")
    to 120 debsecan --suite "$cn" --only-fixed 2>/dev/null > "$WORK/debsecan.out"
    local nv; nv=$(wc -l < "$WORK/debsecan.out"); kv "debsecan (fixable CVEs in installed packages)" "$nv"
    awk '{print $2}' "$WORK/debsecan.out" | sort | uniq -c | sort -rn | head -12 | blk "Packages with fixable CVEs (count, package)" 12
    grep -E 'remotely|high urgency' "$WORK/debsecan.out" | head -1 | grep -q . && finding MED vulns "$nv fixable CVEs in installed packages (debsecan); some remote/high-urgency" "apt upgrade"
  fi
  return 0
}

# ============================================================================================================
# 9. LAB-SPECIFIC: Hermes, Kali/pentest, open-terminal, memory-store inventory
# ============================================================================================================
sec_lab() {
  sec "Lab stack: Hermes, Kali/pentest, agent-memory inventory"
  # Hermes
  if [ -d "$HOME_DIR/.hermes" ] || have hermes; then
    sub "Hermes"
    have hermes && { hermes --version 2>&1 | head -2 | blk "hermes --version" 3; }
    if [ -r "$HOME_DIR/.hermes/config.yaml" ]; then
      grep -vE '^\s*(#|$)' "$HOME_DIR/.hermes/config.yaml" | blk "~/.hermes/config.yaml (redacted, comments stripped)" 70
      awk '/^mcp_servers:/{f=1;next} f && /^[^ #]/{f=0} f && /^  [A-Za-z0-9_-]+:/{gsub(/[: ]/,"");print}' "$HOME_DIR/.hermes/config.yaml" | paste -sd' ' | blk "Configured MCP servers" 2
      grep -qE 'context_length' "$HOME_DIR/.hermes/config.yaml" || finding INFO hermes "No explicit context_length in Hermes config (Hermes needs >=64K; workers are 16K/32K/40K)" "set model.context_length to the real -c of the target"
    fi
    [ -f "$HOME_DIR/.hermes/.env" ] && { perm_loose "$HOME_DIR/.hermes/.env" && finding MED perms "~/.hermes/.env mode $(stat -c %a "$HOME_DIR/.hermes/.env")" "chmod 600"; perl "$WORK/envnames.pl" < "$HOME_DIR/.hermes/.env" | blk "~/.hermes/.env (names; secret values hidden)" 25; }
    { for d in memories skills sessions logs; do [ -d "$HOME_DIR/.hermes/$d" ] && echo "$d: $(find "$HOME_DIR/.hermes/$d" -type f 2>/dev/null | wc -l) files, $(to 5 du -sh "$HOME_DIR/.hermes/$d" 2>/dev/null | cut -f1)"; done; } | blk "Hermes data dirs (memory-plan sizing)" 6
    for lf in $(find "$HOME_DIR/.hermes/logs" -maxdepth 1 -type f -name '*.log' -mtime -14 2>/dev/null | head -4); do
      local lsz; lsz=$(stat -c %s "$lf"); tail -c 2000000 "$lf" | tldr 6 "$ERR_RE" "$NOISE_RE" | blk "hermes log: $(basename "$lf") ($(human "$lsz"))" 8
    done
    ls "$HOME_DIR/.ssh/config" >/dev/null 2>&1 && grep -iE '^\s*(host|hostname|user|identityfile|proxyjump)' "$HOME_DIR/.ssh/config" | sed 's/^\s*//' | head -30 | blk "~/.ssh/config (Hermes -> Kali hops)" 30
  fi
  # HexStrike / open-terminal / kali
  if awk -F'\t' '$2==8888 || $4 ~ /hexstrike/' "$WORK/listen.tsv" 2>/dev/null | grep -q .; then
    awk -F'\t' '$2==8888 || $4 ~ /hexstrike/' "$WORK/listen.tsv" | blk "HexStrike-like listener (MCP tool server)" 3
    awk -F'\t' '($2==8888) && $3=="ALL-IFACES"' "$WORK/listen.tsv" | grep -q . && finding HIGH lab "Port 8888 (HexStrike MCP?) is open on ALL interfaces: it can launch pentest tools for anyone on the LAN" "bind 127.0.0.1 / the Hermes host only"
  fi
  ps -eo pid=,args= 2>/dev/null | grep -Ei 'open-terminal|open_terminal|hexstrike|mcp[-_]server' | grep -v 'grep\|lab-audit' | cut -c1-200 | blk "Agent tool servers (open-terminal / HexStrike / MCP) processes" 8
  if [ "$OS_ID" = kali ] || [ -x /usr/bin/msfconsole ] || dpkg -l 2>/dev/null | grep -q '^ii  kali-'; then
    sub "Kali / pentest profile"
    { echo "kali metapackages: $(dpkg -l 2>/dev/null | awk '/^ii  kali-/{printf "%s ",$2}')"
      for t in nmap masscan nikto sqlmap nuclei ffuf gobuster feroxbuster hydra john hashcat msfconsole burpsuite wpscan httpx subfinder amass responder netexec crackmapexec bloodhound enum4linux-ng testssl.sh trivy lynis; do have "$t" && printf '%s ' "$t"; done; echo; } | blk "Installed tooling" 6
    id kali >/dev/null 2>&1 && finding MED kali "default 'kali' user exists - confirm its password is not 'kali'" "passwd kali"
    for d in "$HOME_DIR"/audits "$HOME_DIR"/audit "$HOME_DIR"/reports "$HOME_DIR"/scans "$HOME_DIR"/loot "$HOME_DIR"/engagements "$HOME_DIR"/hermes-audits; do
      [ -d "$d" ] && echo "$d: $(find "$d" -type f 2>/dev/null | wc -l) files, $(to 5 du -sh "$d" 2>/dev/null | cut -f1), newest $(find "$d" -type f -printf '%TY-%Tm-%Td %f\n' 2>/dev/null | sort | tail -1)"
    done | blk "Audit/report dirs (send these to Claude separately, trimmed)" 8
    ls -t "$HOME_DIR"/audits "$HOME_DIR"/reports 2>/dev/null | head -8 | blk "Newest reports" 8
  fi
  # shared-memory design inventory
  sub "Agent-memory building blocks present on this host"
  { pip3 list 2>/dev/null | grep -Ei '^(chromadb|qdrant|mem0|letta|lancedb|faiss|sentence-transformers|langgraph|llama-index|open-webui|litellm|mcp|fastmcp|sqlite-vec|pgvector|redis|psycopg|neo4j) ' 
    pipx list 2>/dev/null | grep -Ei 'package' ; for b in qdrant chroma redis-server postgres psql neo4j sqlite3 ollama; do have "$b" && echo "bin: $b"; done; } | blk "Python/binaries" 14
  have systemctl && systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -Ei 'qdrant|chroma|redis|postgres|neo4j|valkey|meili|grafana|prometheus|node_exporter|wazuh|loki|influx' | paste -sd' ' | blk "Running services of interest" 3
  return 0
}

# ============================================================================================================
# 10. premade tooling hints (only what is missing)
# ============================================================================================================
sec_tools() {
  sec "Premade tools: installed vs missing (this script never installs)"
  local t m=()
  for t in lynis debsecan smartctl sensors fail2ban trivy osv-scanner screen jq; do have "$t" && printf -- '- %s: installed\n' "$t" >> "$BODY" || m+=("$t"); done
  [ "${#m[@]}" -gt 0 ] && out "" "Missing and useful: ${m[*]}" "  - lynis: full hardening audit | debsecan: CVEs for installed Debian pkgs | trivy: container image CVEs | osv-scanner: dependency CVEs | docker-bench-security: CIS Docker checks (git clone, run as root)"
  return 0
}


# ============================================================================================================
# software inventory for the JSON sidecar (feeds cve-intel's watchlist via bridge/inventory_to_watchlist.py)
# ============================================================================================================
SW="$WORK/software.tsv"; : > "$SW"
sw_add() { # KIND NAME [VERSION] [SOURCE]; tabs/newlines would break the TSV, so they are flattened
  local k=${1//[$'\t\r\n']/ } n=${2//[$'\t\r\n']/ } v=${3:-} s=${4:-}; v=${v//[$'\t\r\n']/ }; s=${s//[$'\t\r\n']/ }
  [ -n "$n" ] && printf '%s\t%s\t%s\t%s\n' "$k" "$n" "$v" "$s" >> "$SW"; }
img_ref() { # IMAGE -> "name<TAB>version": handles registry:port/, @sha256 digests and untagged (=latest)
  local ref=${1%%@*} last; last=${ref##*/}
  if [[ "$last" == *:* ]]; then printf '%s\t%s\n' "${last%%:*}" "${last#*:}"
  elif [[ "$1" == *@sha256:* ]]; then printf '%s\t%s\n' "$last" "sha256:$(printf '%s' "${1##*@sha256:}" | cut -c1-12)"
  else printf '%s\t%s\n' "$last" latest; fi; }
sec_software() {
  sw_add os "${OS_ID:-linux}" "$OS_VER" os-release
  sw_add os "linux kernel" "$(uname -r | cut -d- -f1)" uname
  [ -n "${DOCKER_VER:-}" ] && sw_add product "docker engine" "$DOCKER_VER" docker
  have ssh && sw_add product openssh "$(ssh -V 2>&1 | sed -E 's/^OpenSSH_([0-9.]+[a-z0-9]*).*/\1/' | head -1)" ssh
  have openssl && sw_add product openssl "$(openssl version 2>/dev/null | awk '{print $2}')" openssl
  have nginx && sw_add product nginx "$(nginx -v 2>&1 | sed 's#.*/##')" nginx
  have python3 && sw_add product python "$(python3 -V 2>&1 | awk '{print $2}')" python3
  have node && sw_add product node.js "$(node -v 2>/dev/null | tr -d v)" node
  have pveversion && sw_add product proxmox "$(pveversion 2>/dev/null | sed -E 's#pve-manager/([0-9.]+).*#\1#')" pveversion
  have wg && sw_add product wireguard "$(wg --version 2>/dev/null | awk '{print $2}')" wg
  { [ "$DK_MODE" = plain ] || [ "$DK_MODE" = sudo ]; } && dk ps --format '{{.Image}}' 2>/dev/null | sort -u | while IFS= read -r img; do
    [[ "$img" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]] || continue          # an image reference, never a table header
    IFS=$'\t' read -r nm tag < <(img_ref "$img"); sw_add application "$nm" "$tag" "docker-image:$img"; done
  [ -r "$WORK/probe.out" ] && grep -o 'build_info=[^ ]*' "$WORK/probe.out" | sort -u | head -1 | sed 's/build_info=//' | while read -r b; do sw_add product "llama.cpp" "$b" llama-server-props; done
  local lv; lv=$( (python3 -c 'import importlib.metadata as m; print(m.version("litellm"))') 2>/dev/null); [ -n "$lv" ] && sw_add package litellm "$lv" pip
  sort -u "$SW" -o "$SW"
}

# ============================================================================================================
# run + assemble
# ============================================================================================================
echo "[lab-audit] v$VERSION on $HOST - read-only. Output dir: $OUT_DIR" >&2
setup_priv
sec_system; sec_gpu; sec_net; sec_docker; sec_envs; sec_llama; sec_home; sec_logs; sec_hardening; sec_lab; sec_tools; sec_software

mkdir -p "$OUT_DIR" && chmod 700 "$OUT_DIR"
STAMP=$(date +%Y%m%d-%H%M); REPORT="$OUT_DIR/lab-audit-$HOST-$STAMP.md"; JSON="$OUT_DIR/lab-audit-$HOST-$STAMP.json"
HEAD="$WORK/head.md"
{
  printf '# Lab audit: %s\n\n' "$HOST"
  printf '_%s | lab-audit v%s | run as %s | privilege: %s | redaction: on (tokens, keys, passwords, URL creds, private keys, hashes, blobs)_\n\n' "$(date '+%Y-%m-%d %H:%M %Z')" "$VERSION" "$(id -un)" "$PRIV_NOTE"
  printf '## Machine card\n\n'
  printf -- '- **Role:** %s\n- **OS / kernel:** %s / %s\n- **CPU / RAM:** %s x%s / %s\n- **IPs:** %s\n- **GPU:** %s\n- **Docker:** %s\n- **Inference servers here:** %s\n- **Environments / load:** %s\n\n' \
    "$ROLE" "$OS_PRETTY" "$KERNEL" "$CPU_MODEL" "$CORES" "$MEM_H" "$IPS" "$GPU_SUM" "$DOCKER_SUM" "$LLAMA_SUM" "${ENV_SUM:-n/a}"
  printf '## Findings (%s)\n\n' "$(sort -u "$FIND" | wc -l) total"
  if [ -s "$FIND" ]; then
    printf '| Sev | Area | Finding | Suggested fix |\n|---|---|---|---|\n'
    sort -u "$FIND" | awk -F'\t' 'BEGIN{r["HIGH"]=1;r["MED"]=2;r["LOW"]=3;r["INFO"]=4} {print r[$1]"\t"$0}' | sort -t$'\t' -k1,1n -k3,3 -s | cut -f2- \
      | awk -F'\t' '{gsub(/\|/,"\\|",$3); gsub(/\|/,"\\|",$4); printf "| %s | %s | %s | %s |\n",$1,$2,$3,$4}'
  else printf '_No findings._\n'; fi
  [ "${#SKIPPED[@]}" -gt 0 ] && { printf '\n_Skipped (needs root/access): %s. Re-run with sudo to include them._\n' "$(IFS=';'; echo "${SKIPPED[*]}" | sed 's/;/; /g')"; }
} > "$HEAD"
cat "$HEAD" "$BODY" > "$WORK/report.md"
{ printf '\n---\n_Collected in %ss._\n' "$(( $(date +%s) - START ))"; } >> "$WORK/report.md"
redact < "$WORK/report.md" > "$REPORT"; chmod 600 "$REPORT"
BYTES=$(wc -c < "$REPORT"); NRED=$(grep -o '\[REDACTED\|\[HEX\]\|\[BLOB\]' "$REPORT" | wc -l)
printf '\n_Report size: %s (~%s tokens). Redactions applied: %s._\n' "$(human "$BYTES")" "$(( BYTES / 4 ))" "$NRED" >> "$REPORT"
# machine-readable sidecar (schema lab.audit/1, see contracts/ in the lab repo): stable finding ids so runs can be diffed
redact < "$FIND" | sort -u > "$WORK/find.red"
printf 'host\t%s\nrole\t%s\nos\t%s\nkernel\t%s\ncpu\t%s x%s\nmemory\t%s\nips\t%s\ngpu\t%s\ndocker\t%s\nllama\t%s\nenvironments\t%s\n' \
  "$HOST" "$ROLE" "$OS_PRETTY" "$KERNEL" "$CPU_MODEL" "$CORES" "$MEM_H" "$IPS" "$GPU_SUM" "$DOCKER_SUM" "$LLAMA_SUM" "${ENV_SUM:-}" > "$WORK/facts.tsv"
# which container publishes each port (docker ps only names the published ones): a listener's own process is just docker-proxy
: > "$WORK/ports.tsv"
case "${DK_MODE:-none}" in none|denied|down) ;; *) dk ps --format '{{.Names}}\t{{.Image}}\t{{.Ports}}' > "$WORK/ports.tsv" 2>/dev/null || : ;; esac
perl -MJSON::PP -MDigest::MD5=md5_hex -e '
  my ($ff,$fa,$ver,$when,$priv,$swf,$lsf,$ptf)=@ARGV; my %f; my @ls;
  my %ct; if ($ptf && open(P,"<",$ptf)) { while(<P>){chomp; my($n,$i,$ps)=split /\t/,$_,3; next unless defined $ps; while ($ps =~ /:(\d+)(?:-(\d+))?->[\d-]+\/(tcp|udp)/g) { my($a,$b,$pr)=($1,$2||$1,$3); next if $b-$a>1000; $ct{"$pr/$_"} //= [$n,$i] for $a..$b } } }
  if ($lsf && open(L,"<",$lsf)) { while(<L>){chomp; my($pr,$po,$sc,$pc)=split /\t/,$_,4; next unless defined $po && $po =~ /^\d+$/ && $po > 0 && $pr =~ /^(tcp|udp)$/; my $l={proto=>$pr,port=>$po+0,scope=>$sc,process=>($pc//"")}; if (my $c=$ct{"$pr/$po"}) { @$l{"container","image"}=@$c if ($pc//"") =~ /^(docker-pr|docker-proxy|rootlessk|rootlesskit|conmon|rootlessport|$)/ } push @ls,$l} } my @sw; if (open(S,"<",$swf)) { while(<S>){chomp; my($k,$n,$v,$src)=split /\t/,$_,4; push @sw,{kind=>$k,name=>$n,version=>($v//""),source=>($src//"")}} } open(F,"<",$fa); while(<F>){chomp; my($k,$v)=split /\t/,$_,2; $f{$k}=$v}
  my @fl; open(G,"<",$ff); while(<G>){chomp; my($s,$a,$t,$x)=split /\t/,$_,4; push @fl,{id=>substr(md5_hex("$f{host}|$a|$t"),0,12),severity=>$s,area=>$a,text=>$t,fix=>($x//"")}}
  print JSON::PP->new->canonical->pretty->encode({schema=>"lab.audit/1",tool=>"lab-audit $ver",collected_at=>$when,privilege=>$priv,host=>$f{host},facts=>\%f,software=>\@sw,listeners=>\@ls,findings=>\@fl});
' "$WORK/find.red" "$WORK/facts.tsv" "$VERSION" "$(date -u +%FT%TZ)" "$PRIV_NOTE" "$WORK/software.tsv" "$WORK/listen.tsv" "$WORK/ports.tsv" | redact > "$JSON"; chmod 600 "$JSON"
H=$(grep -c $'^| HIGH' "$REPORT"); M=$(grep -c $'^| MED' "$REPORT")
echo >&2
echo "[lab-audit] done in $(( $(date +%s) - START ))s: $H HIGH, $M MED findings. ~$(( BYTES / 4 )) tokens." >&2
[ "$(( BYTES / 4 ))" -gt 20000 ] && echo "[lab-audit] report is large; re-run with --brief to roughly halve it." >&2
echo "REPORT: $REPORT"; echo "JSON:   $JSON"

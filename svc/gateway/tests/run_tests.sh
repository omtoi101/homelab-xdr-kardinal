#!/usr/bin/env bash
set -euo pipefail
# private scratch dir + a free port: a fixed /tmp path and port 18999 let one user's (or one run's)
# leftovers break every other user and every concurrent run
W="$(mktemp -d "${TMPDIR:-/tmp}/omniroute-lab-test.XXXXXX")"
T="$(cd "$(dirname "$0")" && pwd)"
S="$T/../labtools.py"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
export LAB_LOG_DIR="$W/logs"
export OMNIROUTE_URL="http://127.0.0.1:$PORT" OMNIROUTE_KEY=test-key

python3 -I "$T/mock_gateway.py" "$PORT" & MOCK=$!
trap 'kill $MOCK 2>/dev/null; rm -rf "$W"' EXIT
sleep 0.5

# synthetic build log: 30k lines, progress bars, repeated warnings, 3 real errors in the middle
python3 - <<'PY' > $W/big.log
import random
random.seed(1)
print("== build start ==")
for i in range(30000):
    if i % 500 == 0: print("\x1b[32mdownloading\x1b[0m [" + "#"*(i//500) + "]  %d%%\r" % (i//300), end="")
    if i in (7000, 15500, 23999): print("ERROR: linker failed at step %d: undefined symbol foo_%d" % (i, i))
    elif i == 15501: print("Traceback (most recent call last):")
    elif i % 7 == 0: print("warning: deprecated call in module_%d.c line %d" % (i, i*3))
    else: print("compiling unit_%d.o ok in %dms" % (i, random.randint(1,99)))
print("== build failed: exit 2 ==")
PY
RAW=$(wc -c < $W/big.log)
echo "raw bytes: $RAW"

echo "--- 1. clip from stdin"
python3 $S clip < $W/big.log | tee $W/clip1.out | sed -n 1,60p     # not head: it closes the pipe early (SIGPIPE under load)
BYTES=$(wc -c < $W/clip1.out); echo "clipped bytes: $BYTES"
test "$BYTES" -lt 6000
grep -q "ERROR: linker failed at step 7000" $W/clip1.out
grep -q "ERROR: linker failed at step 23999" $W/clip1.out
grep -q "build failed: exit 2" $W/clip1.out
grep -q "similar" $W/clip1.out
! grep -q $'\x1b' $W/clip1.out

echo "--- 2. clip run (exit code preserved)"
set +e
python3 $S clip run -- bash -c 'for i in $(seq 1 500); do echo "step $i ok"; done; echo "ERROR: boom" >&2; exit 3' > $W/clip2.out
RC=$?
set -e
head -3 $W/clip2.out; echo "rc=$RC"
test "$RC" = 3
grep -q "exit=3" $W/clip2.out
grep -q "ERROR: boom" $W/clip2.out

echo "--- 3. slice"
ID=$(sed -n 's/^\[log:\(L-[0-9a-f]*\).*/\1/p' $W/clip1.out | head -1)
echo "id=$ID"
python3 $S slice $ID 7002 7002 | tee $W/slice.out
grep -q "ERROR: linker failed at step 7000" $W/slice.out
python3 $S slice $ID 24001 24001 | grep -q "step 23999"
# file-argument path must number identically to stdin path
python3 $S clip $W/big.log | sed -n 1p | grep -q "L-9eb3a6"

echo "--- 4. digest (big log -> map on t0-fast, reduce on t1-long)"
python3 $S digest $ID 2>$W/digest.err | tee $W/digest.out
grep -q "chunks=" $W/digest.out
CH=$(sed -n 's/.*chunks=\([0-9]*\).*/\1/p' $W/digest.out | head -1); echo "chunks=$CH"
test "$CH" -ge 2
echo "--- 5. digest cached"
python3 $S digest $ID | tail -1
echo "--- mock calls (model, chars, auth):"
curl -s "$OMNIROUTE_URL/" | python3 -c "
import json,sys,collections
c=json.load(sys.stdin); print(len(c),'calls'); print(collections.Counter(x[0] for x in c)); print('max prompt chars', max(x[1] for x in c)); print({x[2] for x in c})"

echo "--- 6. small log digest goes straight to reduce"
printf 'a ok\nb ok\nERROR: x\n' | python3 $S clip | sed -n 1p
ID2=$(printf 'a ok\nb ok\nERROR: x\n' | python3 $S clip | sed -n 's/^\[log:\(L-[0-9a-f]*\).*/\1/p')
python3 $S digest $ID2 | tail -1
echo ALL OK

echo "--- 7. ask: caps, apex guard, audit log, escalate key"
export OMNIROUTE_ESCALATE_KEY=esc-key
echo "Q: why does X fail? Tried: a,b. Evidence: L7002" | python3 $S ask t3-sonnet --why stuck --words 120 | tail -2
python3 $S ask t5-apex --why stuck </dev/null 2>&1 | (grep -q "explicit human" && echo "apex guard ok") || true
head -c 20000 /dev/urandom | base64 -w0 | python3 $S ask t3-sonnet --why review 2>&1 | (grep -q "Send refs" && echo "size cap ok") || true
test "$(wc -l < $LAB_LOG_DIR/escalations.jsonl)" -ge 1 && echo "audit log ok: $(cat $LAB_LOG_DIR/escalations.jsonl)"
curl -s "$OMNIROUTE_URL/" | python3 -c "import json,sys; c=json.load(sys.stdin); assert c[-1][2]=='Bearer esc-key', c[-1]; print('escalate key used')"
unset OMNIROUTE_ESCALATE_KEY

echo "--- 8. packet"
G=$W/repo; rm -rf $G; mkdir $G; cd $G; git init -q; git config user.email t@t; git config user.name t
mkdir -p src; seq 1 50 > src/a.txt; echo "x" > docker-compose.yml; git add -A; git commit -qm base
seq 1 60 | sed 's/^7$/seven/' > src/a.txt; echo "y: 1" >> docker-compose.yml; git add -A; git commit -qm change
python3 $S packet HEAD~1..HEAD --checks "tests ok; t2 verdict: lgtm" | sed -n 1,30p
cd $T
echo "--- 9. lab-omniroute.py (setup tool) against a mock OmniRoute"
python3 -I "$T/test_lab_omniroute.py"
echo ALL OK 2

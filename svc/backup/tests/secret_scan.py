#!/usr/bin/env python3
"""secret_scan.py — fail if a tracked file looks like it contains a live credential.

Two shapes, because the leaks found so far were one of each:
  named    EXA_API_KEY": "d23a…"   a secret-ish NAME followed by a long value
  bare     |BdQZYr…|  "GBnixH…"    a delimited 32+ char token with no name at all
                                   (an ENDPOINTS table in a shell script)
Values the redactor already masked (__REDACTED…), env references ($VAR, os.environ/X)
and obvious placeholders are fine. Exit 1 and list file:line (value masked) on a hit.

    secret_scan.py [REPO]
"""
import re, subprocess, sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
try:
    files = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True).stdout.split(b"\0")
except (subprocess.CalledProcessError, FileNotFoundError):
    print(f"secret_scan: {root} is not a git checkout (or git is missing), so there is no list of tracked files to scan",
          file=sys.stderr)
    sys.exit(2)

NAMED = re.compile(
    r"""(api[_-]?key|token|secret|passw(or)?d|credential)[A-Za-z0-9_]*["']?\s*[=:|]\s*["']?(?P<v>[A-Za-z0-9_-]{20,})""",
    re.I)
BARE = re.compile(r"(?<![A-Za-z0-9_/+.-])(?P<v>[A-Za-z0-9]{32,64})(?![A-Za-z0-9_/+.-])")
SKIP_VALUE = re.compile(r"^(__REDACTED|\$|os\.environ|<|placeholder|changeme|example|your[_-])", re.I)
SKIP_FILES = ("tests/secret_scan.py", "tests/run.sh")   # they contain deliberate fixtures

def mask(v): return f"{v[:4]}…({len(v)} chars)"

def mixed(v):  # letters of both cases AND digits: random tokens, not words/hashes/paths
    return any(c.isupper() for c in v) and any(c.islower() for c in v) and any(c.isdigit() for c in v)

bad = []
for raw in files:
    if not raw: continue
    rel = raw.decode()
    if rel in SKIP_FILES: continue
    try: text = (root / rel).read_text()
    except (UnicodeDecodeError, OSError): continue
    for n, line in enumerate(text.splitlines(), 1):
        for m in NAMED.finditer(line):
            v = m.group("v")
            if SKIP_VALUE.match(v) or v.startswith(("http", "/")) or "$" in line[m.start():m.end() + 2]: continue
            # a real secret mixes letters and digits; words/paths/`redacted-and-excluded` do not
            if not (any(c.isdigit() for c in v) and any(c.isalpha() for c in v)): continue
            bad.append((rel, n, "named", mask(v)))
        for m in BARE.finditer(line):
            v = m.group("v")
            if mixed(v): bad.append((rel, n, "bare", mask(v)))

for rel, n, kind, v in bad:
    print(f"  LEAK  {rel}:{n}  [{kind}]  {v}")
print(f"secret_scan: {len(bad)} finding(s) in {sum(1 for f in files if f)} tracked files")
sys.exit(1 if bad else 0)

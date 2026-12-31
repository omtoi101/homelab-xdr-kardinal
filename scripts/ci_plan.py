#!/usr/bin/env python3
"""Which CI jobs does this change need? Actions minutes are metered: each job bills whole minutes, on every push.

    python3 scripts/ci_plan.py            # in .github/workflows/ci.yml: writes `<job>=true|false` lines to $GITHUB_OUTPUT
    python3 scripts/ci_plan.py FILE...    # what would a change to these files run?

Two rules, and every doubt (no diff, an API error, a manual or repeated run) means "run everything":
1. A push to main whose files are exactly those of a merged pull request that already passed this workflow runs nothing.
2. Otherwise a job runs when the change touches something it tests (JOBS). `suites` (core + deploy) always runs; the
   service suites in it (`services`) are left out when only documentation changed.
"""
import json
import os
import re
import subprocess
import sys
import urllib.request

# what every job depends on: the workflow, the runner and this file
ALWAYS = r"\.github/workflows/ci\.yml|tests/run_tests\.sh|scripts/ci_plan\.py"
GLUE = r"bridge/|contracts/|tests/|scripts/"
JOBS = {
    "cve": rf"svc/cve-intel/|{GLUE}",
    "e2e": rf"svc/(backup|cve-intel|tldr|xdr/audit)/|{GLUE}",
    "frontend": r"svc/cve-intel/frontend/",
    "console": r"svc/admin/",
    # the images are built from the services' own code
    "stack": r"deploy/|svc/(?![^/]+/tests/)|\.dockerignore",
    "py38": rf"svc/(xdr|dashboard|admin|cardinal)/|{GLUE}",
    "windows": rf"svc/xdr/|{GLUE}",
}
# documentation no service suite reads (svc/tldr checks its README, svc/xdr checks docs/TELEMETRY.md)
DOCS = r"(?!docs/TELEMETRY\.md|svc/tldr/)(docs/.*|[^/]+\.md|(svc/[^/]+|deploy|contracts)/README\.md|LICENSE)$"


def plan(files):
    """files: changed paths, or None when unknown (then everything runs)."""
    if not files:
        return dict({j: True for j in JOBS}, suites=True, services=True)
    code = [f for f in files if not re.match(DOCS, f)]
    out = {j: any(re.match(f"(?:{ALWAYS}|{rx})", f) for f in code) for j, rx in JOBS.items()}
    return dict(out, suites=True, services=bool(code))


def nothing():
    return dict({j: False for j in JOBS}, suites=False, services=False)


def git(*a):
    return subprocess.run(["git", *a], check=True, capture_output=True, text=True, timeout=120).stdout


def changed(event, before):
    """Paths changed by this run, or None. A pull request checks out the merge commit: its first parent is the base."""
    if event == "pull_request":
        base = "HEAD^1"
    elif event == "push" and re.fullmatch(r"[0-9a-f]{40}", before or "") and set(before) != {"0"}:
        git("fetch", "-q", "--depth=1", "origin", before)
        base = before
    else:
        return None
    # --no-renames: a moved file counts at both its old and its new place
    return [f for f in git("diff", "--name-only", "--no-renames", "-z", base, "HEAD").split("\0") if f]


def api(path):
    url = f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"],
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def already_tested(sha, tree, get=api):
    """The merged pull request (number) whose head has this very tree and passed this workflow, else None."""
    for pr in get(f"commits/{sha}/pulls"):
        head = pr["head"]["sha"]
        if not pr.get("merged_at") or get(f"git/commits/{head}")["tree"]["sha"] != tree:
            continue
        if get(f"actions/workflows/ci.yml/runs?head_sha={head}&event=pull_request&status=success")["total_count"]:
            return pr["number"]
    return None


def main(argv):
    if argv:
        p, why = plan(argv), "the files given"
    else:
        event, sha = os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_SHA"]
        p, why = plan(None), f"{event}: everything"
        try:
            pr = None
            if event == "push" and os.environ.get("GITHUB_RUN_ATTEMPT") == "1":
                try:
                    pr = already_tested(sha, git("rev-parse", "HEAD^{tree}").strip())
                except Exception as e:      # the API is a shortcut only
                    print(f"cannot look up the pull request ({type(e).__name__}: {e})")
            if pr:
                p, why = nothing(), f"the same files passed in pull request {pr}"
            elif os.environ.get("GITHUB_RUN_ATTEMPT") == "1":
                files = changed(event, os.environ.get("BEFORE"))
                if files:
                    p, why = plan(files), f"{len(files)} changed file(s)"
        except Exception as e:
            print(f"cannot tell what changed ({type(e).__name__}: {e})")
    lines = [f"{k}={str(v).lower()}" for k, v in p.items()]
    print(f"plan ({why}):", *lines, sep="\n  ")
    if not argv and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main(sys.argv[1:])

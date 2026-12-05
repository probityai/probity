"""Refresh the digest pins of every open Dependabot pull request that bumps workflows only.

A bump of release.yml or python-build.yml changes bytes the release manifest pins, so the bump
fails the pinned-digests and release-manifest checks until someone runs the recorder on its
branch. The dependabot-pins workflow runs this script every hour with the pin-refresh App token:
for each open Dependabot pull request whose changes against its merge base are all under
.github/workflows/, it runs ``scripts/pinned-digests.py update`` on the pull request's head,
and when that changes files it pushes one signed-off commit to the pull request branch.

Only workflow-only pull requests are touched. Their scripts, configuration and lock files are
the merge base's, which main already carried, so nothing the bump itself changed is executed
with the token. A pull request that also changes a lock or a script is left to a person.

    python3 scripts/dependabot-pins.py            # needs GH_TOKEN with contents: write
    python3 scripts/dependabot-pins.py --dry-run  # report, push nothing
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ".github/workflows/"
BOT_NAME = os.environ.get("PIN_BOT_NAME", "probityai-pin-refresh[bot]")
BOT_EMAIL = os.environ.get("PIN_BOT_EMAIL", "359948644+probityai-pin-refresh[bot]@users.noreply.github.com")
MESSAGE = ("chore: refresh the digest pins this workflow bump changes\n\n"
           "Written by scripts/dependabot-pins.py, which ran scripts/pinned-digests.py update on this branch.\n")


def run(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, check=check, capture_output=True, text=True)


def workflows_only(paths: list[str]) -> bool:
    """True when every changed path is a workflow file, and at least one path changed."""
    return bool(paths) and all(p.startswith(WORKFLOWS) for p in paths)


def changed(base: str, head: str) -> list[str]:
    """Paths the pull request's own commits change, leaving out the commits this script made: a branch it
    already refreshed still reads as a workflow bump, and is then found current."""
    merge_base = run("git", "merge-base", base, head).stdout.strip()
    paths: list[str] = []
    for line in run("git", "log", "--format=%H%x00%an", f"{merge_base}..{head}").stdout.splitlines():
        commit, _sep, author = line.partition("\0")
        if author == BOT_NAME:
            continue
        listed = run("git", "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", commit).stdout.splitlines()
        paths += [p for p in listed if p and p not in paths]
    return paths


def refresh(pr: dict, dry_run: bool) -> str:
    """One pull request: ``skipped``, ``current``, ``pushed``, ``would-push`` or ``failed``."""
    number, branch, head, base = pr["number"], pr["headRefName"], pr["headRefOid"], pr["baseRefName"]
    run("git", "fetch", "--quiet", "origin", f"+refs/heads/{base}:refs/remotes/origin/{base}",
        f"+refs/heads/{branch}:refs/remotes/origin/{branch}")
    paths = changed(f"origin/{base}", head)
    if not workflows_only(paths):
        print(f"#{number}: skipped, it changes more than workflows ({', '.join(paths[:5])})")
        return "skipped"
    run("git", "checkout", "--quiet", "--detach", head)
    update = run(sys.executable, "scripts/pinned-digests.py", "update", check=False)
    if update.returncode != 0:
        print(f"#{number}: failed, pinned-digests.py update exited {update.returncode}\n{update.stdout}{update.stderr}")
        return "failed"
    if not run("git", "status", "--porcelain").stdout.strip():
        print(f"#{number}: current, every pin matches")
        return "current"
    if dry_run:
        print(f"#{number}: would push\n{run('git', 'diff', '--stat').stdout}")
        run("git", "checkout", "--quiet", "--", ".")
        return "would-push"
    run("git", "add", "-A")
    run("git", "-c", "core.hooksPath=/dev/null", "-c", f"user.name={BOT_NAME}", "-c", f"user.email={BOT_EMAIL}",
        "commit", "--quiet", "--signoff", "-m", MESSAGE)
    push = run("git", "push", "origin", f"HEAD:refs/heads/{branch}", check=False)
    if push.returncode != 0:
        print(f"#{number}: failed, push refused (the branch moved; the next run retries)\n{push.stderr}")
        return "failed"
    print(f"#{number}: pushed {run('git', 'rev-parse', 'HEAD').stdout.strip()}")
    return "pushed"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    listed = run("gh", "pr", "list", "--author", "app/dependabot", "--state", "open", "--limit", "100",
                 "--json", "number,headRefName,headRefOid,baseRefName")
    results = [refresh(pr, args.dry_run) for pr in json.loads(listed.stdout)]
    print(f"{len(results)} Dependabot pull request(s): " + ", ".join(sorted(set(results))) if results
          else "no open Dependabot pull request")
    return 1 if "failed" in results else 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Hold every sibling repository this repository's CI reads to one pinned commit, and roll it.

Usage: see USAGE below (kept out of the docstring so ``python -OO`` still prints it).

WHY THIS EXISTS. The lint job of ci.yml runs the identifier gate of probityai/agent-evidence-vectors
over this tree. With no ``ref:`` the checkout read the sibling's default-branch head, so a change to
the vectors listings alone could turn every merge group here red on a change none of its pull
requests made. With a literal ``ref:`` in the workflow the pin went stale on every vectors merge
and only a hand edit moved it. The commit now lives in sibling-pins.toml, ci.yml reads it through
the step ``sibling-pins``, and .github/workflows/sibling-canary.yml tests the sibling's head off the
merge path and opens the pull request that moves the line. agent-evidence-vectors holds its pin of
this repository the same way, in a file of the same name and format.

THE LINT. In every workflow a pull request, the merge queue, a push or a caller can start, a step
whose ``with:`` names another repository as ``repository`` (any action, any letter case) names a
``ref`` that is a 40-character commit or ``${{ steps.sibling-pins.outputs.NAME }}`` after the step
``sibling-pins`` of the same job (which runs exactly ``python3 scripts/sibling-pins.py outputs`` and
nothing else), where NAME is pinned here for that repository. A repository this file pins is read
only through that output, so the file stays the one place its commit is written. A checkout of a
sibling names a ``path`` below the root. It reads workflow text only: it is a guard against an edit
that reads a head, not a sandbox against a pull request that also edits this file.

REACH. A pinned commit is admitted when it is on the sibling's default branch, or when a pull
request opened from the sibling repository itself (not a fork) holds it, open or merged: a sibling
that squash-merges never makes a pull-request head an ancestor of its main, and the order that
lands an identifier pair across the two repositories pins such a head on purpose. A commit only a
fork holds (GitHub serves fork objects through the parent repository), a closed unmerged head and
anything else are refused.

THE ROLL PLAN. ``plan NAME HEAD CLONE`` decides what the canary does with the sibling head HEAD,
where CLONE is a checkout of the sibling that holds both commits: ``none`` when the pin is HEAD;
``wait`` when the pin is held by an open pull request of the sibling and not yet by its main or a
merged pull request (the other half of a pair has not landed, and moving to HEAD would put the pin
back behind it); ``skip`` only for a change confined to the Probity commit in the vectors pin file.
Following that roll would start the two canaries chasing each other. Test every other change.

Exit 0 on a pass, 1 on a finding or a refused pin, 2 when something could not be read (a file, the
GitHub API, git): an unread answer is never a pass.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

USAGE = """\
    sibling-pins.py get NAME               print the commit sibling-pins.toml pins for NAME
    sibling-pins.py outputs                write every pin to $GITHUB_OUTPUT as NAME=COMMIT
    sibling-pins.py set NAME COMMIT        write COMMIT as NAME's pin (the canary's roll)
    sibling-pins.py lint [ROOT]            refuse an unpinned sibling checkout in a gating workflow
    sibling-pins.py reach NAME             refuse a pin that is not on the sibling's main or one of its own pull requests
    sibling-pins.py plan NAME HEAD CLONE   decide the roll: none, wait, skip or test"""
ROOT = Path(__file__).resolve().parent.parent
PINS = "sibling-pins.toml"
STEP_ID = "sibling-pins"
STEP_RUN = "python3 scripts/sibling-pins.py outputs"
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
PIN_OUTPUT = re.compile(r"\$\{\{\s*steps\.sibling-pins\.outputs\.([A-Za-z0-9_-]+)\s*\}\}\Z")
GATING = frozenset({"pull_request", "pull_request_target", "merge_group", "push", "workflow_call"})
SELF_NAMES = ("${{ github.repository }}", "$GITHUB_REPOSITORY", "${GITHUB_REPOSITORY}")


class Unreadable(Exception):
    """A file, the GitHub API or git could not be read, so nothing was judged."""


@dataclass(frozen=True)
class Pin:
    repository: str
    commit: str


def read_pins(root: Path = ROOT) -> tuple[str, dict[str, Pin]]:
    """(this repository, {sibling name: pin}) from sibling-pins.toml."""
    try:
        data = tomllib.loads((root / PINS).read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise Unreadable(f"{PINS}: {exc}") from exc
    pins: dict[str, Pin] = {}
    for name, entry in (data.get("sibling") or {}).items():
        if not isinstance(entry, dict):
            raise Unreadable(f"{PINS}: sibling.{name} is not a table")
        repository, commit = str(entry.get("repository", "")), str(entry.get("commit", ""))
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise Unreadable(f"{PINS}: sibling.{name}.repository is not owner/name: {repository!r}")
        if not COMMIT.match(commit):
            raise Unreadable(f"{PINS}: sibling.{name}.commit is not a 40-character commit: {commit!r}")
        pins[name] = Pin(repository, commit)
    return str(data.get("repository", "")), pins


def pin_of(name: str, root: Path = ROOT) -> Pin:
    pins = read_pins(root)[1]
    if name not in pins:
        raise Unreadable(f"{PINS} pins no sibling named {name!r}")
    return pins[name]


def write_outputs(output: str, root: Path = ROOT) -> None:
    """Append NAME=COMMIT for every pin to the step's output file."""
    if not output:
        raise Unreadable("GITHUB_OUTPUT is not set")
    lines = "".join(f"{name}={pin.commit}\n" for name, pin in read_pins(root)[1].items())
    with open(output, "a", encoding="utf-8") as handle:
        handle.write(lines)


def set_pin(name: str, commit: str, root: Path = ROOT) -> None:
    """Rewrite NAME's commit line in place, keeping every comment and every other line."""
    if not COMMIT.match(commit):
        raise Unreadable(f"not a 40-character commit: {commit!r}")
    pin_of(name, root)
    path = root / PINS
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    header, inside, done = f"[sibling.{name}]", False, False
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("["):
            inside = stripped == header
        elif inside and re.match(r"commit\s*=", stripped):
            lines[i] = f'commit = "{commit}"\n'
            done = True
    if not done:
        raise Unreadable(f"{PINS}: no commit line under {header}")
    path.write_text("".join(lines), encoding="utf-8")
    if pin_of(name, root).commit != commit:
        raise Unreadable(f"{PINS}: the rewrite of {header} did not read back as {commit}")


# ---- lint ------------------------------------------------------------------------------------


def triggers(doc: Mapping[Any, Any]) -> set[str]:
    # PyYAML reads the bare key `on` as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(v) for v in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _is_self(repo: str, self_repo: str) -> bool:
    repo = repo.strip().removesuffix(".git")
    return repo.lower() == self_repo.lower() or repo in SELF_NAMES


def check_steps(where: str, steps: Iterable[Any], self_repo: str, pins: Mapping[str, Pin]) -> list[str]:
    findings: list[str] = []
    pins_read = False
    pinned_repos = {pin.repository.lower(): name for name, pin in pins.items()}
    for n, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            continue
        label = f"{where} step {n} ({step.get('name') or step.get('uses') or 'run'})"
        if step.get("id") == STEP_ID:
            bad = []
            if extra := sorted(str(k) for k in set(step) - {"name", "id", "run"}):
                bad.append(f"{label}: the {STEP_ID} step may not set {', '.join(extra)}")
            if str(step.get("run", "")).strip() != STEP_RUN:
                bad.append(f"{label}: the {STEP_ID} step must run exactly {STEP_RUN!r}")
            findings += bad
            pins_read = not bad
            continue
        inputs = {str(k).lower(): str(v).strip() for k, v in (step.get("with") or {}).items()}
        repo = inputs.get("repository", "")
        if not repo or _is_self(repo, self_repo):
            continue
        ref = inputs.get("ref", "")
        owner = pinned_repos.get(repo.lower().removesuffix(".git"))
        output = PIN_OUTPUT.match(ref)
        if not ref:
            findings.append(f"{label}: checkout of {repo} has no ref:, so it reads the sibling's head")
        elif output:
            name = output.group(1)
            if not pins_read:
                findings.append(f"{label}: reads steps.{STEP_ID}, which is not an earlier step of the job")
            elif name not in pins:
                findings.append(f"{label}: reads sibling {name!r}, which {PINS} does not pin")
            elif pins[name].repository.lower() != repo.lower().removesuffix(".git"):
                findings.append(f"{label}: reads the pin of {pins[name].repository}, not of {repo}")
        elif owner is not None:
            findings.append(
                f"{label}: {PINS} pins {repo} as {owner!r}; read it as"
                f" ${{{{ steps.{STEP_ID}.outputs.{owner} }}}}, not {ref!r}"
            )
        elif not COMMIT.match(ref):
            findings.append(f"{label}: checkout of {repo} at ref {ref!r} is not a 40-character commit")
        if str(step.get("uses", "")).lower().startswith("actions/checkout@"):
            parts = [p for p in inputs.get("path", "").split("/") if p not in ("", ".")]
            if not parts or ".." in parts:
                findings.append(f"{label}: checkout of {repo} needs a path: below the root")
    return findings


def _load_yaml(path: Path) -> dict[Any, Any]:
    # Imported here: `get`, `set`, `outputs`, `reach` and `plan` run on a bare runner python3.
    import yaml

    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise Unreadable(f"{path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise Unreadable(f"{path}: not a workflow")
    return doc


def lint(root: Path = ROOT) -> list[str]:
    root = root.resolve()
    self_repo, pins = read_pins(root)
    findings: list[str] = []
    workflows = root / ".github" / "workflows"
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        doc = _load_yaml(path)
        if not triggers(doc) & GATING:
            continue
        for job_id, job in (doc.get("jobs") or {}).items():
            if isinstance(job, dict):
                findings += check_steps(f"{path.name} job {job_id}", job.get("steps") or [], self_repo, pins)
    return findings


# ---- reach and plan ------------------------------------------------------------------------

Api = Callable[[str], Any]
Git = Callable[[list[str]], str]


def gh_api(path: str) -> Any:
    """GET one GitHub API path through gh, which carries the workflow token."""
    try:
        done = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github+json", path],
                              capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Unreadable(f"gh api {path}: {exc}") from exc
    if done.returncode != 0:
        raise Unreadable(f"gh api {path}: exit {done.returncode}: {done.stderr.strip()[:300]}")
    try:
        return json.loads(done.stdout)
    except ValueError as exc:
        raise Unreadable(f"gh api {path}: not JSON: {exc}") from exc


def run_git(args: list[str]) -> str:
    try:
        done = subprocess.run(["git", *args], capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Unreadable(f"git {' '.join(args)}: {exc}") from exc
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip()[:300]
        raise Unreadable(f"git {' '.join(args)}: exit {done.returncode}: {detail}")
    # Preserve line endings. Text mode would hide a CRLF rewrite alongside a pin change.
    try:
        return done.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Unreadable(f"git returned invalid UTF-8: {exc}") from exc


@dataclass(frozen=True)
class Reach:
    """Where a pinned commit sits in its sibling repository."""

    state: str  # main, merged-pr, open-pr or refused
    why: str


def reach(pin: Pin, api: Api = gh_api) -> Reach:
    repo, sha = pin.repository, pin.commit
    meta = api(f"repos/{repo}")
    default = meta.get("default_branch") if isinstance(meta, dict) else None
    if not isinstance(default, str) or not default:
        raise Unreadable(f"repos/{repo}: no default_branch in the answer")
    compare = api(f"repos/{repo}/compare/{default}...{sha}")
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("identical", "behind", "ahead", "diverged"):
        raise Unreadable(f"compare {default}...{sha} in {repo}: status {status!r}")
    if status in ("identical", "behind"):
        return Reach("main", f"{sha} is on {repo} {default}")
    pulls = api(f"repos/{repo}/commits/{sha}/pulls?per_page=100")
    if not isinstance(pulls, list):
        raise Unreadable(f"commits/{sha}/pulls in {repo}: not a list")
    own = [p for p in pulls if isinstance(p, dict)
           and str(((p.get("head") or {}).get("repo") or {}).get("full_name", "")).lower() == repo.lower()]
    merged = sorted(p.get("number") for p in own if p.get("merged_at"))
    opened = sorted(p.get("number") for p in own if p.get("state") == "open")
    if merged:
        return Reach("merged-pr", f"{sha} is held by merged pull request #{merged[0]} of {repo}")
    if opened:
        return Reach("open-pr", f"{sha} is held by open pull request #{opened[0]} of {repo}, not yet merged")
    forks = sorted({str(((p.get("head") or {}).get("repo") or {}).get("full_name", "?"))
                    for p in pulls if isinstance(p, dict) and p not in own})
    where = f" (only a fork holds it: {', '.join(forks)})" if forks else ""
    return Reach("refused", f"{sha} is not on {repo} {default} and no pull request of {repo} holds it{where}")


def probity_roll(before: str, after: str) -> bool:
    """Only the literal SHA of the reciprocal pin may change. The gate scans comments too."""
    def value(text: str) -> str:
        doc = tomllib.loads(text)
        entry = doc["sibling"]["probity"]
        if doc["repository"] != "probityai/agent-evidence-vectors" or entry["repository"] != "probityai/probity":
            return ""
        sha = entry["commit"]
        return sha if isinstance(sha, str) and COMMIT.fullmatch(sha) else ""

    try:
        old, new = value(before), value(after)
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return False
    if not old or not new or old == new:
        return False
    token = f'commit = "{old}"'
    return before.count(token) == 1 and before.replace(token, f'commit = "{new}"') == after


def plan(pin: Pin, head: str, clone: Path, api: Api = gh_api, git: Git = run_git) -> tuple[str, str]:
    """(action, reason) for the canary: none, wait, skip or test."""
    if not COMMIT.match(head):
        raise Unreadable(f"the head is not a 40-character commit: {head!r}")
    if head == pin.commit:
        return "none", f"the pin is already {pin.repository} at its head {head}"
    where = reach(pin, api)
    if where.state == "open-pr":
        return "wait", (f"{where.why}; it holds one half of a change whose other half is in this repository, "
                        f"and moving the pin to {head} would put it back behind that half")
    if where.state == "refused":
        return "test", f"the pin is refused ({where.why}); the head {head} replaces it"
    cmd = ["-C", str(clone)]
    diff = git([*cmd, "diff", "--raw", "--no-abbrev", "--no-renames", "-z", pin.commit, head, "--"])
    # One modified regular file, same mode, no other paths. Read the actual blobs of both commits.
    pair = re.fullmatch(r":100644 100644 ([0-9a-f]{40}) ([0-9a-f]{40}) M\x00" + re.escape(PINS) + r"\x00", diff)
    if pair and pin.repository == "probityai/agent-evidence-vectors":
        before, after = (git([*cmd, "cat-file", "blob", oid]) for oid in pair.groups())
        if (probity_roll(before, after)
                and not git([*cmd, "diff", "--name-only", head, "--", PINS])
                and not git(["-C", str(ROOT), "diff", "--name-only", "HEAD", "--", PINS])):
            return "skip", f"{pin.repository} {head} changes only sibling.probity.commit in {PINS}"
    return "test", f"no pure Probity pin roll from {pin.commit} to {head}; {where.why}"


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 3 and argv[1] == "get":
            print(pin_of(argv[2]).commit)
            return 0
        if len(argv) == 2 and argv[1] == "outputs":
            write_outputs(os.environ.get("GITHUB_OUTPUT", ""))
            for name, pin in read_pins()[1].items():
                print(f"{name} pinned at {pin.repository}@{pin.commit}")
            return 0
        if len(argv) == 4 and argv[1] == "set":
            set_pin(argv[2], argv[3])
            print(f"{argv[2]} pinned at {argv[3]}")
            return 0
        if len(argv) in (2, 3) and argv[1] == "lint":
            findings = lint(Path(argv[2]) if len(argv) == 3 else ROOT)
            for line in findings:
                print(line)
            print(f"sibling pins: {len(findings)} finding(s)")
            return 1 if findings else 0
        if len(argv) == 3 and argv[1] == "reach":
            where = reach(pin_of(argv[2]))
            print(f"{where.state}: {where.why}")
            return 1 if where.state == "refused" else 0
        if len(argv) == 5 and argv[1] == "plan":
            action, why = plan(pin_of(argv[2]), argv[3], Path(argv[4]))
            output = os.environ.get("GITHUB_OUTPUT", "")
            if output:
                with open(output, "a", encoding="utf-8") as handle:
                    handle.write(f"action={action}\n")
            print(f"{action}: {why}")
            return 0
    except Unreadable as exc:
        print(f"sibling-pins: could not run: {exc}", file=sys.stderr)
        return 2
    print(USAGE, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

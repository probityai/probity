"""The sibling pin file, its lint over the workflows, and the canary's roll plan (scripts/sibling-pins.py)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("sibling_pins", ROOT / "scripts/sibling-pins.py")
sp = importlib.util.module_from_spec(_spec)
sys.modules["sibling_pins"] = sp
_spec.loader.exec_module(sp)

VECTORS = "probityai/agent-evidence-vectors"
A, B = "a" * 40, "b" * 40
PINS_TEXT = f"""# comment kept
repository = "probityai/probity"

[sibling.vectors]
repository = "{VECTORS}"
# a comment inside the table
commit = "{A}"

[sibling.other]
repository = "someone/else"
commit = "{B}"
"""


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / sp.PINS).write_text(PINS_TEXT, encoding="utf-8")
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    return tmp_path


def workflow(root: Path, steps: str, on: str = "pull_request:\n  merge_group:", name: str = "ci.yml") -> None:
    body = f"name: x\non:\n  {on}\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n    steps:\n{steps}"
    (root / ".github" / "workflows" / name).write_text(body, encoding="utf-8")


PINS_STEP = "      - id: sibling-pins\n        run: python3 scripts/sibling-pins.py outputs\n"


def checkout(repo: str = VECTORS, ref: str | None = "${{ steps.sibling-pins.outputs.vectors }}",
             path: str | None = ".vectors-site") -> str:
    lines = ["      - uses: actions/checkout@" + "c" * 40, "        with:", f"          repository: {repo}"]
    if ref is not None:
        lines.append(f"          ref: {ref}")
    if path is not None:
        lines.append(f"          path: {path}")
    return "\n".join(lines) + "\n"


# ---- the pin file ----------------------------------------------------------------------------


def test_read_pins(root):
    self_repo, pins = sp.read_pins(root)
    assert self_repo == "probityai/probity"
    assert pins["vectors"] == sp.Pin(VECTORS, A)
    assert sp.pin_of("other", root).commit == B


@pytest.mark.parametrize("entry, why", [
    (f'[sibling.v]\nrepository = "{VECTORS}"\ncommit = "main"\n', "not a 40-character commit"),
    (f'[sibling.v]\nrepository = "{VECTORS}"\n', "not a 40-character commit"),
    (f'[sibling.v]\nrepository = "nobody"\ncommit = "{A}"\n', "not owner/name"),
    ("sibling = { v = 3 }\n", "not a table"),
    ("[sibling\n", "sibling-pins.toml"),
])
def test_read_pins_refuses(tmp_path, entry, why):
    (tmp_path / sp.PINS).write_text(entry, encoding="utf-8")
    with pytest.raises(sp.Unreadable, match=why):
        sp.read_pins(tmp_path)


def test_missing_file_is_unreadable(tmp_path):
    with pytest.raises(sp.Unreadable):
        sp.read_pins(tmp_path)


def test_unknown_name(root):
    with pytest.raises(sp.Unreadable, match="no sibling named 'nope'"):
        sp.pin_of("nope", root)


def test_write_outputs(root, tmp_path):
    out = tmp_path / "out"
    sp.write_outputs(str(out), root)
    assert out.read_text() == f"vectors={A}\nother={B}\n"
    with pytest.raises(sp.Unreadable, match="GITHUB_OUTPUT"):
        sp.write_outputs("", root)


def test_set_pin_rewrites_only_its_line(root):
    sp.set_pin("vectors", "d" * 40, root)
    text = (root / sp.PINS).read_text()
    assert text == PINS_TEXT.replace(f'commit = "{A}"', f'commit = "{"d" * 40}"')
    assert sp.pin_of("other", root).commit == B


@pytest.mark.parametrize("name, commit, why", [
    ("vectors", "main", "not a 40-character commit"),
    ("vectors", "D" * 40, "not a 40-character commit"),
    ("nope", A, "no sibling named"),
])
def test_set_pin_refuses(root, name, commit, why):
    with pytest.raises(sp.Unreadable, match=why):
        sp.set_pin(name, commit, root)
    assert (root / sp.PINS).read_text() == PINS_TEXT


def test_set_pin_keeps_the_other_tables(tmp_path):
    (tmp_path / sp.PINS).write_text(f'[sibling.v]\ncommit = "{A}"\nrepository = "{VECTORS}"\n'
                                    f'[sibling.w]\nrepository = "{VECTORS}"\ncommit = "{A}"\n')
    sp.set_pin("v", B, tmp_path)
    assert sp.pin_of("v", tmp_path).commit == B
    assert sp.pin_of("w", tmp_path).commit == A


def test_set_pin_needs_a_commit_line_under_its_header(tmp_path):
    (tmp_path / sp.PINS).write_text(f'[sibling]\nv = {{ repository = "{VECTORS}", commit = "{A}" }}\n')
    with pytest.raises(sp.Unreadable, match="no commit line under"):
        sp.set_pin("v", B, tmp_path)


# ---- the lint --------------------------------------------------------------------------------


def test_this_repository_passes():
    assert sp.lint(ROOT) == []


def test_ci_reads_vectors_through_the_pin_file():
    doc = sp._load_yaml(ROOT / ".github/workflows/ci.yml")
    steps = doc["jobs"]["lint"]["steps"]
    refs = [s["with"]["ref"] for s in steps if (s.get("with") or {}).get("repository") == VECTORS]
    assert refs == ["${{ steps.sibling-pins.outputs.vectors }}"]


def test_the_pinned_read_passes(root):
    workflow(root, PINS_STEP + checkout())
    assert sp.lint(root) == []


@pytest.mark.parametrize("steps, finding", [
    (PINS_STEP + checkout(ref=None), "has no ref:, so it reads the sibling's head"),
    (PINS_STEP + checkout(ref=A), "pins probityai/agent-evidence-vectors as 'vectors'"),
    (PINS_STEP + checkout(repo=VECTORS.upper(), ref=A), "as 'vectors'"),
    (checkout(), "not an earlier step of the job"),
    (PINS_STEP + checkout(ref="${{ steps.sibling-pins.outputs.nope }}"), "'nope', which sibling-pins.toml does not pin"),
    (PINS_STEP + checkout(ref="${{ steps.sibling-pins.outputs.other }}"), "reads the pin of someone/else"),
    (PINS_STEP + checkout(repo="x/y", ref="main"), "at ref 'main' is not a 40-character commit"),
    (PINS_STEP + checkout(path=None), "needs a path: below the root"),
    (PINS_STEP + checkout(path="a/../.."), "needs a path: below the root"),
    ("      - id: sibling-pins\n        run: python3 scripts/sibling-pins.py outputs; curl x\n" + checkout(),
     "must run exactly"),
    ("      - id: sibling-pins\n        shell: sh\n        run: python3 scripts/sibling-pins.py outputs\n"
     + checkout(), "may not set shell"),
])
def test_lint_refuses(root, steps, finding):
    workflow(root, steps)
    findings = sp.lint(root)
    assert any(finding in line for line in findings), findings


@pytest.mark.parametrize("steps", [
    checkout(repo="x/y", ref=B),
    checkout(repo="probityai/probity", ref=None, path=None),
    checkout(repo="${{ github.repository }}", ref=None, path=None),
    "      - run: echo hello\n      - just a string\n",
])
def test_lint_admits(root, steps):
    workflow(root, steps)
    assert sp.lint(root) == []


def test_a_workflow_that_cannot_gate_is_not_read(root):
    workflow(root, checkout(ref=None), on="schedule:\n    - cron: '7 */6 * * *'\n  workflow_dispatch:")
    assert sp.lint(root) == []


@pytest.mark.parametrize("on", ["push", "[push, schedule]"])
def test_trigger_forms(root, on):
    body = f"on: {on}\njobs:\n  j:\n    runs-on: x\n    steps:\n{checkout(ref=None)}"
    (root / ".github" / "workflows" / "w.yaml").write_text(body)
    assert len(sp.lint(root)) == 1
    assert sp.triggers({}) == set()


@pytest.mark.parametrize("text", ["a: [\n", "- just\n- a list\n"])
def test_an_unreadable_workflow_is_never_a_pass(root, text):
    (root / ".github" / "workflows" / "bad.yml").write_text(text)
    with pytest.raises(sp.Unreadable):
        sp.lint(root)


# ---- reach -----------------------------------------------------------------------------------


def pull(number: int, repo: str, state: str = "open", merged: bool = False) -> dict:
    return {"number": number, "state": state, "merged_at": "2026-12-06T09:40:38Z" if merged else None,
            "head": {"repo": {"full_name": repo}, "sha": A}}


def fake_api(status: str = "diverged", pulls: list | None = None, meta: object | None = None):
    calls: list[str] = []

    def api(path: str):
        calls.append(path)
        if path == f"repos/{VECTORS}":
            return {"default_branch": "main"} if meta is None else meta
        if "/compare/" in path:
            return {"status": status}
        if "/pulls" in path:
            return pulls or []
        raise AssertionError(path)
    api.calls = calls
    return api


PIN = sp.Pin(VECTORS, A)


@pytest.mark.parametrize("status", ["identical", "behind"])
def test_reach_on_main(status):
    api = fake_api(status)
    assert sp.reach(PIN, api).state == "main"
    assert api.calls[1] == f"repos/{VECTORS}/compare/main...{A}"


def test_reach_merged_pull_request_head():
    where = sp.reach(PIN, fake_api(pulls=[pull(847, VECTORS, "closed", merged=True), pull(900, VECTORS)]))
    assert where.state == "merged-pr" and "#847" in where.why


def test_reach_open_pull_request_head():
    where = sp.reach(PIN, fake_api(pulls=[pull(847, VECTORS.upper())]))
    assert where.state == "open-pr" and "#847" in where.why


def test_reach_refuses_a_fork_commit():
    where = sp.reach(PIN, fake_api(pulls=[pull(9, "mallory/agent-evidence-vectors", "open"),
                                          pull(10, "mallory/agent-evidence-vectors", "closed", merged=True)]))
    assert where.state == "refused" and "only a fork holds it: mallory/agent-evidence-vectors" in where.why


def test_reach_refuses_a_closed_unmerged_head_and_a_lost_commit():
    assert sp.reach(PIN, fake_api(pulls=[pull(5, VECTORS, "closed")])).state == "refused"
    where = sp.reach(PIN, fake_api(status="ahead"))
    assert where.state == "refused" and "fork" not in where.why


@pytest.mark.parametrize("api, why", [
    (fake_api(meta={}), "no default_branch"),
    (fake_api(meta=[]), "no default_branch"),
    (fake_api(status="weird"), "status 'weird'"),
])
def test_reach_never_passes_an_unread_answer(api, why):
    with pytest.raises(sp.Unreadable, match=why):
        sp.reach(PIN, api)


def test_reach_pulls_not_a_list():
    def api(path):
        if path == f"repos/{VECTORS}":
            return {"default_branch": "main"}
        if "/compare/" in path:
            return {"status": "diverged"}
        return {"message": "Not Found"}
    with pytest.raises(sp.Unreadable, match="not a list"):
        sp.reach(PIN, api)


# ---- plan ------------------------------------------------------------------------------------


ROLL = f":100644 100644 {A} {B} M\0{sp.PINS}\0"
OLD = f'repository = "{VECTORS}"\n[sibling.probity]\nrepository = "probityai/probity"\ncommit = "{A}"\n'
NEW = OLD.replace(A, B)


def fake_git(diff=ROLL, before=OLD, after=NEW, dirty=None):
    def git(args):
        if args[2:] == ["diff", "--raw", "--no-abbrev", "--no-renames", "-z", A, B, "--"]:
            return diff
        if args[2:4] == ["cat-file", "blob"]:
            return {A: before, B: after}[args[4]]
        assert args[2:] in (["diff", "--name-only", ref, "--", sp.PINS] for ref in (B, "HEAD"))
        return sp.PINS if args[4] == dirty else ""
    return git


def test_plan_none_when_pinned_at_head(tmp_path):
    assert sp.plan(PIN, A, tmp_path, api=None, git=None)[0] == "none"


def test_plan_waits_for_the_other_half_of_a_pair(tmp_path):
    action, why = sp.plan(PIN, B, tmp_path, fake_api(pulls=[pull(847, VECTORS)]), git=None)
    assert action == "wait" and "#847" in why


def test_plan_skips_the_other_canarys_roll(tmp_path):
    assert sp.plan(PIN, B, tmp_path, fake_api("behind"), fake_git())[0] == "skip"


@pytest.mark.parametrize("before,after", [
    (OLD, NEW + "# https://" + "probityai.github.io/agent-evidence-vectors/predicate/v1/missing\n"),
    (OLD, NEW.replace("commit =", "commit  =")),
    (OLD, NEW.replace("\n", "\r\n")),
    (OLD, NEW.rstrip()),
    (OLD, NEW.replace(B, B.upper())),
    (OLD, NEW.replace(B, B[:-1])),
    (OLD, NEW.replace(B, B + "b")),
    (OLD, NEW.replace(B, "main")),
    (OLD, NEW + 'commit = "extra"\n'),
    (OLD, NEW + f'[sibling.other]\ncommit = "{B}"\n'),
    (OLD, OLD + f'# commit = "{B}"\n'),
    (OLD, OLD),
    (OLD.replace("sibling.probity", "sibling.other"), NEW.replace("sibling.probity", "sibling.other")),
    (OLD.replace("probityai/probity", "other/repo"), NEW.replace("probityai/probity", "other/repo")),
    (OLD.replace("commit", "file"), NEW.replace("commit", "file")),
])
def test_plan_tests_more_than_the_reciprocal_sha(tmp_path, before, after):
    assert sp.plan(PIN, B, tmp_path, fake_api("behind"), fake_git(ROLL, before, after))[0] == "test"


@pytest.mark.parametrize("dirty", ["HEAD", B])
def test_plan_tests_a_local_pin_edit_in_either_checkout(tmp_path, dirty):
    assert sp.plan(PIN, B, tmp_path, fake_api("behind"), fake_git(dirty=dirty))[0] == "test"


@pytest.mark.parametrize("changed", [
    ROLL + ROLL.replace(sp.PINS, "other.txt"), ROLL.replace(sp.PINS, "registry.toml"),
    ROLL + ROLL.replace(sp.PINS, " "),
    ROLL.replace("100644", "100755", 1), ROLL.replace("100644", "120000"),
    ROLL.replace(" M", " A"), ROLL.replace(" M", " D"), "",
])
def test_plan_tests_any_other_change(tmp_path, changed):
    api = fake_api(pulls=[pull(847, VECTORS, "closed", merged=True)])
    assert sp.plan(PIN, B, tmp_path, api, fake_git(changed))[0] == "test"


def test_plan_replaces_a_refused_pin_without_reading_it(tmp_path):
    action, why = sp.plan(PIN, B, tmp_path, fake_api(pulls=[pull(9, "mallory/x")]), git=None)
    assert action == "test" and "refused" in why


def test_plan_refuses_a_head_that_is_not_a_commit(tmp_path):
    with pytest.raises(sp.Unreadable):
        sp.plan(PIN, "main", tmp_path, api=None, git=None)


# ---- the GitHub and git runners --------------------------------------------------------------


def completed(code: int, out: str = "", err: str = ""):
    return subprocess.CompletedProcess([], code, out, err)


def test_gh_api(monkeypatch):
    monkeypatch.setattr(sp.subprocess, "run", lambda *a, **k: completed(0, json.dumps({"x": 1})))
    assert sp.gh_api("repos/a/b") == {"x": 1}
    monkeypatch.setattr(sp.subprocess, "run", lambda *a, **k: completed(1, err="HTTP 404"))
    with pytest.raises(sp.Unreadable, match="HTTP 404"):
        sp.gh_api("repos/a/b")
    monkeypatch.setattr(sp.subprocess, "run", lambda *a, **k: completed(0, "<html>"))
    with pytest.raises(sp.Unreadable, match="not JSON"):
        sp.gh_api("repos/a/b")

    def missing(*a, **k):
        raise FileNotFoundError("gh")
    monkeypatch.setattr(sp.subprocess, "run", missing)
    with pytest.raises(sp.Unreadable):
        sp.gh_api("repos/a/b")


def test_run_git(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    assert sp.run_git(["-C", str(tmp_path), "rev-parse", "--is-inside-work-tree"]).strip() == "true"
    with pytest.raises(sp.Unreadable, match="exit"):
        sp.run_git(["-C", str(tmp_path), "rev-parse", "nope"])


def test_run_git_keeps_crlf_and_refuses_invalid_utf8(monkeypatch):
    for data in (b"line\r\n", b"\xff"):
        monkeypatch.setattr(sp.subprocess, "run", lambda *a, data=data, **k: completed(0, data))
        if data.startswith(b"line"):
            assert sp.run_git(["show"]) == "line\r\n"
        else:
            with pytest.raises(sp.Unreadable):
                sp.run_git(["show"])


def test_run_git_without_git(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError("git")
    monkeypatch.setattr(sp.subprocess, "run", missing)
    with pytest.raises(sp.Unreadable):
        sp.run_git(["status"])


# ---- the command line ------------------------------------------------------------------------


@pytest.fixture
def cli(root, monkeypatch):
    monkeypatch.setattr(sp, "ROOT", root)
    monkeypatch.setattr(sp.read_pins, "__defaults__", (root,))
    monkeypatch.setattr(sp.pin_of, "__defaults__", (root,))
    monkeypatch.setattr(sp.write_outputs, "__defaults__", (root,))
    monkeypatch.setattr(sp.set_pin, "__defaults__", (root,))
    return root


def test_cli_get_set_outputs(cli, capsys, monkeypatch, tmp_path):
    assert sp.main(["x", "get", "vectors"]) == 0
    assert capsys.readouterr().out.strip() == A
    assert sp.main(["x", "set", "vectors", B]) == 0
    assert sp.pin_of("vectors", cli).commit == B
    out = tmp_path / "gh-out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    assert sp.main(["x", "outputs"]) == 0
    assert f"vectors={B}" in out.read_text()
    monkeypatch.delenv("GITHUB_OUTPUT")
    assert sp.main(["x", "outputs"]) == 2
    assert sp.main(["x", "get", "nope"]) == 2
    assert sp.main(["x"]) == 2


def test_cli_lint(cli, capsys):
    workflow(cli, PINS_STEP + checkout())
    assert sp.main(["x", "lint", str(cli)]) == 0
    workflow(cli, checkout(ref=None))
    assert sp.main(["x", "lint", str(cli)]) == 1
    assert "1 finding(s)" in capsys.readouterr().out


def test_cli_reach_and_plan(cli, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(sp.reach, "__defaults__", (fake_api(pulls=[pull(9, "mallory/x")]),))
    assert sp.main(["x", "reach", "vectors"]) == 1
    monkeypatch.setattr(sp.reach, "__defaults__", (fake_api("identical"),))
    assert sp.main(["x", "reach", "vectors"]) == 0
    out = tmp_path / "gh-out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setattr(sp.plan, "__defaults__", (fake_api("behind"), fake_git()))
    assert sp.main(["x", "plan", "vectors", B, str(tmp_path)]) == 0
    assert out.read_text() == "action=skip\n"
    assert capsys.readouterr().out.splitlines()[-1].startswith("skip: ")
    monkeypatch.delenv("GITHUB_OUTPUT")
    assert sp.main(["x", "plan", "vectors", "main", str(tmp_path)]) == 2

"""A workflow-only Dependabot bump gets its digest pins refreshed on its own branch (scripts/dependabot-pins.py)."""

import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dependabot_pins", ROOT / "scripts/dependabot-pins.py")
PINS = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PINS
SPEC.loader.exec_module(PINS)


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=cwd,
                          check=True, capture_output=True, text=True).stdout.strip()


class WorkflowsOnly(unittest.TestCase):
    def test_only_workflow_paths_qualify(self):
        self.assertTrue(PINS.workflows_only([".github/workflows/release.yml", ".github/workflows/ci.yml"]))
        self.assertFalse(PINS.workflows_only([".github/workflows/release.yml", "uv.lock"]))
        self.assertFalse(PINS.workflows_only(["scripts/pinned-digests.py"]))
        self.assertFalse(PINS.workflows_only([".github/dependabot.yml"]))
        self.assertFalse(PINS.workflows_only([]))


class Refresh(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.origin, seed, self.clone = base / "origin.git", base / "seed", base / "clone"
        git(base, "init", "-q", "--bare", "-b", "main", str(self.origin))
        git(base, "init", "-q", "-b", "main", str(seed))
        (seed / "scripts").mkdir()
        for name in ("pinned-digests.py", "pinned-digests.toml"):
            shutil.copy(ROOT / "scripts" / name, seed / "scripts" / name)
        (seed / ".github/workflows").mkdir(parents=True)
        self.workflow = b"uses: actions/checkout@aaa\n"
        (seed / ".github/workflows/release.yml").write_bytes(self.workflow)
        self.write_manifest(seed, self.workflow)
        git(seed, "add", "-A")
        git(seed, "commit", "-qm", "base")
        git(seed, "remote", "add", "origin", str(self.origin))
        git(seed, "push", "-q", "origin", "main")
        self.seed = seed
        git(base, "clone", "-q", str(self.origin), str(self.clone))
        PINS.ROOT, saved = self.clone, PINS.ROOT
        self.addCleanup(setattr, PINS, "ROOT", saved)

    def write_manifest(self, where: Path, workflow: bytes) -> None:
        (where / "manifest.json").write_text(json.dumps({"workflows": [
            {"path": ".github/workflows/release.yml", "sha256": hashlib.sha256(workflow).hexdigest()}]}) + "\n")

    def branch(self, name: str, files: dict[str, bytes]) -> dict:
        git(self.seed, "checkout", "-q", "-b", name, "main")
        for rel, raw in files.items():
            (self.seed / rel).write_bytes(raw)
        git(self.seed, "commit", "-qam", "bump")
        git(self.seed, "push", "-q", "origin", name)
        head = git(self.seed, "rev-parse", "HEAD")
        git(self.seed, "checkout", "-q", "main")
        return {"number": 1, "headRefName": name, "headRefOid": head, "baseRefName": "main"}

    def test_a_workflow_bump_gets_one_commit_with_the_new_digest(self):
        bumped = b"uses: actions/checkout@bbb\n"
        pr = self.branch("dependabot/actions", {".github/workflows/release.yml": bumped})
        self.assertEqual(PINS.refresh(pr, dry_run=False), "pushed")
        tip = git(self.origin, "rev-parse", "dependabot/actions")
        self.assertEqual(git(self.origin, "rev-parse", f"{tip}^"), pr["headRefOid"])
        manifest = json.loads(git(self.origin, "show", f"{tip}:manifest.json"))
        self.assertEqual(manifest["workflows"][0]["sha256"], hashlib.sha256(bumped).hexdigest())
        self.assertIn("Signed-off-by:", git(self.origin, "log", "-1", "--format=%B", tip))
        self.assertEqual(git(self.origin, "log", "-1", "--format=%an", tip), PINS.BOT_NAME)

    def test_a_current_branch_is_left_alone_and_a_dry_run_pushes_nothing(self):
        pr = self.branch("dependabot/noop", {".github/workflows/release.yml": self.workflow + b"# comment\n"})
        self.assertEqual(PINS.refresh(pr, dry_run=True), "would-push")
        self.assertEqual(git(self.origin, "rev-parse", "dependabot/noop"), pr["headRefOid"])
        self.assertEqual(PINS.refresh(pr, dry_run=False), "pushed")
        pr["headRefOid"] = git(self.origin, "rev-parse", "dependabot/noop")
        self.assertEqual(PINS.refresh(pr, dry_run=False), "current")
        self.assertEqual(git(self.origin, "rev-parse", "dependabot/noop"), pr["headRefOid"])

    def test_a_person_editing_a_pin_file_on_the_branch_takes_it_out_of_scope(self):
        pr = self.branch("dependabot/edited", {".github/workflows/release.yml": b"y\n", "manifest.json": b"{}\n"})
        self.assertEqual(PINS.refresh(pr, dry_run=False), "skipped")

    def test_a_bump_that_changes_more_than_workflows_is_skipped(self):
        pr = self.branch("dependabot/uv", {".github/workflows/release.yml": b"x\n", "scripts/pinned-digests.toml": b""})
        self.assertEqual(PINS.refresh(pr, dry_run=False), "skipped")
        self.assertEqual(git(self.origin, "rev-parse", "dependabot/uv"), pr["headRefOid"])


if __name__ == "__main__":
    unittest.main()

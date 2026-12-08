"""Tests for retry.sh and for build.sh's use of it. Run: python3 -I test_retry.py (e2e/run.sh does)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RETRY = HERE / "retry.sh"
BUILD = HERE / "build.sh"

# A command that prints the next line of a script file, one line per call, and fails
# with the status in the line's first word ("0" succeeds).
FLAKY = """
flaky() {
  n=$(($(cat "$COUNT") + 1)); echo "$n" > "$COUNT"
  line=$(sed -n "${n}p" "$SCRIPT")
  status=${line%% *}; shift_text=${line#* }
  echo "$shift_text"
  return "$status"
}
"""


def drive(script_lines, attempts=3):
    """Run flaky() under retry_on_transfer_failure; return (rc, calls, stdout, stderr)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "script").write_text("".join(f"{line}\n" for line in script_lines))
        (tmp / "count").write_text("0\n")
        body = (
            f'set -euo pipefail; source "{RETRY}"; {FLAKY}\n'
            f'export COUNT="{tmp / "count"}" SCRIPT="{tmp / "script"}"\n'
            f"rc=0; retry_on_transfer_failure {attempts} 0 flaky || rc=$?\n"
            "exit $rc\n"
        )
        done = subprocess.run(
            ["bash", "-c", body], capture_output=True, text=True, check=False
        )
        calls = int((tmp / "count").read_text())
    return done.returncode, calls, done.stdout, done.stderr


FETCH = "1 [ERROR] Could not transfer artifact org.apache.maven.plugins:maven-enforcer-plugin:pom:3.7.0"


class RetryTests(unittest.TestCase):
    def test_success_runs_once(self):
        rc, calls, out, _ = drive(["0 BUILD SUCCESS"])
        self.assertEqual((rc, calls), (0, 1))
        self.assertIn("BUILD SUCCESS", out)

    def test_two_transfer_failures_then_success_passes(self):
        rc, calls, out, err = drive([FETCH, FETCH, "0 BUILD SUCCESS"])
        self.assertEqual((rc, calls), (0, 3))
        self.assertIn("BUILD SUCCESS", out)
        self.assertEqual(err.count("RETRY attempt"), 2)

    def test_transfer_failure_every_time_ends_red_after_the_bound(self):
        rc, calls, _, err = drive([FETCH] * 10)
        self.assertEqual((rc, calls), (1, 3))
        self.assertIn("RETRY_EXHAUSTED", err)
        self.assertIn("all 3 attempts", err)

    def test_other_failure_is_never_retried(self):
        for text in ("[ERROR] COMPILATION ERROR", "[ERROR] Tests run: 3, Failures: 1"):
            rc, calls, _, err = drive([f"2 {text}", "0 BUILD SUCCESS"])
            self.assertEqual((rc, calls), (2, 1), text)
            self.assertNotIn("RETRY", err)

    def test_a_transfer_failure_then_a_real_failure_keeps_the_real_status(self):
        rc, calls, _, _ = drive([FETCH, "3 [ERROR] COMPILATION ERROR", "0 ok"])
        self.assertEqual((rc, calls), (3, 2))

    def test_every_listed_transfer_signature_is_retried(self):
        for text in (
            "Transfer failed for https://repo.maven.apache.org/x.pom",
            "java.net.SocketException: Connection reset",
            "java.net.SocketTimeoutException: Read timed out",
            "Connect timed out",
            "Premature end of Content-Length delimited message body",
            "status code: 503, reason phrase: Service Unavailable",
        ):
            rc, calls, _, _ = drive([f"1 {text}", "0 ok"])
            self.assertEqual((rc, calls), (0, 2), text)


class BuildScriptTests(unittest.TestCase):
    def setUp(self):
        self.text = BUILD.read_text()

    def test_build_sources_the_retry_helper_and_wraps_maven(self):
        # build.sh has already changed into its own directory when it sources the helper.
        self.assertIn('cd "$(dirname "$0")"', self.text)
        self.assertLess(self.text.index('cd "$(dirname "$0")"'), self.text.index("source ./retry.sh"))
        lines = [line for line in self.text.splitlines() if "mvn -B" in line]
        self.assertEqual(len(lines), 1, lines)
        start = self.text.index("retry_on_transfer_failure")
        self.assertLess(start, self.text.index("mvn -B"))
        self.assertLess(self.text.index("docker run --rm --user"), self.text.index("mvn -B"))
        # The docker run that holds mvn is the command the helper retries.
        call = self.text[start : self.text.index("clean verify")]
        self.assertIn("docker run --rm --user", call)

    def test_maven_is_told_to_retry_http_itself(self):
        self.assertRegex(
            self.text, r"-Daether\.connector\.http\.retryHandler\.count=[1-9]"
        )

    def test_no_maven_cache_is_mounted_from_the_runner(self):
        # maven.lock holds exactly what a fresh fetch resolves; a restored cache would let a
        # stale artifact into the lock check, so the repository directory stays a fresh temp dir.
        self.assertIn('M2="$(mktemp -d)"', self.text)


if __name__ == "__main__":
    unittest.main()

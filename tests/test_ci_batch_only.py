"""CI runs once per batch: nothing on a plain pull request, everything in the merge queue
(scripts/check_ci_batch_only.py)."""

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("check_ci_batch_only", ROOT / "scripts/check_ci_batch_only.py")
CHECK = importlib.util.module_from_spec(SPEC)
sys.modules["check_ci_batch_only"] = CHECK
SPEC.loader.exec_module(CHECK)

GATE = "github.event_name != 'pull_request' || startsWith(github.head_ref, 'merge-train/')"
GOOD = f"""on:
  pull_request:
  push:
jobs:
  select:
    if: ${{{{ {GATE} }}}}
    runs-on: ubuntu-24.04
  build:
    needs: select
    runs-on: ubuntu-24.04
  test:
    needs: [select, build]
    if: ${{{{ needs.select.outputs.run == 'true' }}}}
  ci-ok:
    if: ${{{{ always() && ({GATE}) }}}}
    needs:
      - select
      - test
"""


def pr_findings(text: str, name: str = "ci.yml") -> list[str]:
    return CHECK.check_pull_request(name, text)


class NothingRunsOnAPlainPullRequest(unittest.TestCase):
    def test_repository_workflows_pass_both_checks(self):
        self.assertEqual(CHECK.check_dir(ROOT / ".github/workflows"), [])

    def test_good_shape_passes(self):
        self.assertEqual(pr_findings(GOOD), [])

    def test_ungated_root_job_is_refused(self):
        self.assertIn("job stray", " ".join(pr_findings(GOOD + "  stray:\n    runs-on: ubuntu-24.04\n")))

    def test_always_without_gate_is_refused(self):
        bad = GOOD.replace(f"always() && ({GATE})", "always()")
        self.assertIn("job ci-ok", " ".join(pr_findings(bad)))

    def test_a_condition_that_is_not_provably_false_is_refused(self):
        for condition in (
            "true",
            f"${{{{ !({GATE}) }}}}",          # the gate's text, negated
            f"${{{{ ({GATE}) || true }}}}",   # the gate's text, overridden
            "${{ startsWith(github.head_ref, 'merge') }}",  # a branch merge-x would run
            "${{ github.event.pull_request.draft == false }}",
            "${{ hashFiles('x') != '' }}",
        ):
            with self.subTest(condition=condition):
                bad = GOOD.replace(f"if: ${{{{ {GATE} }}}}", f"if: {condition}", 1)
                self.assertIn("job select", " ".join(pr_findings(bad)))

    def test_equivalent_gates_pass(self):
        for condition in (
            f"${{{{ {GATE} }}}}",
            "${{ github.event_name != 'pull_request' || startsWith(github.head_ref, 'MERGE-TRAIN/') }}",
            "github.event_name != 'pull_request' || github.head_ref == 'merge-train/main'",
            ">-\n      github.event_name != 'pull_request'\n      || startsWith(github.head_ref, 'merge-train/')",
            "false",
        ):
            with self.subTest(condition=condition):
                good = GOOD.replace(f"if: ${{{{ {GATE} }}}}", f"if: {condition}", 1)
                self.assertEqual(pr_findings(good), [])

    def test_every_pull_request_event_is_checked_with_its_own_name(self):
        for event in ("pull_request_target", "pull_request_review", "pull_request_review_comment"):
            with self.subTest(event=event):
                text = GOOD.replace("  pull_request:\n", f"  {event}:\n")
                self.assertIn(f"plain {event}", " ".join(pr_findings(text)))

    def test_a_dependent_job_that_says_it_runs_after_anything_is_refused(self):
        for condition in ("always()", "${{ !cancelled() }}", "failure()", "success() || true"):
            with self.subTest(condition=condition):
                text = GOOD + f"  after:\n    needs: select\n    if: {condition}\n"
                self.assertIn("job after", " ".join(pr_findings(text)))

    def test_a_dependent_job_that_needs_success_follows_its_skipped_need(self):
        self.assertEqual(pr_findings(GOOD + "  after:\n    needs: select\n    if: success()\n"), [])

    def test_four_space_indentation_is_read(self):
        text = "on:\n    pull_request:\njobs:\n    a:\n        runs-on: x\n"
        self.assertIn("job a", " ".join(pr_findings(text)))
        gated = f"on:\n    pull_request:\njobs:\n    a:\n        if: ${{{{ {GATE} }}}}\n"
        self.assertEqual(pr_findings(gated), [])

    def test_cyclic_needs_are_refused_not_followed_forever(self):
        text = "on: pull_request\njobs:\n  a:\n    needs: b\n  b:\n    needs: a\n"
        self.assertEqual(len(pr_findings(text)), 2)

    def test_an_exempt_workflow_and_one_without_a_pull_request_trigger_are_ignored(self):
        self.assertEqual(pr_findings("on: pull_request\njobs:\n  a:\n    runs-on: x\n", "dco.yml"), [])
        self.assertEqual(pr_findings("on:\n  push:\njobs:\n  a:\n    runs-on: x\n"), [])

    def test_an_if_that_is_not_text_is_refused(self):
        text = "on: pull_request\njobs:\n  a:\n    if: [x]\n"
        self.assertIn("not an expression", " ".join(pr_findings(text)))


QUEUE_HEAD = "on:\n  push:\n  merge_group:\njobs:\n"


def queue(block: str, files: dict | None = None, root: Path | None = None) -> list[str]:
    return CHECK.check_queue("ci.yml", QUEUE_HEAD + block, files, root)


def job_if(condition: str) -> list[str]:
    return queue(f"  a:\n    if: {condition}\n")


class EveryJobRunsInTheQueue(unittest.TestCase):
    """Each input the batch verifier's probe used, and the families around them."""

    def assertRefused(self, findings, *words):
        self.assertTrue(findings, "accepted")
        for w in words:
            self.assertIn(w, " ".join(findings))

    def test_conditions_that_can_skip_the_queue_are_refused(self):
        for condition in (
            # the condition version-pins carried when a stale pin first failed on main
            ("${{ x && (github.event_name == 'push' || github.event_name == 'pull_request' "
             "|| github.event_name == 'workflow_dispatch') }}"),
            "github.event_name == 'push'",
            "${{ github.event_name != 'merge_group' }}",
            "${{ !(github.event_name == 'merge_group') }}",
            "${{ contains(fromJSON('[\"push\"]'), github.event_name) }}",
            "${{ 'push' == github.event_name }}",
            "${{ github['event_name'] == 'push' }}",
            "${{ GitHub.Event_Name == 'push' }}",
            "${{ github.ref == 'refs/heads/main' }}",
            "github.ref_name == 'main'",
            ("${{ (github.event_name == 'push' || github.event_name == 'merge_group') "
             "&& github.ref == 'refs/heads/main' }}"),
            "${{ github.event.pull_request.number }}",
            "${{ github.base_ref == 'main' }}",
            "${{ github.head_ref != '' }}",
            "${{ github.event_name == 'merge_group' && github.event_name == 'push' }}",
            "${{ github.event_name == 'schedule' }}",  # a schedule-only job belongs in another workflow
            "${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",  # so does a publish
            "${{ needs.x.outputs.run == 'true' || github.event_name == 'push' }}",
            "${{ github.actor == 'someone' }}",
            "${{ env.RUN == 'true' }}",
            "${{ inputs.run }}",
            "${{ hashFiles(github.event_name) != '' }}",
            # contains and fromJSON are outside the proven subset; write == joined by || instead
            "${{ contains(fromJSON('[\"push\",\"merge_group\"]'), github.event_name) }}",
        ):
            with self.subTest(condition=condition):
                self.assertRefused(job_if(condition), "job a")

    def test_conditions_that_keep_the_queue_pass(self):
        for condition in (
            "${{ github.event_name == 'push' || github.event_name == 'merge_group' }}",
            "${{ github.event_name != 'schedule' }}",
            "${{ GitHub.Event_Name == 'MERGE_GROUP' }}",
            f"${{{{ {GATE} }}}}",
            "${{ startsWith(github.ref, 'refs/heads/gh-readonly-queue/') }}",
            "${{ github.ref != 'refs/heads/main' }}",
            "${{ !github.event.pull_request }}",
            "${{ github.base_ref == '' }}",
            "${{ vars.RUN_SLOW == 'true' }}",
            "${{ always() }}",
            "${{ failure() }}",
            "${{ github.event_name != 'it''s' }}",
            "${{ 0x1 }}",
            "${{ 1e400 }}",
            "true",
        ):
            with self.subTest(condition=condition):
                self.assertEqual(job_if(condition), [])

    def test_a_condition_that_reads_no_event_value_is_the_same_on_every_event(self):
        # A conjunct with no event-dependent reference is not evaluated: false or not, it skips the job on
        # every event alike, so the queue still runs whatever a push runs.
        for condition in ("false", "${{ 0x0 }}", "${{ -0 }}", "${{ fromJSON('NaN') }}", "${{ format('{5}') }}",
                          "${{ +1 }}", "${{ case(vars.A == 'x', true, false) }}", "${{ vars.A == 'x' && false }}",
                          "${{ always() && vars.SKIP != 'true' }}",
                          # hashFiles reads the checked-out tree and what earlier, scanned steps wrote
                          "${{ hashFiles('x') != '' }}", "${{ hashFiles(matrix.dir, 'b/**') == '' }}",
                          # in every position, nested, beside other calls, in any case, with spaces
                          "${{ HASHFILES('x') == '' }}", "${{ hashfiles ( 'a' , 'b' ) != '' }}",
                          "${{ !hashFiles('x') }}", "${{ hashFiles('x') }}",
                          "${{ '' == hashFiles('x') }}", "${{ hashFiles('x') == hashFiles('y') }}",
                          "${{ format('{0}', hashFiles('x')) == 'a' }}", "${{ hashFiles(format('{0}', vars.D)) == '' }}",
                          "${{ hashFiles(hashFiles('x')) != '' }}",
                          "${{ hashFiles('x') != '' && hashFiles('y') == '' }}",
                          "${{ always() && hashFiles('x') != '' }}",
                          "${{ github.event_name != 'schedule' && hashFiles('x') != '' }}",
                          "${{ hashFiles('x') != '' && github.event_name != 'schedule' }}"):
            with self.subTest(condition=condition):
                self.assertEqual(job_if(condition), [])
        # hashFiles over an event-dependent argument reads the event through that argument, wherever it sits
        for condition in ("${{ hashFiles(github.event_name) != '' }}", "${{ HASHFILES(github.ref) == '' }}",
                          "${{ !hashFiles('x', github.event_name) }}", "${{ hashFiles('x') == github.event_name }}",
                          "${{ format('{0}', hashFiles(github.sha)) == 'a' }}",
                          "${{ hashFiles(hashFiles(github.event_name)) != '' }}",
                          "${{ hashFiles('x') != '' && github.event_name == 'push' }}",
                          "${{ github.event_name == 'push' && hashFiles('x') != '' }}"):
            with self.subTest(condition=condition):
                self.assertRefused(job_if(condition), "job a")
        # An event-dependent conjunct beside it is still proved on its own.
        self.assertRefused(job_if("${{ false && github.event_name == 'push' }}"), "is false in the merge queue")
        self.assertRefused(job_if("${{ vars.A == 'x' || github.event_name == 'push' }}"), "cannot be proved true")

    def test_a_selection_from_a_needed_job_passes_when_the_rest_holds_in_the_queue(self):
        select = "  select:\n    outputs:\n      run: ${{ steps.map.outputs.run }}\n"
        for condition in (
            "${{ needs.select.outputs.run == 'true' }}",
            "${{ fromJSON(needs.select.outputs.run)['a'] && github.event_name != 'schedule' }}",
            "${{ needs.select.result == 'success' }}",
        ):
            with self.subTest(condition=condition):
                self.assertEqual(queue(select + f"  a:\n    needs: select\n    if: {condition}\n"), [])

    def test_an_output_computed_from_the_event_is_read_as_its_value(self):
        source = "  select:\n    outputs:\n      ev: ${{ github.event_name }}\n      mixed: x-${{ github.ref }}\n"
        self.assertRefused(queue(source + "  a:\n    needs: select\n    if: needs.select.outputs.ev != 'merge_group'\n"),
                           "is false in the merge queue")
        self.assertEqual(queue(source + "  a:\n    needs: select\n    if: needs.select.outputs.ev == 'merge_group'\n"), [])
        self.assertRefused(queue(source + "  a:\n    needs: select\n    if: needs.select.outputs.mixed == 'x'\n"),
                           "needs.select.outputs.mixed")
        self.assertRefused(job_if("${{ needs.other.outputs.run == 'true' }}"), "needs.other.outputs.run")

    def test_yaml_forms_are_read_by_a_parser(self):
        for label, text in (
            ("multi-line plain", "  a:\n    if: github.event_name != 'schedule' &&\n      github.event_name != 'merge_group'\n"),
            ("multi-line quoted", "  a:\n    if: \"github.event_name != 'schedule' &&\n      github.event_name != 'merge_group'\"\n"),
            ("folded block", "  a:\n    if: >-\n      github.event_name != 'merge_group'\n"),
            ("literal block", "  a:\n    if: |\n      github.event_name\n      != 'merge_group'\n"),
            ("four-space jobs", "    a:\n        if: github.event_name == 'push'\n"),
            ("tabs in the expression", "  a:\n    if: \"github.event_name\t==\t'push'\"\n"),
            ("trailing comment", "  a:\n    if: github.event_name == 'push' # || merge_group\n"),
            ("flow mapping", "  a: {if: \"github.event_name == 'push'\"}\n"),
            ("anchor and alias", "  b:\n    if: &c github.event_name == 'push'\n  a:\n    if: *c\n"),
        ):
            with self.subTest(label=label):
                self.assertRefused(queue(text), "can be skipped")
        self.assertEqual(queue("  a:\n    if: \"github.event_name != 'a#b'\"\n"), [])
        crlf = (QUEUE_HEAD + "  a:\n    if: github.event_name == 'push'\n").replace("\n", "\r\n")
        self.assertRefused(CHECK.check_queue("ci.yml", crlf), "job a")

    def test_every_on_form_is_read(self):
        for on in ("on: [push, merge_group]", "on: merge_group", "'on':\n  merge_group:", "on: {merge_group: {}}",
                   "on:\n  Merge_Group:"):
            with self.subTest(on=on):
                self.assertRefused(CHECK.check_queue("ci.yml", f"{on}\njobs:\n  a:\n    if: github.event_name == 'push'\n"),
                                   "job a")
        after = "jobs:\n  a:\n    if: github.event_name == 'push'\non: merge_group\n"
        self.assertRefused(CHECK.check_queue("ci.yml", after), "job a")
        self.assertEqual(CHECK.check_queue("x.yml", "on: push\njobs:\n  a:\n    if: github.event_name == 'push'\n"), [])

    def test_if_text_is_read_as_github_reads_it(self):
        # Literal text beside ${{ }} makes a format() string that is always true (TemplateReader.ParseScalar):
        # the job runs on every event, so the queue keeps it and a plain pull request starts it.
        for condition in ("${{ github.event_name == 'merge_group' }} && false",
                          ">\n      ${{ github.event_name == 'push' }}",  # D8: the folded scalar ends in a newline
                          "\"${{ github.event_name == 'push' }} \""):
            with self.subTest(condition=condition):
                self.assertEqual(job_if(condition), [])
        pr = "on:\n  pull_request:\njobs:\n  a:\n    runs-on: x\n    if: {}\n"
        for condition in (">\n      ${{ github.event_name != 'pull_request' }}",  # D9
                          "\"${{ github.event_name != 'pull_request' }} \"",  # D10
                          "''", "\"  \"", "${{ '' }}"):  # an empty condition is success()
            with self.subTest(condition=condition):
                self.assertIn("job a can run on a plain pull_request", " ".join(pr_findings(pr.format(condition))))
        # A whole ${{ }} made only of quoted strings is text, and that text is the condition GitHub runs.
        self.assertRefused(job_if("${{ 'github.event_name == ''push''' }}"), "job a", "github.event_name")
        self.assertEqual(pr_findings(pr.format("${{ 'github.event_name != ''pull_request''' }}")), [])
        # A }} inside a quoted string does not close the expression.
        self.assertEqual(job_if("${{ github.event_name != 'x}}' }}"), [])
        self.assertRefused(job_if("${{ github.event_name == 'x}}' || github.event_name == 'push' }}"), "job a")
        self.assertRefused(job_if("\"$\u00ad{{ github.event_name == 'push' }}\""), "cannot be read")

    def test_text_it_cannot_read_is_refused(self):
        for condition in ("${{ github.event_name ?? 'x' }}", "\"github.event_name\u00a0== 'push'\"", "nope()",
                          "${{ '(' }"):
            with self.subTest(condition=condition):
                self.assertRefused(job_if(condition), "cannot be read")
        self.assertRefused(job_if("${{ " + "(" * 100 + "true" + ")" * 100 + " }}"), "nests deeper")

    def test_files_it_cannot_read_are_findings(self):
        for label, text in (
            ("empty", ""),
            ("not yaml", "on: [merge_group\njobs: {"),
            ("two documents", "on: merge_group\n---\non: push\n"),
            ("not a mapping", "- a\n"),
            ("no on", "jobs:\n  a:\n    runs-on: x\n"),
            ("unreadable on", "on:\n  - [merge_group]\njobs:\n  a: {}\n"),
            ("no jobs", "on: merge_group\n"),
            ("empty jobs", "on: merge_group\njobs: {}\n"),
            ("jobs a list", "on: merge_group\njobs: [a]\n"),
            ("job not a mapping", "on: merge_group\njobs:\n  a: 3\n"),
            ("needs not ids", "on: merge_group\njobs:\n  a:\n    needs: {x: 1}\n"),
            ("duplicate if", "on: merge_group\njobs:\n  a:\n    if: github.event_name == 'merge_group'\n    if: false\n"),
            ("duplicate job", "on: merge_group\njobs:\n  a:\n    if: true\n  a:\n    if: false\n"),
            ("duplicate on", "on: merge_group\non: push\njobs:\n  a: {}\n"),
            ("merge key", "on: merge_group\njobs:\n  a:\n    <<: {if: 'false'}\n"),
            ("a tag", "on: merge_group\njobs:\n  a:\n    if: !!binary Zm9v\n"),
            ("a key that is not text", "on: merge_group\njobs:\n  ? [a]\n  : {}\n"),
            ("recursive anchor", "on: merge_group\njobs: &j\n  a: *j\n"),
            ("deep nesting", "on: merge_group\njobs:\n  a: " + "[" * 3000 + "]" * 3000 + "\n"),
        ):
            with self.subTest(label=label):
                self.assertTrue(CHECK.check_queue("ci.yml", text), label)
                self.assertTrue(CHECK.check_pull_request("ci.yml", text), label)

    def test_needs_that_name_no_job_or_a_cycle_are_refused(self):
        self.assertRefused(queue("  a:\n    needs: missing\n"), "does not define")
        self.assertRefused(queue("  a:\n    needs: b\n  b:\n    needs: a\n"), "cycle")

    def test_steps_are_read(self):
        def step(condition: str, key: str = "if") -> list[str]:
            return queue(f"  a:\n    steps:\n      - name: check\n        {key}: {condition}\n        run: x\n")
        for condition in ("github.event_name == 'push'", "${{ github.ref == 'refs/heads/main' }}"):
            with self.subTest(condition=condition):
                self.assertRefused(step(condition), "job a step 1 (check)")
        for condition in ("always()", "steps.oidc.outcome == 'failure'", "matrix.python == '3.12'",
                          "${{ !cancelled() }}", "github.event_name != 'push'", "false"):
            with self.subTest(condition=condition):
                self.assertEqual(step(condition), [])
        self.assertRefused(queue("  a:\n    steps: x\n"), "not a list")
        self.assertRefused(queue("  a:\n    steps:\n      - x\n"), "not a mapping")

    def test_continue_on_error_must_not_turn_true_in_the_queue(self):
        for holder in ("job", "step"):
            for value, ok in (("true", True), ("false", True), ("${{ matrix.experimental }}", True),
                              ("${{ github.event_name == 'push' }}", True),
                              ("${{ github.event_name == 'merge_group' }}", False),
                              ("${{ github.actor == 'x' }}", False), ("[x]", False), ("${{ ( }}", False)):
                with self.subTest(holder=holder, value=value):
                    text = (f"  a:\n    continue-on-error: {value}\n" if holder == "job" else
                            f"  a:\n    steps:\n      - run: x\n        continue-on-error: {value}\n")
                    if ok:
                        self.assertEqual(queue(text), [])
                    else:
                        self.assertRefused(queue(text), "continue-on-error")

    def test_a_strategy_that_reads_the_event_is_refused(self):
        self.assertRefused(queue("  a:\n    strategy:\n      matrix:\n        os: ${{ fromJSON(github.event_name == 'push' && '[1]' || '[]') }}\n"),
                           "strategy reads github.event_name")
        self.assertRefused(queue("  a:\n    strategy:\n      matrix:\n        os: ${{ ( }}\n"), "strategy cannot be read")
        select = "  select:\n    outputs:\n      m: ${{ steps.s.outputs.m }}\n"
        self.assertEqual(queue(select + "  a:\n    needs: select\n    strategy:\n      matrix: ${{ fromJSON(needs.select.outputs.m) }}\n"), [])

    def test_called_workflows_are_read_with_their_inputs_bound(self):
        callee = ("on:\n  workflow_call:\n    inputs:\n      release:\n        type: boolean\n        default: false\n"
                  "      name:\n        type: string\n      count:\n        type: number\njobs:\n  build:\n    if: {cond}\n")
        call = ("  s:\n    outputs:\n      r: ${{ steps.m.outputs.r }}\n"
                "  a:\n    needs: s\n    uses: ./.github/workflows/b.yml\n    with:\n      release: {value}\n")
        for cond, value, ok in (
            ("${{ !inputs.release }}", "false", True),
            # a boolean input bound from an expression is unknown: the service's conversion is not public
            ("${{ !inputs.release }}", "${{ github.event_name == 'push' }}", False),
            ("${{ inputs.release }}", "${{ github.event_name == 'push' }}", False),
            ("${{ inputs.release }}", "${{ github.actor == 'x' }}", False),
            ("${{ inputs.release }}", "x-${{ github.actor }}", False),
            ("${{ inputs.release }}", "${{ needs.s.outputs.r == 'true' }}", True),
            ("${{ inputs.release || inputs.name == '' }}", "${{ github.actor == 'x' }}", True),
            ("${{ inputs.release && inputs.name == '' }}", "${{ github.actor == 'x' }}", False),
            ("${{ inputs.count == 0 }}", "false", True),
            ("${{ inputs.release }}", "maybe", True),  # a constant: GitHub rejects it at start, a red run
            ("${{ inputs.release }}", "${{ ( }}", False),
            ("github.event_name == 'push'", "false", False),
        ):
            with self.subTest(cond=cond, value=value):
                files = {"b.yml": callee.replace("{cond}", cond)}
                findings = queue(call.replace("{value}", value), files)
                if ok:
                    self.assertEqual(findings, [])
                else:
                    self.assertRefused(findings, "b.yml (called by ci.yml job a)")
        self.assertEqual(queue("  a:\n    uses: ./.github/workflows/b.yml\n",
                               {"b.yml": callee.replace("{cond}", "${{ !inputs.release }}")}), [])
        # An input the caller does not give is a constant: the same on every event, so not a queue skip.
        self.assertEqual(queue("  a:\n    uses: ./.github/workflows/b.yml\n",
                               {"b.yml": callee.replace("{cond}", "${{ inputs.count == 1 }}")}), [])

    def test_plain_yaml_scalars_are_typed_as_github_types_them(self):
        # GitHub reads a plain 3.10 as the number 3.1 (YAML 1.2 core schema, then G15). Each payload skips in
        # the queue on GitHub when the number's text differs, so each is refused (A13 to A16).
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for path, text in (
                ("setup", ("inputs:\n  python:\n    default: '3.12'\nruns:\n  using: composite\n  steps:\n"
                          "    - if: ${{ github.event_name == 'push' || inputs.python == '3.10' }}\n      run: x\n")),
                ("d", ("inputs:\n  v:\n    default: 007\nruns:\n  using: composite\n  steps:\n"
                      "    - if: ${{ github.event_name == 'push' || inputs.v == '007' }}\n      run: x\n")),
                ("b", ("inputs:\n  v:\n    default: true\nruns:\n  using: composite\n  steps:\n"
                      "    - if: ${{ github.event_name == 'push' || inputs.v == 'true' }}\n      run: x\n")),
            ):
                (root / path).mkdir()
                (root / path / "action.yml").write_text(text)
            use = "  a:\n    steps:\n      - uses: ./{}\n{}"
            self.assertRefused(queue(use.format("setup", "        with:\n          python: 3.10\n"), root=root), "./setup")
            self.assertRefused(queue(use.format("d", ""), root=root), "./d")
            # !!str keeps the text, and a YAML boolean prints as true or false, so both are exact.
            self.assertEqual(queue(use.format("setup", "        with:\n          python: !!str 3.10\n"), root=root), [])
            self.assertEqual(queue(use.format("setup", "        with:\n          python: '3.10'\n"), root=root), [])
            self.assertEqual(queue(use.format("b", ""), root=root), [])
            self.assertEqual(queue(use.format("b", "        with:\n          v: True\n"), root=root), [])
        called = ("on:\n  workflow_call:\n    inputs:\n      python:\n        type: string\njobs:\n  t:\n"
                  "    if: ${{ github.event_name == 'push' || inputs.python == '3.10' }}\n")
        self.assertRefused(queue("  c:\n    uses: ./.github/workflows/b.yml\n    with:\n      python: 3.10\n",
                                 {"b.yml": called}), "b.yml (called by ci.yml job c)")
        self.assertEqual(queue("  c:\n    uses: ./.github/workflows/b.yml\n    with:\n      python: '3.10'\n",
                               {"b.yml": called}), [])
        output = ("  p:\n    outputs:\n      v: {}\n  q:\n    needs: p\n"
                  "    if: ${{{{ github.event_name == 'push' || needs.p.outputs.v == '{}' }}}}\n")
        self.assertRefused(queue(output.format("1.10", "1.10")), "job q")
        self.assertRefused(queue(output.format("~", "")), "job q")
        self.assertEqual(queue(output.format("TRUE", "true")), [])
        self.assertEqual(queue(output.format("'1.10'", "1.10")), [])
        self.assertEqual(queue("  p:\n    outputs:\n      v: 1.10\n  q:\n    needs: p\n    if: needs.p.outputs.v\n"), [])

    def test_a_typed_if_or_continue_on_error_is_read_as_github_reads_it(self):
        pr = "on:\n  pull_request:\njobs:\n  a:\n    runs-on: x\n    if: {}\n"
        for value in ("null", "~", "", "Null"):  # empty text, so success(): the job runs everywhere
            with self.subTest(value=value):
                self.assertEqual(job_if(value), [])
                self.assertIn("job a can run on a plain pull_request", " ".join(pr_findings(pr.format(value))))
        for value in ("True", "FALSE", "3.10", "!!str null", "'null'"):
            with self.subTest(value=value):
                self.assertEqual(job_if(value), [])
        self.assertEqual(pr_findings(pr.format("False")), [])
        self.assertEqual(pr_findings(pr.format("!!str null")), [])  # the expression null: skipped everywhere
        self.assertIn("job a", " ".join(pr_findings(pr.format("True"))))
        self.assertIn("job a", " ".join(pr_findings(pr.format("1"))))  # a number is unknown on the pull request side
        for value, ok in (("true", True), ("TRUE", True), ("False", True), ("null", False), ("~", False), ("3", False),
                          ("'true'", False), ("github.event_name == 'merge_group'", False), ("x-${{ vars.A }}", True),
                          ("x-${{ github.event_name }}", False), ("${{ 'true' }}", True)):
            with self.subTest(continue_on_error=value):
                text = f"  a:\n    continue-on-error: {value}\n"
                if ok:
                    self.assertEqual(queue(text), [])
                else:
                    self.assertRefused(queue(text), "continue-on-error")

    def test_a_called_workflow_that_cannot_be_read_is_refused(self):
        for label, uses, files, words in (
            ("remote", "probityai/x/.github/workflows/b.yml@main", {}, "outside this repository"),
            ("other directory", "./ci/b.yml", {}, "outside this repository"),
            ("missing", "./.github/workflows/b.yml", {}, "cannot find"),
            ("unreadable", "./.github/workflows/b.yml", {"b.yml": "on: [\n"}, "not YAML"),
            ("not callable", "./.github/workflows/b.yml", {"b.yml": "on: push\njobs:\n  x: {}\n"}, "no workflow_call"),
            ("cycle", "./.github/workflows/b.yml",
             {"b.yml": "on: workflow_call\njobs:\n  x:\n    uses: ./.github/workflows/b.yml\n"}, "cycle"),
        ):
            with self.subTest(label=label):
                self.assertRefused(queue(f"  a:\n    uses: {uses}\n", files), words)
        echo = ("on:\n  workflow_call:\n    inputs:\n      ev:\n        type: string\njobs:\n  x:\n    steps:\n"
                "      - run: echo ${{ inputs.ev }}\n")
        self.assertRefused(queue("  a:\n    uses: ./.github/workflows/b.yml\n    with:\n      ev: ${{ github.event_name }}\n",
                                 {"b.yml": echo}), "job x step 1 can act differently", "inputs.ev")
        self.assertEqual(queue("  a:\n    uses: ./.github/workflows/b.yml\n    with:\n      ev: fixed\n", {"b.yml": echo}), [])
        steps = "on: workflow_call\njobs:\n  x:\n    steps:\n      - if: github.event_name == 'push'\n        run: y\n"
        self.assertRefused(queue("  a:\n    uses: ./.github/workflows/b.yml\n", {"b.yml": steps}), "job x step 1")

    def test_local_composite_actions_are_read(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "act").mkdir()
            (root / "act/action.yml").write_text(
                "inputs:\n  mode:\n    default: full\nruns:\n  using: composite\n  steps:\n"
                "    - if: inputs.mode == 'full'\n      run: x\n      shell: bash\n")
            (root / "node").mkdir()
            (root / "node/action.yaml").write_text("runs:\n  using: node24\n  main: x.js\n")
            (root / "bad").mkdir()
            (root / "bad/action.yml").write_text("runs: [\n")
            use = "  a:\n    steps:\n      - uses: {uses}\n{with_}"
            self.assertEqual(queue(use.format(uses="./act", with_=""), root=root), [])
            self.assertEqual(queue(use.format(uses="./node", with_=""), root=root), [])
            self.assertRefused(queue(use.format(uses="./act", with_="        with:\n          mode: ${{ github.event_name == 'push' && 'full' || 'none' }}\n"), root=root),
                               "./act")
            for uses, words in (("./missing", "cannot find"), ("./bad", "not YAML"), ("./../act", "cannot find")):
                with self.subTest(uses=uses):
                    self.assertRefused(queue(use.format(uses=uses, with_=""), root=root), words)
            self.assertRefused(queue(use.format(uses="./act", with_="")), "cannot find")
            (root / "loop").mkdir()
            (root / "loop/action.yml").write_text("runs:\n  using: composite\n  steps:\n    - uses: ./loop\n")
            self.assertRefused(queue(use.format(uses="./loop", with_=""), root=root), "cycle")

    def test_a_step_that_reads_the_event_is_refused_unless_it_is_a_reviewed_reader(self):
        for label, block in (
            ("output from the event", ("  s:\n    outputs:\n      go: ${{ steps.x.outputs.go }}\n    steps:\n"
             "      - id: x\n        run: echo \"go=${{ github.event_name != 'merge_group' }}\" >> \"$GITHUB_OUTPUT\"\n"
             "  a:\n    needs: s\n    if: needs.s.outputs.go == 'true'\n")),
            ("early exit", "  a:\n    steps:\n      - run: '[ \"${{ github.event_name }}\" = merge_group ] && exit 0'\n"),
            ("shell variable", "  a:\n    steps:\n      - run: test \"$GITHUB_EVENT_NAME\" = merge_group && exit 0\n"),
            ("braced shell variable", "  a:\n    steps:\n      - run: echo ${GITHUB_REF}\n"),
            ("event payload", "  a:\n    steps:\n      - run: jq . \"$GITHUB_EVENT_PATH\"\n"),
            ("step env", "  a:\n    steps:\n      - env:\n          R: ${{ github.ref }}\n        run: x\n"),
            ("action input", "  a:\n    steps:\n      - uses: some/action@v1\n        with:\n          e: ${{ github.event.action }}\n"),
            ("remote workflow input", "  a:\n    uses: o/r/.github/workflows/x.yml@v1\n    with:\n      e: ${{ github.event_name }}\n"),
            ("whole context", "  a:\n    steps:\n      - run: echo '${{ toJSON(github) }}'\n"),
            ("job env", "  a:\n    env:\n      E: ${{ github.event_name }}\n    steps:\n      - run: x\n"),
            ("event-derived output", ("  s:\n    outputs:\n      ev: ${{ github.event_name }}\n"
             "  a:\n    needs: s\n    steps:\n      - run: test '${{ needs.s.outputs.ev }}' = push\n")),
            ("unreadable expression", "  a:\n    steps:\n      - run: echo ${{ ( }}\n"),
        ):
            with self.subTest(label=label):
                self.assertRefused(queue(block), "can act differently in the merge queue")
        self.assertRefused(CHECK.check_queue("ci.yml", "on: merge_group\nenv:\n  E: ${{ github.base_ref }}\njobs:\n  a: {}\n"),
                           "the workflow env")
        for label, block in (
            ("selection output", ("  s:\n    outputs:\n      m: ${{ steps.x.outputs.m }}\n"
             "  a:\n    needs: s\n    steps:\n      - run: echo '${{ needs.s.outputs.m }} ${{ toJSON(needs) }}'\n")),
            ("repository and token", ("  a:\n    steps:\n      - env:\n          T: ${{ github.token }}\n"
             "        run: echo ${{ github.repository }} ${{ github.sha }} $GITHUB_REFS_SEEN\n")),
        ):
            with self.subTest(label=label):
                self.assertEqual(queue(block), [])
        # The listed location with other text is stale until EVENT_READERS reviews that text.
        reviewed = "  changes:\n    steps:\n      - id: map\n        env:\n          EVENT: ${{ github.event_name }}\n        run: x\n"
        self.assertRefused(queue(reviewed), "has changed since EVENT_READERS reviewed it")
        step = CHECK.load(QUEUE_HEAD + reviewed)["jobs"]["changes"]["steps"][0]
        entry = {**CHECK.EVENT_READERS[("ci.yml", "changes", "map")], "digest": CHECK.step_digest(step)}
        with mock.patch.dict(CHECK.EVENT_READERS, {("ci.yml", "changes", "map"): entry}):
            self.assertEqual(queue(reviewed), [])

    def test_every_evaluated_key_is_scanned_for_event_reads(self):
        flip = "${{ github.event_name == 'merge_group' && 'docs' || '.' }}"
        for label, block in (
            ("E2 Windows reads variables without regard to case",
             "  a:\n    steps:\n      - shell: pwsh\n        run: if ($env:github_event_name -eq 'merge_group') { exit 0 }\n"),
            ("E3 step working-directory", f"  a:\n    steps:\n      - working-directory: {flip}\n        run: make test\n"),
            ("E4 job defaults", f"  a:\n    defaults:\n      run:\n        working-directory: {flip}\n    steps:\n      - run: x\n"),
            ("E5 job environment", f"  a:\n    environment: {flip}\n    steps:\n      - if: vars.FULL == 'true'\n        run: x\n"),
            ("E6 shell indirection", "  a:\n    steps:\n      - run: v=GITHUB_EVENT; v=${v}_NAME; [ \"${!v}\" = merge_group ] && exit 0\n"),
            ("runs-on", f"  a:\n    runs-on: {flip}\n"),
            ("container", f"  a:\n    container:\n      image: {flip}\n"),
            ("timeout", "  a:\n    timeout-minutes: ${{ github.event_name == 'merge_group' && 1 || 60 }}\n"),
            ("step shell", "  a:\n    steps:\n      - shell: ${{ github.event_name }}\n        run: x\n"),
            ("a key GitHub may add later", f"  a:\n    steps:\n      - future-key: {flip}\n        run: x\n"),
        ):
            with self.subTest(label=label):
                self.assertRefused(queue(block), "can act differently in the merge queue")
        self.assertRefused(CHECK.check_queue(
            "ci.yml", f"on: merge_group\ndefaults:\n  run:\n    working-directory: {flip}\njobs:\n  a: {{}}\n"),
            "the workflow env or defaults")
        for label, block in (
            ("concurrency", "  a:\n    concurrency:\n      group: ci-${{ github.ref }}\n      cancel-in-progress: true\n"),
            ("names", ("  a:\n    name: build ${{ github.event_name }}\n    steps:\n"
                       "      - name: step ${{ github.event_name }}\n        id: s\n        run: x\n")),
            ("a variable that only starts like one", "  a:\n    steps:\n      - run: echo $GITHUB_REFS_SEEN ${OTHER}\n"),
        ):
            with self.subTest(label=label):
                self.assertEqual(queue(block), [])

    def test_a_reviewed_reader_is_trusted_only_for_its_reviewed_text_and_outputs(self):
        real = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        step = next(s for s in CHECK.load(real)["jobs"]["changes"]["steps"] if s.get("id") == "map")
        self.assertEqual(CHECK.step_digest(step), CHECK.EVENT_READERS[("ci.yml", "changes", "map")]["digest"])
        # E9: the reviewed step edited to emit an event flag that a new job skips on.
        edited = real.replace(
            "      jobs: ${{ steps.map.outputs.jobs }}\n",
            "      jobs: ${{ steps.map.outputs.jobs }}\n      queue: ${{ steps.map.outputs.queue }}\n", 1).replace(
            "          python3 scripts/ci_select.py \"$EVENT\" \"$BASE\" HEAD | tee -a \"$GITHUB_OUTPUT\"\n",
            "          python3 scripts/ci_select.py \"$EVENT\" \"$BASE\" HEAD | tee -a \"$GITHUB_OUTPUT\"\n"
            "          echo \"queue=$([ \"$EVENT\" = merge_group ] && echo true || echo false)\" >> \"$GITHUB_OUTPUT\"\n", 1)
        edited = edited.replace("\n  lint:\n", "\n  slow:\n    needs: [changes]\n    if: needs.changes.outputs.queue != 'true'\n"
                                "    runs-on: ubuntu-24.04\n    steps:\n      - run: make slow\n\n  lint:\n", 1)
        self.assertIn("queue=$(", edited)
        self.assertIn("  slow:", edited)
        others = {p.name: p.read_bytes() for p in (ROOT / ".github/workflows").iterdir() if p.suffix in (".yml", ".yaml")}
        findings = CHECK._queue(CHECK.read_workflow("ci.yml", edited), {**others, "ci.yml": edited}, ROOT).findings
        self.assertEqual(len(findings), 3, findings)
        self.assertRefused(findings, "job changes step 2 reads github.event", "has changed since EVENT_READERS",
                           "job slow can be skipped in the merge queue", "needs.changes.outputs.queue",
                           "job ci-ok step 1", "can act differently in the merge queue: it reads needs")
        # Even with the step text unchanged, an output the review did not cover is event-dependent.
        block = ("  changes:\n    outputs:\n      q: ${{ steps.map.outputs.queue }}\n      m: ${{ steps.MAP.outputs.members }}\n"
                 "    steps:\n      - id: map\n        env:\n          EVENT: ${{ github.event_name }}\n        run: x\n"
                 "      - if: steps.map.outputs.queue != 'true'\n        run: y\n"
                 "      - run: echo '${{ toJSON(steps) }} ${{ steps.map.outcome }} ${{ steps.Map.outputs.rust }}'\n"
                 "  a:\n    needs: changes\n    if: needs.changes.outputs.q == 'x'\n"
                 "  b:\n    needs: changes\n    if: needs.changes.outputs.m == 'x'\n")
        step = CHECK.load(QUEUE_HEAD + block)["jobs"]["changes"]["steps"][0]
        entry = {**CHECK.EVENT_READERS[("ci.yml", "changes", "map")], "digest": CHECK.step_digest(step)}
        with mock.patch.dict(CHECK.EVENT_READERS, {("ci.yml", "changes", "map"): entry}):
            findings = queue(block)
        self.assertEqual(len(findings), 3, findings)
        self.assertRefused(findings, "job changes step 2 can be skipped", "steps.map.outputs.queue",
                           "job changes step 3 can act differently in the merge queue: it reads steps",
                           "job a can be skipped", "needs.changes.outputs.q")
        self.assertNotIn("job b", " ".join(findings))
        # Upper-case ids in EVENT_READERS and in the workflow match each other, as GitHub's ids do.
        upper = block.replace("id: map", "id: MAP")
        step = CHECK.load(QUEUE_HEAD + upper)["jobs"]["changes"]["steps"][0]
        entry = {**entry, "digest": CHECK.step_digest(step)}
        with mock.patch.dict(CHECK.EVENT_READERS, {("ci.yml", "CHANGES", "Map"): entry}, clear=True):
            findings = queue(upper)
        self.assertEqual(len(findings), 3, findings)
        self.assertNotIn("has changed since", " ".join(findings))

    def test_the_reviewed_readers_are_exactly_the_ones_in_the_repository(self):
        findings, readers = CHECK.scan_dir(ROOT / ".github/workflows")
        self.assertEqual(findings, [])
        self.assertEqual(readers, set(CHECK.EVENT_READERS))

    def test_inputs_that_cannot_crash_the_check(self):
        for condition in ("${{ 0x" + "f" * 300 + " }}", "${{ '0x" + "f" * 300 + "' != 1 }}"):
            with self.subTest(condition=condition):
                self.assertEqual(job_if(condition), [])
        for condition in ("${{ " + " && ".join(["true"] * 2000) + " }}", "${{ github" + ".a" * 2000 + " }}"):
            with self.subTest(size=len(condition)):
                self.assertRefused(job_if(condition), "nests deeper")
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d, ".github/workflows")
            wf.mkdir(parents=True)
            (wf / "bin.yml").write_bytes(b"on: merge_group\njobs:\n  a:\n    if: '\xff'\n")
            (wf / "ci.yml").write_text(QUEUE_HEAD + "  a:\n    uses: ./.github/workflows/bin.yml\n")
            Path(d, "act").mkdir()
            Path(d, "act/action.yml").write_bytes(b"runs: \xfe\n")
            (wf / "uses-action.yml").write_text(QUEUE_HEAD + "  a:\n    steps:\n      - uses: ./act\n")
            findings = CHECK.check_dir(wf)
            self.assertRefused(findings, "bin.yml: is not UTF-8", "calls bin.yml, which is not UTF-8",
                               "./act, which is not UTF-8")

    def test_directory_check_reads_yml_and_yaml_files_and_reports_unreadable_ones(self):
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d, ".github/workflows")
            wf.mkdir(parents=True)
            (wf / "ci.yaml").write_text(QUEUE_HEAD + "  pins:\n    if: github.event_name == 'push'\n")
            (wf / "broken.yml").write_text("on: [\n")
            (wf / "notes.txt").write_text("not a workflow")
            findings = CHECK.check_dir(wf)
            self.assertRefused(findings, "ci.yaml: job pins", "broken.yml:")
            self.assertEqual(len(findings), 2)
            self.assertEqual(CHECK.main(["x", str(wf)]), 1)
            (wf / "ci.yaml").write_text(QUEUE_HEAD + "  pins:\n    if: github.event_name != 'schedule'\n")
            (wf / "broken.yml").unlink()
            self.assertEqual(CHECK.main(["x", str(wf)]), 0)


PUSH_OR = "${{{{ github.event_name == 'push' || {} }}}}"  # skipped in the queue exactly when the operand is false


class TheQueueProofHasNoSlack(unittest.TestCase):
    """One case for each place where a wrong answer would pass an event-tied skip (the mutation survivors)."""

    def assertRefused(self, findings, *words):
        self.assertTrue(findings, "accepted")
        for w in words:
            self.assertIn(w, " ".join(findings))

    def test_only_needed_results_and_constant_outputs_are_event_independent(self):
        source = ("  s:\n    outputs:\n      const: ${{ steps.x.outputs.v }}\n      ev: ${{ github.event_name }}\n"
                  "      typed: 1.10\n      listed: [a]\n      bad: ${{ ( }}\n      loop: ${{ needs.s.outputs.loop }}\n")
        for condition, ok in (
            ("needs.s.result == 'success'", True),
            ("needs.s.outputs.const == 'x'", True),
            ("needs.s.outputs.typed == 'x'", True),       # a typed constant
            ("needs.s.outputs['CONST'] == 'x'", True),    # keys match without regard to case
            ("needs.s.outputs.undeclared == 'x'", True),  # null on every event
            ("needs.s.outputs.ev == 'push'", False),
            ("needs.s.outputs.listed == 'x'", False),     # a value this check cannot read
            ("needs.s.outputs.bad == 'x'", False),
            ("needs.s.outputs.loop == 'x'", False),
            ("needs.s.outputs == 'x'", False),            # every output, one of which reads the event
            ("needs.s.foo == 'x'", False),
            ("needs.other.result == 'success'", False),   # not a need of this job
            ("needs.s == 'x'", False),
            ("toJSON(needs) == 'x'", False),
        ):
            with self.subTest(condition=condition):
                findings = queue(source + f"  a:\n    needs: s\n    if: ${{{{ {condition} }}}}\n")
                (self.assertEqual if ok else self.assertRefused)(findings, *([[]] if ok else ["job a"]))

    def test_a_called_workflow_need_is_independent_only_when_it_declares_no_outputs(self):
        call = "  s:\n    uses: ./.github/workflows/b.yml\n  a:\n    needs: s\n    if: needs.s.outputs.x == 'y'\n"
        quiet = "on: workflow_call\njobs:\n  j:\n    runs-on: x\n"
        loud = "on:\n  workflow_call:\n    outputs:\n      x:\n        value: ${{ jobs.j.outputs.x }}\njobs:\n  j:\n    runs-on: x\n"
        self.assertEqual(queue(call, {"b.yml": quiet}), [])
        self.assertRefused(queue(call, {"b.yml": loud}), "job a")

    def test_inputs_are_independent_only_where_a_caller_binds_them_to_constants(self):
        self.assertRefused(queue("  a:\n    if: inputs.x\n"), "job a")
        callee = ("on:\n  workflow_call:\n    inputs:\n      x:\n        type: string\n"
                  "jobs:\n  j:\n    if: ${{ inputs.x == 'run' }}\n")
        self.assertEqual(queue("  a:\n    uses: ./.github/workflows/b.yml\n    with:\n      x: skip\n", {"b.yml": callee}), [])
        self.assertRefused(queue("  a:\n    uses: ./.github/workflows/b.yml\n    with:\n      x: ${{ github.ref_name }}\n",
                                 {"b.yml": callee}), "inputs.x")

    def test_the_queue_context_holds_what_is_known_in_the_queue(self):
        for condition in ("${{ github.event.merge_group && github.ref && github.ref_name }}",
                          "${{ !inputs.x && github.event_name == 'merge_group' }}",
                          "${{ !needs.nope && github.event_name == 'merge_group' }}",
                          "${{ github.ref_type == 'branch' && github.event.action == 'checks_requested' }}"):
            with self.subTest(condition=condition):
                self.assertEqual(job_if(condition), [])
        source = "  s:\n    outputs:\n      v: ${{ steps.x.outputs.v }}\n"
        self.assertRefused(queue(source + f"  a:\n    needs: s\n    if: {PUSH_OR.format('!needs.s.outputs.undeclared')}\n"),
                           "job a")

    def test_an_output_value_is_read_only_when_its_text_is_exact(self):
        for value, compare, ok in (
            ("plain", "plain", True), ("${{ 'x' }}", "x", True), ("${{ github.event_name }}", "merge_group", True),
            ("x-${{ vars.a }}", "x-", False), ("${{ ( }}", "", False), ("${{ fromJSON('1') }}", "1", False),
        ):
            with self.subTest(value=value):
                block = (f"  p:\n    outputs:\n      v: {value}\n  q:\n    needs: p\n"
                         f"    if: {PUSH_OR.format(f'needs.p.outputs.v == {compare!r}')}\n")
                (self.assertEqual if ok else self.assertRefused)(queue(block), *([[]] if ok else ["job q"]))

    def test_bound_inputs_take_github_defaults_and_values(self):
        callee = ("on:\n  workflow_call:\n    inputs:\n      name:\n        type: string\n      flag:\n        type: boolean\n"
                  "      count:\n        type: number\njobs:\n  j:\n    if: {}\n")
        call = "  a:\n    uses: ./.github/workflows/b.yml\n{}"
        for given, operand, ok in (
            ("", "inputs.name == ''", True), ("", "!inputs.flag", True), ("", "inputs.count == ''", False),
            ("    with:\n      name: plain\n", "inputs.name == 'plain'", True),
            ("    with:\n      name: ${{ 'w' }}\n", "inputs.name == 'w'", True),
            ("    with:\n      name: ${{ github.event_name }}\n", "inputs.name == 'merge_group'", True),
            ("    with:\n      name: x-${{ vars.a }}\n", "inputs.name == 'x-'", False),
            ("    with:\n      NAME: plain\n", "inputs.name == 'plain'", True),
            ("    with:\n      flag: ${{ vars.a == 'x' }}\n", "inputs.flag", False),
        ):
            with self.subTest(given=given, operand=operand):
                findings = queue(call.format(given), {"b.yml": callee.format(PUSH_OR.format(operand))})
                (self.assertEqual if ok else self.assertRefused)(findings, *([[]] if ok else ["job j"]))

    def test_call_depth_has_a_limit(self):
        def chain(n: int) -> dict:
            files = {f"w{i}.yml": f"on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/w{i + 1}.yml\n"
                     for i in range(1, n)}
            files[f"w{n}.yml"] = "on: workflow_call\njobs:\n  j:\n    runs-on: x\n"
            return files
        top = "  a:\n    uses: ./.github/workflows/w1.yml\n"
        self.assertEqual(queue(top, chain(CHECK.MAX_CALL_DEPTH)), [])
        self.assertRefused(queue(top, chain(CHECK.MAX_CALL_DEPTH + 1)), "deeper than")

    def test_the_plain_pull_request_proof_follows_needs_and_inputs(self):
        gate = f"${{{{ {GATE} }}}}"
        base = f"on: pull_request\njobs:\n  g:\n    if: {gate}\n"
        self.assertEqual(pr_findings(base + f"  a:\n    if: ${{{{ !inputs.force && ({GATE}) }}}}\n"), [])
        self.assertIn("job b", " ".join(pr_findings(base + "  a:\n    if: ${{ ( }}\n  b:\n    needs: a\n")))
        self.assertIn("job r", " ".join(pr_findings(base + "  r:\n    if: always()\n")))
        self.assertEqual(pr_findings(base + "  c:\n    needs: g\n"), [])
        self.assertIn("job c", " ".join(pr_findings(base + "  c:\n    needs: g\n    if: always()\n")))

    def test_main_reads_the_default_directory_or_the_one_given(self):
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d, ".github/workflows")
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(QUEUE_HEAD + "  a:\n    if: github.event_name == 'push'\n")
            with mock.patch.object(CHECK, "check_dir", wraps=CHECK.check_dir) as seen:
                old = Path.cwd()
                try:
                    os.chdir(d)
                    self.assertEqual(CHECK.main(["x"]), 1)
                finally:
                    os.chdir(old)
                self.assertEqual(seen.call_args.args[0], Path(".github/workflows"))
            (wf / "ci.yml").write_text(QUEUE_HEAD + "  a:\n    if: github.event_name != 'schedule'\n")
            self.assertEqual(CHECK.main(["x", str(wf)]), 0)


def independence(block: str, path: tuple, job: str = "a", inputs: dict | None = None, files: dict | None = None,
                 name: str = "ci.yml") -> bool:
    """What the queue proof answers for one reference: does `path` (lower case, as references() returns it)
    have the same value on every event, read from `job` of the workflow `block`."""
    wf = CHECK.read_workflow(name, QUEUE_HEAD + block)
    scope = CHECK.Scope(wf, name, inputs_independent=inputs)
    return CHECK._Queue(dict(files or {}), None).independent(path, scope, job)


class EventIndependenceIsAnswered(unittest.TestCase):
    """_Queue.independent decides which references a conjunct may read without being evaluated, so each answer is
    pinned here as a boolean, a branch at a time (a wrong answer on any of them passes an event-tied skip)."""

    TWO = ("  s:\n    outputs:\n      v: x\n      w: y\n  t:\n    outputs:\n      e: ${{ github.event_name }}\n"
           "  a:\n    needs: [s, t]\n")

    def check(self, expected, *args, **kwargs):
        with self.subTest(args=args[:2]):
            self.assertIs(independence(*args, **kwargs), expected)

    def test_status_functions_and_hashfiles_do_not_change_with_the_event(self):
        for call, ok in (("success", True), ("always", True), ("failure", True), ("cancelled", True),
                         ("hashfiles", True), ("contains", False), ("fromjson", False), ("hash", False)):
            self.check(ok, "  a:\n    runs-on: x\n", ("()", call))

    def test_a_reviewed_event_reader_is_independent_only_through_its_outcome_and_reviewed_outputs(self):
        job = "  changes:\n    runs-on: x\n"
        reader = ("steps", "map")
        for path, ok in ((reader + ("outcome",), True), (reader + ("conclusion",), True),
                         (reader + ("outputs", "rust"), True), (reader + ("outputs", "jobs"), True),
                         (reader + ("outputs", "other"), False), (reader + ("outputs",), False),
                         (reader + ("result",), False), (reader, False),
                         # a step that is not the reviewed reader is event-independent; a bare steps is not,
                         # because it holds the reader
                         (("steps", "build"), True), (("steps", "build", "outputs", "v"), True),
                         (("steps",), False)):
            self.check(ok, job, path, job="changes")
        for path in (("steps", "map"), ("steps", "map", "outputs", "rust"), ("steps", "build"), ("steps",)):
            self.check(True, "  other:\n    runs-on: x\n", path, job="other")
        # the reader is reviewed for one workflow and one job: another job of it, and the same job id in another
        # workflow, hold no reader
        self.check(True, job + "  a:\n    runs-on: x\n", ("steps",), job="a")
        self.check(True, job, ("steps",), job="changes", name="other.yml")
        self.check(True, job, ("steps", "map"), job="changes", name="other.yml")

    def test_the_other_roots(self):
        block = "  a:\n    runs-on: x\n"
        for root in ("matrix", "strategy", "job", "runner", "steps", "vars"):
            self.check(True, block, (root, "x"))
        for path in (("github", "event_name"), ("github", "event", "action"), ("env", "x"), ("secrets", "x"),
                     ("inputs",), ("inputs", "x"), ("nope", "x")):
            self.check(False, block, path)
        self.check(True, block, ("inputs", "x"), inputs={"x": True})
        self.check(False, block, ("inputs", "x"), inputs={"x": False})
        self.check(False, block, ("inputs", "y"), inputs={"x": True})
        self.check(False, block, ("inputs",), inputs={"x": True})

    def test_needs_reads_only_the_jobs_it_names(self):
        for path, ok in ((("needs", "s", "result"), True), (("needs", "t", "result"), True),
                         (("needs", "s", "outputs", "v"), True), (("needs", "s", "outputs", "w"), True),
                         (("needs", "s", "outputs"), True), (("needs", "s"), True),
                         (("needs", "t", "outputs", "e"), False), (("needs", "t", "outputs"), False),
                         (("needs", "t"), False), (("needs",), False),
                         (("needs", "s", "foo"), False), (("needs", "t", "foo"), False),
                         (("needs", "s", "outputs", "undeclared"), True),
                         (("needs", "zzz"), False), (("needs", "zzz", "result"), False)):
            self.check(ok, self.TWO, path)
        # a need that is not a job of the workflow cannot be read at all
        ghost = "  a:\n    needs: [ghost]\n"
        for path in (("needs", "ghost", "result"), ("needs", "ghost", "outputs", "v"), ("needs",)):
            self.check(False, ghost, path)

    def test_a_called_workflow_is_read_only_through_its_declared_outputs(self):
        call = "  s:\n    uses: ./.github/workflows/b.yml\n  a:\n    needs: s\n"
        quiet = "on: workflow_call\njobs:\n  j:\n    runs-on: x\n"
        loud = ("on:\n  workflow_call:\n    outputs:\n      x:\n        value: ${{ jobs.j.outputs.x }}\n"
                "jobs:\n  j:\n    runs-on: x\n")
        path = ("needs", "s", "outputs", "x")
        self.check(True, call, path, files={"b.yml": quiet})
        self.check(False, call, path, files={"b.yml": loud})
        self.check(False, call, path, files={})
        self.check(False, call, path, files={"b.yml": "jobs:\n  j:\n    runs-on: x\n"})  # no on: key, so unreadable
        self.check(True, call, ("needs", "s", "result"), files={"b.yml": loud})

    def test_an_output_is_independent_when_every_read_in_it_is(self):
        head = "  a:\n    needs: s\n"
        for outputs, ok in (
            ("v: const", True), ("v: 1.10", True), ("v: ${{ 'x' }}", True), ("v: ${{ vars.A }}", True),
            ("v: ${{ steps.x.outputs.v }}", True), ("v: ${{ success() }}", True),
            ("v: ${{ github.event_name }}", False), ("v: pre-${{ github.ref }}", False),
            ("v: ${{ ( }}", False), ("v: [a]", False),
            ("v: ${{ needs.s.outputs.v }}", False),   # an output that reads itself
        ):
            self.check(ok, f"  s:\n    outputs:\n      {outputs}\n" + head, ("needs", "s", "outputs", "v"))
        # one output that reads the event does not spoil another that is named
        self.check(True, "  s:\n    outputs:\n      v: ${{ vars.A }}\n      w: ${{ github.sha }}\n" + head,
                   ("needs", "s", "outputs", "v"))
        self.check(False, "  s:\n    outputs:\n      v: ${{ vars.A }}\n      w: ${{ github.sha }}\n" + head,
                   ("needs", "s", "outputs"))
        # a cycle of two outputs
        self.check(False, "  s:\n    outputs:\n      v: ${{ needs.s.outputs.w }}\n      w: ${{ needs.s.outputs.v }}\n"
                   + head, ("needs", "s", "outputs", "v"))
        # outputs that are not a mapping
        for outputs in ("[a]", "text"):
            self.check(False, f"  s:\n    outputs: {outputs}\n" + head, ("needs", "s", "outputs", "v"))
        # the same, read through a second job
        chain = ("  s:\n    outputs:\n      v: ${{ vars.A }}\n  m:\n    needs: s\n    outputs:\n"
                 "      v: ${{ needs.s.outputs.v }}\n  a:\n    needs: m\n")
        self.check(True, chain, ("needs", "m", "outputs", "v"))
        self.check(False, chain.replace("vars.A", "github.ref"), ("needs", "m", "outputs", "v"))


if __name__ == "__main__":
    unittest.main()

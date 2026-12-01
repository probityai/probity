#!/usr/bin/env python3
"""Check that CI runs once per batch: nothing on a plain pull request, everything in the merge queue.

CI runs once per batch: on a merge-train/* pull request, in the merge queue, on main, on a
schedule or by hand. This check reads every workflow with a YAML parser and evaluates each
condition with workflow_expr.py, which decides a proven subset of GitHub's expression language
over contexts that hold what is known about one event and an unknown value for the rest. Plain
YAML scalars are typed as GitHub's reader types them (the YAML 1.2 core schema), and an if: is read
as GitHub's template reader reads it.

A plain pull request must start no job. For each pull request event a workflow triggers on
(pull_request, pull_request_target, pull_request_review, pull_request_review_comment), with
head_ref known only not to start with merge-train/, every job's condition must evaluate to
false, either by itself or through the implicit success() GitHub adds to a condition that
calls no status function, once a job it needs is shown to be skipped. A job whose condition
cannot be shown false is refused. Skipped jobs count as passed for a required check, so the
required aggregator stays satisfied on a plain pull request.

The merge queue run is the one proof of a batch, so in a workflow the queue triggers, no job
may be skipped there for a reason tied to the event. A job that runs on a push and not in the
queue first fails on main, after the change it should have held has landed. The queue context
is event_name merge_group, ref refs/heads/gh-readonly-queue/..., empty head_ref and base_ref,
a null event.pull_request and an empty inputs context; every other value is unknown. A job's
if: is read as its chain of && operands, and each operand must either:

- read only values that do not change with the event (needs.<job>.result, an output of a
  needed job computed only from such values, steps, matrix, strategy, job, runner, vars,
  hashFiles, constants and the status functions); such an operand has the same value on every event, so
  it is not evaluated, and a skip it causes is not tied to the event; or
- evaluate to true in that context.

Anything else is refused with its reason: an operand that reads github, env or another value
this check cannot pin and is not provably true, one it cannot parse. The same holds for the if:
of every step, for every continue-on-error (which must not be able to turn true in the queue,
because a job that may fail green is a skipped check), for the strategy that decides which
matrix jobs start, and for each job of a workflow called with uses: ./.github/workflows/...,
whose inputs are bound from the caller's with:. A workflow called from another repository is
refused, because this check cannot read it.

A job's and a step's own text is read too: every key except the few JOB_KEYS_NOT_SCANNED and
STEP_KEYS_NOT_SCANNED list with their reasons, and the workflow env and defaults. A value that
reads the event (github.event_name, github.ref and the other fields that tell one event from
another, the GITHUB_EVENT_NAME, GITHUB_REF and similar shell variables in any case, shell
indirection, or a needed output, input or step output computed from them) can make the step act
differently in the queue, so it is a finding unless EVENT_READERS lists it. An entry holds the
digest of the whole step it reviewed and the outputs it reviewed: an edit makes it stale, and any
other output read from it is event-dependent. The one listed reader hands the event to
scripts/ci_select.py, whose property tests hold that the merge queue selects at least what a
push or a pull request selects. What stays outside the check is a program that finds the event
without naming it in the workflow text (a script reading GITHUB_EVENT_PATH itself, or
actions/github-script reading context.eventName).

A file that is not a workflow this check can read (YAML it rejects, a duplicate key, a merge
key, a tag, no on:, no jobs) is a finding too, never a pass.

Usage: uv run --frozen --only-group dev python scripts/check_ci_batch_only.py [WORKFLOW_DIR]
(default .github/workflows). Exit 0 clean, 1 with findings printed one per line.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_expr as wx

PULL_REQUEST_EVENTS = frozenset({
    "pull_request", "pull_request_target", "pull_request_review", "pull_request_review_comment",
})
QUEUE_EVENT = "merge_group"
TRAIN_PREFIX = "merge-train/"
MAX_CALL_DEPTH = 10
# Workflows that must run on every pull request, with the reason.
EXEMPT = {
    "dco.yml": "posts the required dco/sign-off commit status, which a skipped job never posts",
}
# Contexts whose values do not change with the event that started the run.
EVENT_INDEPENDENT = frozenset({"matrix", "strategy", "job", "runner", "steps", "vars"})
# The github context fields that tell one event from another, and the variables a step's shell reads them from.
EVENT_FIELDS = frozenset({"event_name", "event", "event_path", "ref", "ref_name", "ref_type", "ref_protected",
                          "base_ref", "head_ref", "workflow_ref"})
# Matched without regard to case, because Windows reads environment variables without regard to case.
_EVENT_VARIABLE = re.compile(
    r"GITHUB_(?:EVENT_NAME|EVENT_PATH|REF|REF_NAME|REF_TYPE|REF_PROTECTED|BASE_REF|HEAD_REF|WORKFLOW_REF)(?![A-Za-z0-9_])",
    re.IGNORECASE)
# Shell indirection (${!name}) reads a variable whose name the text does not hold.
_INDIRECT = re.compile(r"\$\{!")
# The keys of a job and of a step that the event-read scan skips, each with its reason. Every other key,
# including one GitHub adds later, is scanned for event reads.
JOB_KEYS_NOT_SCANNED = {
    "if": "read as a condition",
    "continue-on-error": "read by its own rule",
    "strategy": "read by its own rule",
    "needs": "job ids, not expressions",
    "outputs": "read where a condition or a step reads them",
    "name": "a display name",
    "steps": "each step is read on its own",
    "concurrency": "a cancelled queue run fails ci-ok, so cancellation cannot turn a batch green",
}
STEP_KEYS_NOT_SCANNED = {
    "if": "read as a condition",
    "continue-on-error": "read by its own rule",
    "name": "a display name",
    "id": "a step id, not an expression",
}
# Steps (workflow, job, step id) of a workflow the queue triggers that hand the event to a program,
# each with the reason the merge queue still does everything a push or a pull request would. A step
# that reads the event and is not listed here is a finding, and an entry no step matches fails the tests.
# An entry holds the sha256 of the whole step it reviewed (step_digest) and the outputs it reviewed: an edit
# to the step makes the entry stale, which is a finding, and any other output read from it is event-dependent.
# Job and step ids are compared in lower case on both sides.
EVENT_READERS = {
    ("ci.yml", "changes", "map"): {
        "digest": "sha256:43099f1dcfcc8a9e96cf9d3a7af514a909cf8fad47a0b3e7310785c0555fe6fb",
        "outputs": frozenset({"members", "rust", "runner", "plugins", "jobs"}),
        "reason": "passes the event to scripts/ci_select.py, whose property tests in tests/test_ci_select.py hold "
                  "that the merge queue selects every job a push or a pull request selects, that the other "
                  "outputs are the same on every event, and that it writes exactly these outputs",
    },
}


def _reader(workflow: str, job_id: str, step_id: str) -> dict | None:
    return next((e for (w, j, s), e in EVENT_READERS.items()
                 if w == workflow and j.lower() == job_id.lower() and s.lower() == step_id.lower()), None)


def step_digest(step: dict) -> str:
    """The sha256 of a step's whole mapping, every key and typed scalar included."""
    def plain(v: Any) -> Any:
        if isinstance(v, YamlValue):
            return {"yaml": v.kind, "source": v.source}
        if isinstance(v, dict):
            return {k: plain(x) for k, x in v.items()}
        if isinstance(v, list):
            return [plain(x) for x in v]
        return v
    text = json.dumps(plain(step), sort_keys=True, ensure_ascii=True)
    return "sha256:" + hashlib.sha256(text.encode("ascii")).hexdigest()
_PLAIN_TAGS = {
    yaml.ScalarNode: "tag:yaml.org,2002:str",
    yaml.SequenceNode: "tag:yaml.org,2002:seq",
    yaml.MappingNode: "tag:yaml.org,2002:map",
}


class WorkflowError(ValueError):
    """A file this check cannot read as a workflow."""


# --- reading ------------------------------------------------------------------------------------


class YamlValue:
    """A plain scalar GitHub's reader types as null, a boolean or a number, not as text (YamlObjectReader:
    MatchNull, MatchBoolean, MatchInteger and MatchFloat, the YAML 1.2 core schema). `source` is its text."""

    def __init__(self, kind: str, source: str):
        self.kind, self.source = kind, source

    @property
    def text(self) -> str | wx.Unknown:
        """The text GitHub converts it to where text is wanted (LiteralToken.ToString), where that is exact:
        a boolean prints as true or false; a null prints empty; a number prints by G15, which is not ported."""
        if self.kind == "bool":
            return "true" if self.source in ("true", "True", "TRUE") else "false"
        if self.kind == "null":
            return ""
        return wx.Unknown(f"the YAML number {self.source}")

    def __repr__(self) -> str:
        return f"YamlValue({self.kind}, {self.source!r})"


PLAIN_TAG = "tag:probityai.local,2026:plain"
_YAML_NULL = frozenset({"", "null", "Null", "NULL", "~"})
_YAML_BOOL = frozenset({"true", "True", "TRUE", "false", "False", "FALSE"})
_YAML_INT = re.compile(r"[0-9]+|[-+][0-9]+|0x[0-9a-fA-F]+|0o[0-7]+")
_YAML_FLOAT = re.compile(r"[-+]?(?:\.inf|\.Inf|\.INF)|\.nan|\.NaN|\.NAN"
                         r"|[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?")


def _typed_scalar(source: str) -> str | YamlValue:
    # GitHub's order: null, then boolean, then integer, then float (YamlObjectReader.cs lines 311 to 554).
    if source in _YAML_NULL:
        return YamlValue("null", source)
    if source in _YAML_BOOL:
        return YamlValue("bool", source)
    if _YAML_INT.fullmatch(source) or _YAML_FLOAT.fullmatch(source):
        return YamlValue("number", source)
    return source


class _Loader(yaml.BaseLoader):
    """YAML read as GitHub reads it: keys as their text, quoted, block and !!str scalars as text, and plain
    scalars typed by the YAML 1.2 core schema."""

    def resolve(self, kind, value, implicit):
        # PyYAML resolves only untagged scalars, so a plain one gets its own tag here while `!!str 007` keeps
        # the str tag and stays text, as YamlObjectReader.AllowLiteral reads it.
        if kind is yaml.ScalarNode and implicit[0]:
            return PLAIN_TAG
        return super().resolve(kind, value, implicit)

    def construct_scalar(self, node):
        return _typed_scalar(node.value) if node.tag == PLAIN_TAG else node.value

    def construct_mapping(self, node, deep=False):
        # Keys stay their source text, so `on`, `true:` and `1:` keys read as text; _vet has refused merge keys.
        return {k.value: self.construct_object(v, deep=deep) for k, v in node.value}


def _vet(root: yaml.Node) -> None:
    seen: set[int] = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if node.tag != _PLAIN_TAGS[type(node)] and not (isinstance(node, yaml.ScalarNode) and node.tag == PLAIN_TAG):
            raise WorkflowError(f"line {node.start_mark.line + 1} carries the YAML tag {node.tag}")
        if isinstance(node, yaml.MappingNode):
            keys: set[str] = set()
            for key, value in node.value:
                if not isinstance(key, yaml.ScalarNode):
                    raise WorkflowError(f"line {key.start_mark.line + 1} has a key that is not text")
                if key.value == "<<" and key.style is None:
                    raise WorkflowError(f"line {key.start_mark.line + 1} uses a YAML merge key")
                if key.value in keys:
                    raise WorkflowError(f"line {key.start_mark.line + 1} repeats the key {key.value!r}")
                keys.add(key.value)
                stack += [key, value]
        elif isinstance(node, yaml.SequenceNode):
            stack += node.value


def load(text: str) -> dict:
    loader = _Loader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            raise WorkflowError("is empty")
        _vet(node)
        doc = loader.construct_document(node)
    except yaml.YAMLError as e:
        raise WorkflowError(f"is not YAML this check reads: {str(e).splitlines()[0]}") from None
    except RecursionError:
        raise WorkflowError("nests too deeply to read") from None
    finally:
        loader.dispose()
    if not isinstance(doc, dict):
        raise WorkflowError("is not a mapping")
    return doc


class Workflow:
    def __init__(self, name: str, on: dict[str, Any], jobs: dict[str, dict], env: Any = None, defaults: Any = None):
        self.name, self.on, self.jobs, self.env, self.defaults = name, on, jobs, env, defaults


def read_workflow(name: str, text: str) -> Workflow:
    doc = load(text)
    if "on" not in doc:
        raise WorkflowError("has no on: key")
    on = doc["on"]
    if isinstance(on, str):
        on = {on: ""}
    elif isinstance(on, list) and all(isinstance(e, str) for e in on):
        on = {e: "" for e in on}
    elif not isinstance(on, dict):
        raise WorkflowError("has an on: this check cannot read")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        raise WorkflowError("has no jobs")
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            raise WorkflowError(f"job {job_id} is not a mapping")
        _needs(job, job_id)
    return Workflow(name, {k.lower(): v for k, v in on.items()}, jobs, doc.get("env"), doc.get("defaults"))


def _needs(job: dict, job_id: str = "") -> list[str]:
    needs = job.get("needs", [])
    if isinstance(needs, str):
        return [needs]
    if isinstance(needs, list) and all(isinstance(n, str) for n in needs):
        return needs
    raise WorkflowError(f"job {job_id} has a needs: that is not a job id or a list of them")


def _strings(value: Any) -> list[str]:
    out, stack, seen = [], [value], set()
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, (dict, list)) and id(v) not in seen:
            seen.add(id(v))
            stack += list(v.items()) if isinstance(v, dict) else v
        elif isinstance(v, tuple):
            stack += v
    return out


# --- the plain pull request ---------------------------------------------------------------------


def _plain_pull_request(event: str, status: dict) -> wx.Context:
    github = wx.Obj({
        "event_name": event,
        "head_ref": wx.Unknown("github.head_ref", None, not_prefix=TRAIN_PREFIX),
    }, name="github")
    return wx.Context({"github": github, "inputs": wx.Obj(closed=True, name="inputs")}, status)


def check_pull_request(name: str, text: str) -> list[str]:
    """Findings for one workflow: each job a plain pull request could start."""
    try:
        return _pull_request_findings(read_workflow(name, text))
    except WorkflowError as e:
        return [f"{name}: {e}"]


def _pull_request_findings(wf: Workflow) -> list[str]:
    events = sorted(e for e in wf.on if e in PULL_REQUEST_EVENTS)
    if not events or wf.name in EXEMPT:
        return []
    findings: list[str] = []
    for event in events:
        proof = _PlainPullRequest(wf, event)
        for job_id in wf.jobs:
            if not proof.skipped(job_id, frozenset()):
                why = proof.reasons.get(job_id, "its if: is not provably false there, and no job it needs is")
                findings.append(f"{wf.name}: job {job_id} can run on a plain {event}: {why}")
    return findings


class _PlainPullRequest:
    """Which jobs of one workflow a plain pull request event is shown to skip."""

    def __init__(self, wf: Workflow, event: str):
        self.wf, self.event = wf, event
        self.known: dict[str, bool] = {}
        self.reasons: dict[str, str] = {}

    def skipped(self, job_id: str, stack: frozenset[str]) -> bool:
        if job_id in self.known:
            return self.known[job_id]
        if job_id in stack or job_id not in self.wf.jobs:
            return False
        job = self.wf.jobs[job_id]
        try:
            node = _condition(job)
        except wx.ExprError as e:
            self.reasons[job_id] = str(e)
            self.known[job_id] = False
            return False
        need_skipped = any(self.skipped(n, stack | {job_id}) for n in _needs(job))
        # A skipped need fails success(); failure() and cancelled() can still turn true.
        status = {"always": True, "success": False} if need_skipped else {"always": True}
        if not wx.calls_status_function(node):
            node = ("and", ("call", "success", ()), node)
        ok = wx.truth(wx.evaluate(node, _plain_pull_request(self.event, status))) is False
        self.known[job_id] = ok
        return ok


def _condition(holder: dict) -> tuple:
    if "if" not in holder:
        return ("lit", True)
    raw = holder["if"]
    if isinstance(raw, YamlValue):
        # TemplateReader.Validate turns a typed scalar into its text, which ConvertToIfCondition reads:
        # null is empty, so success(); a boolean is true or false; a number is a number literal.
        if raw.kind == "null":
            return ("call", "success", ())
        return ("lit", raw.text == "true") if raw.kind == "bool" else ("num", raw.source)
    if not isinstance(raw, str):
        raise wx.ExprError("its if: is not an expression")
    return wx.parse_if(raw)


# --- the merge queue ----------------------------------------------------------------------------


class Scope:
    """One workflow as the queue runs it: its inputs, and which of them do not change with the event."""

    def __init__(self, wf: Workflow, label: str, inputs: dict[str, Any] | None = None,
                 inputs_independent: dict[str, bool] | None = None):
        self.wf, self.label = wf, label
        self.inputs = inputs or {}
        self.inputs_independent = inputs_independent or {}


def _queue_github() -> wx.Obj:
    event = wx.Obj({
        "action": "checks_requested",
        "pull_request": None,
        "merge_group": wx.Unknown("github.event.merge_group", True),
    }, name="github.event")
    return wx.Obj({
        "event_name": QUEUE_EVENT,
        "event": event,
        "ref": wx.Unknown("github.ref", True, prefix="refs/heads/gh-readonly-queue/"),
        "ref_name": wx.Unknown("github.ref_name", True, prefix="gh-readonly-queue/"),
        "ref_type": "branch",
        "head_ref": "",
        "base_ref": "",
    }, name="github")


class _Queue:
    def __init__(self, files: dict[str, str | None], root: Path | None):
        self.files = files
        self.root = root
        self.findings: list[str] = []
        self.readers: set[tuple] = set()

    # values -------------------------------------------------------------------------------

    def context(self, scope: Scope, job_id: str) -> wx.Context:
        needs = {}
        for n in _needs(scope.wf.jobs[job_id]):
            if n in scope.wf.jobs:
                needs[n] = wx.Obj({"outputs": self._outputs(scope, n)}, name=f"needs.{n}")
        return wx.Context({
            "github": _queue_github(),
            "inputs": wx.Obj(dict(scope.inputs), closed=True, name="inputs"),
            "needs": wx.Obj(needs, closed=True, name="needs"),
        })

    def _outputs(self, scope: Scope, job_id: str) -> wx.Obj:
        job = scope.wf.jobs[job_id]
        outputs = job.get("outputs")
        values: dict[str, Any] = {}
        if isinstance(outputs, dict) and "uses" not in job:
            producer = wx.Context({"github": _queue_github(),
                                   "inputs": wx.Obj(dict(scope.inputs), closed=True, name="inputs")})
            for key, raw in outputs.items():
                values[key] = self._output_value(raw, producer, f"needs.{job_id}.outputs.{key}")
        return wx.Obj(values, closed=False, name=f"needs.{job_id}.outputs")

    @staticmethod
    def _output_value(raw: Any, ctx: wx.Context, why: str) -> Any:
        if isinstance(raw, YamlValue):
            return raw.text if raw.kind == "bool" else wx.Unknown(why)
        if not isinstance(raw, str):
            return wx.Unknown(why)
        try:
            if wx.segments(raw) is None:
                return raw
            node = wx.whole_template(raw)
        except wx.ExprError:
            return wx.Unknown(why)
        return wx.Unknown(why) if node is None else wx.text(wx.evaluate(node, ctx))

    def independent(self, path: tuple[str, ...], scope: Scope, job_id: str,
                    seen: frozenset = frozenset()) -> bool:
        root = path[0]
        if root == "()":
            # hashFiles reads the workspace: the checked-out commit and what earlier steps wrote. Every earlier
            # step is itself scanned for event reads, the same ground on which steps.* is event-independent.
            return path[1] in wx.STATUS_FUNCTIONS or path[1] == "hashfiles"
        if root == "steps":
            # A reviewed event reader's step is independent only through its outcome and its reviewed outputs.
            readers = [s for (w, j, s) in EVENT_READERS if w == scope.wf.name and j.lower() == job_id.lower()]
            if len(path) < 2:
                return not readers
            entry = _reader(scope.wf.name, job_id, path[1])
            if entry is not None:
                return len(path) >= 3 and (path[2] in ("outcome", "conclusion") or (
                    path[2] == "outputs" and len(path) >= 4 and path[3] in entry["outputs"]))
        if root in EVENT_INDEPENDENT:
            return True
        if root == "inputs":
            return len(path) >= 2 and scope.inputs_independent.get(path[1], False)
        if root != "needs":
            return False
        needs = [n for n in _needs(scope.wf.jobs[job_id]) if len(path) < 2 or n.lower() == path[1]]
        if not needs or any(n not in scope.wf.jobs for n in needs):
            return False
        if len(path) >= 3 and path[2] == "result":
            return True
        if len(path) >= 3 and path[2] != "outputs":
            return False
        for need in needs:
            producer = scope.wf.jobs[need]
            if "uses" in producer:
                if self.called_outputs(producer) == {}:
                    continue
                return False
            outputs = producer.get("outputs", {})
            if not isinstance(outputs, dict):
                return False
            for key, raw in outputs.items():
                if len(path) >= 4 and key.lower() != path[3]:
                    continue
                if isinstance(raw, YamlValue):
                    continue  # a constant
                if (need, key) in seen or not isinstance(raw, str):
                    return False
                try:
                    parts = wx.template_parts(raw)
                except wx.ExprError:
                    return False
                if not all(self.independent(p, scope, need, seen | {(need, key)})
                           for part in parts for p in wx.references(part)):
                    return False
        return True

    def called_outputs(self, job: dict) -> Any:
        """The outputs a job's called workflow declares, or None when this check cannot read them."""
        uses = job.get("uses")
        prefix = "./.github/workflows/"
        if not isinstance(uses, str) or not uses.startswith(prefix) or uses[len(prefix):] not in self.files:
            return None
        try:
            callee = read_workflow(uses[len(prefix):], _text(self.files[uses[len(prefix):]]))
        except WorkflowError:
            return None
        trigger = callee.on.get("workflow_call")
        outputs = trigger.get("outputs", {}) if isinstance(trigger, dict) else {}
        return outputs if isinstance(outputs, dict) else None

    def event_reads(self, value: Any, scope: Scope, job_id: str | None) -> list[str]:
        """What in a scanned value (a run:, env:, with:, working-directory: or any other evaluated key) tells the event apart."""
        out: set[str] = set()
        for text in _strings(value):
            out |= {m.group() for m in _EVENT_VARIABLE.finditer(text)}
            if _INDIRECT.search(text):
                out.add("a variable named by shell indirection")
            try:
                parts = wx.template_parts(text)
            except wx.ExprError as e:
                out.add(f"an expression this check cannot read ({e})")
                continue
            for p in (p for part in parts for p in wx.references(part)):
                if (p[0] == "github" and (len(p) == 1 or p[1] in EVENT_FIELDS)) or (
                        p[0] in ("needs", "inputs", "steps") and not (job_id and self.independent(p, scope, job_id))):
                    out.add(".".join(p))
        return sorted(out)

    def reader(self, key: tuple, value: Any, label: str, scope: Scope, job_id: str | None,
               step: dict | None = None) -> None:
        reads = self.event_reads(value, scope, job_id)
        if not reads:
            return
        self.readers.add(key)
        entry = _reader(*key) if step is not None else None
        if entry is not None and entry["digest"] != step_digest(step):
            self.findings.append(
                f"{label} reads {', '.join(reads)} and has changed since EVENT_READERS reviewed it "
                f"(its digest is now {step_digest(step)}); review it again")
        elif entry is None:
            self.findings.append(
                f"{label} can act differently in the merge queue: it reads {', '.join(reads)}; "
                "remove the read, or list it in EVENT_READERS with the reason the queue still does the work")

    # rules --------------------------------------------------------------------------------

    def runs(self, node: tuple, scope: Scope, job_id: str, ctx: wx.Context) -> str | None:
        """Why a condition may skip its job or step in the queue, or None when it cannot."""
        for operand in wx.conjuncts(node):
            reads = sorted({".".join(p) for p in wx.references(operand) if not self.independent(p, scope, job_id)})
            if not reads:
                # It has the same value on every event, so whatever that value is, a skip it causes is
                # not tied to the event: the evaluator is not consulted.
                continue
            t = wx.truth(wx.evaluate(operand, ctx))
            if t is False:
                return f"{wx.render(operand)} is false in the merge queue"
            if t is None:
                return (f"{wx.render(operand)} cannot be proved true in the merge queue "
                        f"(it reads {', '.join(reads)})")
        return None

    def never_fails_green(self, raw: Any, scope: Scope, job_id: str, ctx: wx.Context) -> str | None:
        """Why a continue-on-error may turn true in the queue, or None when it cannot. GitHub reads a boolean
        or an expression there (boolean-steps-context and boolean-strategy-context); anything else is refused."""
        if raw is None or (isinstance(raw, YamlValue) and raw.kind == "bool"):
            return None  # absent or a constant: the same on every event
        try:
            if not isinstance(raw, str) or wx.segments(raw) is None:
                return "its continue-on-error is not a boolean or an expression"
            node = wx.whole_template(raw) or wx.parse_if(raw)
        except wx.ExprError as e:
            return f"its continue-on-error cannot be read ({e})"
        refs = wx.references(node)
        reads = sorted({".".join(p) for p in refs if not self.independent(p, scope, job_id)})
        if not reads or wx.truth(wx.evaluate(node, ctx)) is False:
            return None
        return (f"its continue-on-error {wx.render(node)} may be true in the merge queue "
                f"(it reads {', '.join(reads)}), so it may fail green")

    def check_condition(self, holder: dict, scope: Scope, job_id: str, ctx: wx.Context) -> str | None:
        try:
            node = _condition(holder)
        except wx.ExprError as e:
            return f"its if: cannot be read ({e})"
        return self.runs(node, scope, job_id, ctx)

    def workflow(self, scope: Scope, stack: tuple[str, ...]) -> None:
        self.reader((scope.wf.name, None, None), [scope.wf.env, scope.wf.defaults],
                    f"{scope.label}: the workflow env or defaults", scope, None)
        for job_id, job in scope.wf.jobs.items():
            where = f"{scope.label}: job {job_id}"
            for n in _needs(job):
                if n not in scope.wf.jobs:
                    self.findings.append(f"{where} needs {n}, which this workflow does not define")
            if _cycle(scope.wf, job_id):
                self.findings.append(f"{where} needs itself through a cycle")
                continue
            ctx = self.context(scope, job_id)
            for why in (self.check_condition(job, scope, job_id, ctx),
                        self.never_fails_green(job.get("continue-on-error"), scope, job_id, ctx),
                        self.strategy(job.get("strategy"), scope, job_id)):
                if why:
                    self.findings.append(f"{where} can be skipped in the merge queue: {why}")
            # A local called workflow's inputs are bound and followed into it, so its with: is not a read here.
            local = isinstance(job.get("uses"), str) and job["uses"].startswith("./")
            scanned = {k: v for k, v in job.items() if k not in JOB_KEYS_NOT_SCANNED and not (local and k == "with")}
            self.reader((scope.wf.name, job_id, None), scanned, where, scope, job_id)
            if "uses" in job:
                self.call(job, scope, job_id, ctx, stack)
            self.steps(job.get("steps"), f"{where}", scope, job_id, ctx, stack)

    def strategy(self, value: Any, scope: Scope, job_id: str) -> str | None:
        for text in _strings(value):
            try:
                parts = wx.template_parts(text)
            except wx.ExprError as e:
                return f"its strategy cannot be read ({e})"
            reads = sorted({".".join(p) for part in parts for p in wx.references(part)
                            if not self.independent(p, scope, job_id)})
            if reads:
                return f"its strategy reads {', '.join(reads)}, so the jobs it starts can change with the event"
        return None

    def steps(self, steps: Any, where: str, scope: Scope, job_id: str, ctx: wx.Context,
              stack: tuple[str, ...], via: str = "") -> None:
        if steps is None:
            return
        if not isinstance(steps, list):
            self.findings.append(f"{where} has steps: that is not a list")
            return
        for i, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                self.findings.append(f"{where} step {i} is not a mapping")
                continue
            label = f"{where} step {i}" + (f" ({step['name']})" if isinstance(step.get("name"), str) else "")
            for why in (self.check_condition(step, scope, job_id, ctx),
                        self.never_fails_green(step.get("continue-on-error"), scope, job_id, ctx)):
                if why:
                    self.findings.append(f"{label} can be skipped in the merge queue: {why}")
            name = next((v for v in (step.get("id"), step.get("name")) if isinstance(v, str)), str(i))
            uses = step.get("uses")
            local = isinstance(uses, str) and uses.startswith("./")
            scanned = {k: v for k, v in step.items() if k not in STEP_KEYS_NOT_SCANNED and not (local and k == "with")}
            self.reader((scope.wf.name, job_id, f"{via}{name}"), scanned, label, scope, job_id, step)
            if isinstance(uses, str) and uses.startswith("./"):
                self.action(uses, step, label, scope, job_id, ctx, stack)

    def action(self, uses: str, step: dict, label: str, scope: Scope, job_id: str,
               ctx: wx.Context, stack: tuple[str, ...]) -> None:
        if uses in stack or len(stack) > MAX_CALL_DEPTH:
            self.findings.append(f"{label} uses {uses} in a cycle or deeper than {MAX_CALL_DEPTH} calls")
            return
        base = self.root / uses[2:] if self.root and ".." not in Path(uses).parts else None
        found = [p for p in (base / "action.yml", base / "action.yaml") if p.is_file()] if base else []
        if not found:
            self.findings.append(f"{label} uses the local action {uses}, which this check cannot find")
            return
        try:
            doc = load(_decode(found[0].read_bytes()))
        except WorkflowError as e:
            self.findings.append(f"{label} uses the local action {uses}, which {e}")
            return
        runs = doc.get("runs")
        if not isinstance(runs, dict) or runs.get("using") != "composite":
            return
        declared = doc.get("inputs") if isinstance(doc.get("inputs"), dict) else {}
        values, independent = self.bind(declared, step.get("with"), scope, job_id, ctx, typed=False)
        inner = Scope(scope.wf, f"{label} -> {uses}", values, independent)
        inner_ctx = wx.Context({**ctx.contexts, "inputs": wx.Obj(values, closed=True, name="inputs")})
        self.steps(runs.get("steps"), f"{label} -> {uses}", inner, job_id, inner_ctx, (*stack, uses), f"{uses}:")

    def call(self, job: dict, scope: Scope, job_id: str, ctx: wx.Context, stack: tuple[str, ...]) -> None:
        where = f"{scope.label}: job {job_id}"
        uses = job["uses"]
        prefix = "./.github/workflows/"
        if not isinstance(uses, str) or not uses.startswith(prefix) or "/" in uses[len(prefix):]:
            self.findings.append(f"{where} can be skipped in the merge queue: it calls {uses}, "
                                 "a workflow outside this repository's .github/workflows that this check cannot read")
            return
        target = uses[len(prefix):]
        if target in stack or len(stack) > MAX_CALL_DEPTH:
            self.findings.append(f"{where} calls {target} in a cycle or deeper than {MAX_CALL_DEPTH} calls")
            return
        if target not in self.files:
            self.findings.append(f"{where} calls {target}, which this check cannot find")
            return
        try:
            callee = read_workflow(target, _text(self.files[target]))
        except WorkflowError as e:
            self.findings.append(f"{where} calls {target}, which {e}")
            return
        if "workflow_call" not in callee.on:
            self.findings.append(f"{where} calls {target}, which has no workflow_call trigger")
            return
        trigger = callee.on["workflow_call"]
        declared = trigger.get("inputs") if isinstance(trigger, dict) and isinstance(trigger.get("inputs"), dict) else {}
        values, independent = self.bind(declared, job.get("with"), scope, job_id, ctx, typed=True)
        self.workflow(Scope(callee, f"{target} (called by {scope.label} job {job_id})", values, independent),
                      (*stack, target))

    def bind(self, declared: dict, given: Any, scope: Scope, job_id: str, ctx: wx.Context,
             typed: bool) -> tuple[dict[str, Any], dict[str, bool]]:
        """The inputs context a called workflow or action sees, and which inputs do not change with the event.

        A composite action's inputs are text: a YAML boolean binds as true or false, a YAML null or number
        as an unknown text (G15 is not ported). A workflow_call input keeps its value only for type string;
        a boolean or number input, and any typed YAML scalar given to one, is unknown, because the service's
        conversion is not in the public source. An input given nothing is its default, else '' for a string,
        false for a boolean and unknown for a number. Independence comes from what the value reads."""
        given = given if isinstance(given, dict) else {}
        values: dict[str, Any] = {}
        independent: dict[str, bool] = {}
        for name, spec in declared.items():
            spec = spec if isinstance(spec, dict) else {}
            kind = spec.get("type", "string") if typed else "string"
            key = name.lower()
            raw = next((v for k, v in given.items() if k.lower() == key), None)
            if raw is None:
                raw = spec.get("default")
            if raw is None:
                values[key] = {"string": "", "boolean": False}.get(kind, wx.Unknown(f"inputs.{name}"))
                independent[key] = True
                continue
            if isinstance(raw, YamlValue):
                exact = raw.kind == "bool" and not typed
                values[key], independent[key] = raw.text if exact else wx.Unknown(f"inputs.{name}"), True
                continue
            if not isinstance(raw, str):
                values[key], independent[key] = wx.Unknown(f"inputs.{name}"), False
                continue
            try:
                parts = wx.template_parts(raw)
                whole = wx.whole_template(raw)
            except wx.ExprError:
                values[key], independent[key] = wx.Unknown(f"inputs.{name}"), False
                continue
            independent[key] = all(self.independent(p, scope, job_id) for part in parts for p in wx.references(part))
            if kind != "string":
                values[key] = wx.Unknown(f"inputs.{name}")
            elif not parts:
                values[key] = raw
            elif whole is not None:
                values[key] = wx.text(wx.evaluate(whole, ctx))
            else:
                values[key] = wx.Unknown(f"inputs.{name}")
        return values, independent


def _cycle(wf: Workflow, start: str) -> bool:
    stack, seen = [start], set()
    while stack:
        j = stack.pop()
        for n in _needs(wf.jobs.get(j, {})) if j in wf.jobs else []:
            if n == start:
                return True
            if n not in seen:
                seen.add(n)
                stack.append(n)
    return False


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise WorkflowError(f"is not UTF-8 text ({e.reason} at byte {e.start})") from None


def _text(value: str | bytes) -> str:
    return _decode(value) if isinstance(value, bytes) else value


def _queue(wf: Workflow, files: dict[str, str | bytes], root: Path | None) -> _Queue:
    queue = _Queue(files, root)
    if QUEUE_EVENT in wf.on:
        queue.workflow(Scope(wf, wf.name), (wf.name,))
    return queue


def check_queue(name: str, text: str, files: dict[str, str] | None = None, root: Path | None = None) -> list[str]:
    """Findings for one workflow: each job or step the merge queue could skip. `files` holds the
    workflows it may call, by file name; `root` is the repository, for local actions."""
    try:
        wf = read_workflow(name, text)
    except WorkflowError as e:
        return [f"{name}: {e}"]
    return _queue(wf, {name: text, **(files or {})}, root).findings


def scan_dir(path: Path) -> tuple[list[str], set[tuple]]:
    """The findings for every workflow in a directory, and the event readers its queue workflows hold."""
    files = {wf.name: wf.read_bytes() for wf in sorted(path.iterdir())
             if wf.is_file() and wf.suffix.lower() in (".yml", ".yaml")}
    root = path.resolve().parent.parent
    findings: list[str] = []
    readers: set[tuple] = set()
    for name, raw in files.items():
        try:
            wf = read_workflow(name, _decode(raw))
        except WorkflowError as e:
            findings.append(f"{name}: {e}")
            continue
        queue = _queue(wf, files, root)
        findings += _pull_request_findings(wf) + queue.findings
        readers |= queue.readers
    return findings, readers


def check_dir(path: Path) -> list[str]:
    return scan_dir(path)[0]


def main(argv: list[str]) -> int:
    findings = check_dir(Path(argv[1] if len(argv) > 1 else ".github/workflows"))
    for f in findings:
        print(f)
    print(f"ci batch-only: {len(findings)} finding(s)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

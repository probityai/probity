"""Every decision names who ran the verifier and where its policy came from, and only the caller says so.

``run_context`` = ``{"deployment_mode", "trust_root_source"}`` is set by the kernel from the calling code's
keyword. Under (hosted, operator_file) the operator holds the pins, so a supported verdict is held as
not_established; every other run decides the same verdict as an offline run of the same bytes.
"""

from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path

import pytest
from agent_evidence_verify import CaseError, RunContext, adjudicate
from agent_evidence_verify.cli import main
from agent_evidence_verify.common import tier_rank
from agent_evidence_verify.core import canonical_json
from agent_evidence_verify.run_context import (
    ALLOWED_PAIRS,
    DEPLOYMENT_MODES,
    OFFLINE,
    TRUST_ROOT_SOURCES,
    checked,
)
from done_run import decide, honest_records
from test_service_contract import build_request, handle

PACKAGE = Path(__file__).resolve().parents[1]
SRC = PACKAGE / "src" / "agent_evidence_verify"
EXAMPLES = PACKAGE / "examples"
SOURCE = EXAMPLES / "source-coverage"
HONEST = EXAMPLES / "done-receipt" / "honest"

RUNS = {
    "offline": RunContext("offline", "consumer_file"),
    "self-host": RunContext("self-host", "operator_file"),
    "hosted-request": RunContext("hosted", "request"),
    "hosted-operator": RunContext("hosted", "operator_file"),
}


def _complete() -> tuple[dict, dict]:
    return (json.loads((SOURCE / "case-complete.json").read_text()),
            json.loads((SOURCE / "policy-complete.json").read_text()))


def _fixed(**members):
    """An adapter that returns one fixed envelope, plus ``members``."""
    def adapter(case, policy, root):
        return {"schema_version": "probity-decision/v1", "case_id": case["case_id"],
                "claim_type": "fixed/v1", "scope": {}, "checks": [],
                "decision": "supported", "reason": "fixed", **members}
    return adapter


def _fixed_policy() -> tuple[dict, dict]:
    case, policy = _complete()
    policy["assessments"][case["case_id"]]["claim_type"] = "fixed/v1"
    return case, policy


@pytest.mark.parametrize("mode,source", [
    ("Hosted", "request"), ("HOSTED", "request"), ("self_host", "request"),
    ("self-host\u200b", "request"), ("\uff48\uff4f\uff53\uff54\uff45\uff44", "request"),
    ("offLine", "consumer_file"), ("hosted", "Request"), ("hosted", "operator-file"),
    ("hosted", "OPERATOR_FILE"), ("self-host", "consumer-file"),
])
def test_a_value_in_any_spelling_but_the_exact_one_is_refused(mode, source):
    with pytest.raises(CaseError, match="run_context"):
        RunContext(mode, source)


@pytest.mark.parametrize("value", [None, 1, b"hosted", ["hosted"], True])
def test_a_context_built_from_a_non_string_is_refused(value):
    with pytest.raises(CaseError, match="run_context.deployment_mode"):
        RunContext(value, "request")
    with pytest.raises(CaseError, match="run_context.trust_root_source"):
        RunContext("hosted", value)


def test_a_string_subclass_or_a_mutated_context_is_refused():
    class Loose(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    with pytest.raises(CaseError, match="run_context.deployment_mode"):
        RunContext(Loose("hosted"), "request")
    context = RunContext("hosted", "request")
    object.__setattr__(context, "trust_root_source", "consumer_file")
    case, policy = _complete()
    with pytest.raises(CaseError, match="not an allowed pair"):
        adjudicate(case, policy, SOURCE, run_context=context)
    with pytest.raises(CaseError, match="must be a RunContext"):
        adjudicate(case, policy, SOURCE, run_context={"deployment_mode": "offline",
                                                      "trust_root_source": "consumer_file"})
    with pytest.raises(CaseError, match="must be a RunContext"):
        adjudicate(case, policy, SOURCE, run_context=("offline", "consumer_file"))


@pytest.mark.parametrize("mode,source", [
    (" hosted", "request"), ("hosted ", "request"), ("hosted\n", "request"), ("self host", "request"),
    ("self-host ", "request"), ("offline\t", "consumer_file"), ("hosted", " request"),
    ("hosted", "operator_file\n"), ("self-\nhost", "request"), ("", "request"),
])
def test_padded_or_separated_values_are_refused(mode, source):
    with pytest.raises(CaseError, match="run_context"):
        RunContext(mode, source)


def test_a_duplicated_or_adapter_supplied_run_context_is_refused(tmp_path, capsys):
    raw_policy = (SOURCE / "policy-complete.json").read_text()
    member = '"run_context": {"deployment_mode": "hosted", "trust_root_source": "request"}'
    for doubled in (f"{{{member}, {member}, " + raw_policy.strip()[1:],
                    "{" + raw_policy.strip()[1:-1] + f", {member}, {member}}}"):
        path = tmp_path / "policy.json"
        path.write_text(doubled)
        assert main([str(SOURCE / "case-complete.json"), "--policy", str(path), "--json"]) == 2
        captured = capsys.readouterr()
        assert captured.out == "" and "duplicate" in captured.err
    case, policy = _fixed_policy()
    for supplied in (OFFLINE.member(), {"deployment_mode": "hosted", "trust_root_source": "request"},
                     {}, None):
        with pytest.raises(CaseError, match="invalid decision envelope"):
            adjudicate(case, policy, SOURCE, adapters={"fixed/v1": _fixed(run_context=supplied)})

    def reversed_order(case, policy, root):
        return dict(reversed(list(_fixed()(case, policy, root).items())))

    for adapter in (_fixed(), reversed_order):
        raw = canonical_json(adjudicate(case, policy, SOURCE, adapters={"fixed/v1": adapter},
                                        run_context=RUNS["self-host"]))
        assert raw.count(b'"run_context"') == 1
        assert json.loads(raw)["run_context"] == RUNS["self-host"].member()


def _pairs() -> list[tuple[Path, Path]]:
    """Every shipped (case, policy) pair: a case and a policy of one directory that assesses its id."""
    cases, policies = [], []
    for path in sorted(EXAMPLES.rglob("*.json")):
        try:
            value = json.loads(path.read_bytes())
        except ValueError:
            continue
        if not isinstance(value, dict):
            continue
        if isinstance(value.get("case_id"), str) and isinstance(value.get("artifacts"), dict):
            cases.append((path, value["case_id"]))
        if isinstance(value.get("assessments"), dict):
            policies.append((path, value["assessments"]))
    return [(case, policy) for case, case_id in cases for policy, assessments in policies
            if policy.parent == case.parent and case_id in assessments]


def _run(case: Path, policy: Path, context: RunContext) -> dict | str:
    try:
        return adjudicate(json.loads(case.read_bytes()), json.loads(policy.read_bytes()), case.parent,
                          run_context=context)
    except CaseError as error:
        return f"refused: {error}"


def _without(decision: dict, *members: str) -> dict:
    return {key: value for key, value in decision.items() if key not in members}


def test_every_shipped_example_moves_only_where_the_trust_root_is_the_operators():
    pairs = _pairs()
    seen = set()
    seen_lowered = set()
    for case, policy in pairs:
        runs = {name: _run(case, policy, context) for name, context in RUNS.items()}
        offline = runs["offline"]
        if isinstance(offline, str):
            assert set(runs.values()) == {offline}, (case, policy)
            continue
        seen.add(offline["decision"])
        for name, context in RUNS.items():
            assert runs[name]["run_context"] == context.member()
        bare = canonical_json(_without(offline, "run_context"))
        assert canonical_json(_without(runs["self-host"], "run_context")) == bare
        assert canonical_json(_without(runs["hosted-request"], "run_context")) == bare
        held = runs["hosted-operator"]
        if offline["decision"] != "supported":
            assert canonical_json(_without(held, "run_context")) == bare, (case, policy)
            continue
        assert (held["decision"], held["reason"]) == ("not_established", "trust_root_operator_held")
        # The tier follows the final verdict: a tier above declared reads declared under the cap, and the cap's
        # check keeps the adapter's tier; a tier at or below declared, or none, is left as it is.
        tier = offline["scope"].get("evidence_tier")
        lowered = tier is not None and tier_rank(tier) > tier_rank("declared")
        expected = {"id": "trust_root", "status": "unavailable", "deployment_mode": "hosted",
                    "trust_root_source": "operator_file", "adapter_decision": "supported",
                    "adapter_reason": offline["reason"]}
        if lowered:
            expected["adapter_evidence_tier"] = tier
            seen_lowered.add(tier)
        assert held["checks"][-1] == expected, (case, policy)
        assert held["scope"].get("evidence_tier") == ("declared" if lowered else tier), (case, policy)
        scope = dict(held["scope"])
        if lowered:
            scope["evidence_tier"] = held["checks"][-1]["adapter_evidence_tier"]
        restored = {**_without(held, "run_context"), "decision": "supported", "reason": offline["reason"],
                    "checks": held["checks"][:-1], "scope": scope}
        assert canonical_json(restored) == bare
    # The census reaches all three verdicts in the shipped data, so the cap and its absence both ran.
    assert seen == {"supported", "contradicted", "not_established"}
    # And a shipped supported example reports a tier above declared, so the cap's lowering of it ran too.
    assert seen_lowered


def test_a_record_cannot_name_its_own_mode_or_source(tmp_path):
    """A member that names a mode is the ordinary unknown member it is, wherever it sits.

    An adapter that refuses unknown members refuses it under every run alike; one that ignores them
    decides under the caller's context, and the operator-held cap still applies.
    """
    declared = {"run_context": {"deployment_mode": "offline", "trust_root_source": "consumer_file"},
                "deployment_mode": "self-host", "trust_root_source": "consumer_file"}
    honest = {"case": _complete()[0], "policy": _complete()[1]}
    placements = {}
    for name in ("case", "policy", "assessment"):
        case, policy = _complete()
        target = {"case": case, "policy": policy,
                  "assessment": policy["assessments"][case["case_id"]]}[name]
        target.update(declared)
        placements[name] = (case, policy)
    outcomes = set()
    for name, (case, policy) in placements.items():
        runs = {}
        for label, run in RUNS.items():
            try:
                runs[label] = adjudicate(case, policy, SOURCE, run_context=run)
            except CaseError as error:
                runs[label] = f"refused: {error}"
        if all(isinstance(value, str) for value in runs.values()):
            assert len(set(runs.values())) == 1, name
            outcomes.add("refused")
            continue
        outcomes.add("decided")
        for label, run in RUNS.items():
            assert runs[label]["run_context"] == run.member(), (name, label)
        assert runs["hosted-operator"]["reason"] == "trust_root_operator_held", name
        plain = adjudicate(honest["case"], honest["policy"], SOURCE, run_context=RUNS["self-host"])
        assert runs["self-host"]["decision"] == plain["decision"], name
    assert outcomes, "no placement ran"
    request = build_request("case-complete.json", "policy-complete.json")
    for member, value in (("run_context", declared), ("deployment_mode", "offline"),
                          ("trust_root_source", "operator_file")):
        status, body = handle({**request, member: value}, "hosted")
        assert status == 400 and "decision" not in json.loads(body)


def test_an_operator_held_trust_root_in_a_hosted_run_holds_supported_only(tmp_path):
    case, policy = _complete()
    held = adjudicate(case, policy, SOURCE, run_context=RUNS["hosted-operator"])
    assert (held["decision"], held["reason"]) == ("not_established", "trust_root_operator_held")
    assert held["checks"][-1] == {
        "id": "trust_root", "status": "unavailable", "deployment_mode": "hosted",
        "trust_root_source": "operator_file", "adapter_decision": "supported",
        "adapter_reason": "all_selected_spans_present"}
    for policy_name, decision in (("policy-june.json", "contradicted"),
                                  ("policy-april.json", "not_established")):
        june = json.loads((SOURCE / "case.json").read_text())
        rules = json.loads((SOURCE / policy_name).read_text())
        stands = adjudicate(june, rules, SOURCE, run_context=RUNS["hosted-operator"])
        assert stands["decision"] == decision
        assert all(check["id"] != "trust_root" for check in stands["checks"])
        assert _without(stands, "run_context") == _without(adjudicate(june, rules, SOURCE), "run_context")
    # The witness-scope cap runs first: a verdict it already held keeps its reason and records no trust_root check.
    peer = decide(tmp_path, honest_records(), "protected_paths/v1", require_witness_scope="EXTERNAL",
                  run_context=RUNS["hosted-operator"])
    assert (peer["decision"], peer["reason"]) == ("not_established", "witness_scope_below_required")
    assert all(check["id"] != "trust_root" for check in peer["checks"])
    assert peer["run_context"] == RUNS["hosted-operator"].member()
    # A verdict that meets EXTERNAL scope is still supported after the first cap, so the second one holds it.
    case, policy = _fixed_policy()
    external = adjudicate(case, policy, SOURCE, adapters={"fixed/v1": _fixed(witness_scope="EXTERNAL")},
                          require_witness_scope="EXTERNAL", run_context=RUNS["hosted-operator"])
    assert (external["decision"], external["reason"]) == ("not_established", "trust_root_operator_held")
    assert [check["id"] for check in external["checks"]] == ["trust_root"]
    with pytest.raises(CaseError, match="run_context"):
        RunContext("remote", "operator_file")


def test_only_the_five_pairs_of_the_table_load():
    assert len(DEPLOYMENT_MODES) * len(TRUST_ROOT_SOURCES) == 9
    loaded = set()
    for mode, source in itertools.product(DEPLOYMENT_MODES, TRUST_ROOT_SOURCES):
        try:
            context = RunContext(mode, source)
        except CaseError as error:
            assert f"({mode}, {source})" in str(error)
            continue
        assert checked(context).member() == {"deployment_mode": mode, "trust_root_source": source}
        loaded.add((mode, source))
    assert loaded == ALLOWED_PAIRS == {
        ("offline", "consumer_file"), ("self-host", "operator_file"), ("self-host", "request"),
        ("hosted", "request"), ("hosted", "operator_file")}
    assert checked(None) == OFFLINE == RunContext("offline", "consumer_file")


KERNEL_FUNCTIONS = {"adjudicate", "adjudicate_envelope"}
KERNEL_MODULES = {"core", "dsse"}


def _kernel_calls(path: Path, package: str = "agent_evidence_verify") -> list[tuple[int, bool]]:
    """Each call in ``path`` that reaches the kernel, as (line, names run_context)."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    functions: set[str] = set()
    modules: set[str] = set()
    if path.stem in KERNEL_MODULES:
        functions |= {node.name for node in tree.body
                      if isinstance(node, ast.FunctionDef) and node.name in KERNEL_FUNCTIONS}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            source = node.module or ""
            ours = node.level > 0 or source == package or source.startswith(package + ".")
            last = source.rsplit(".", 1)[-1] if source else ""
            for alias in node.names:
                bound = alias.asname or alias.name
                if ours and alias.name in KERNEL_FUNCTIONS and (
                        last in KERNEL_MODULES or source in ("", package)):
                    functions.add(bound)
                if ours and alias.name in KERNEL_MODULES and source in ("", package):
                    modules.add(bound)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {f"{package}.{module}" for module in KERNEL_MODULES} and alias.asname:
                    modules.add(alias.asname)
    calls = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        target = node.func
        reaches = ((isinstance(target, ast.Name) and target.id in functions) or
                   (isinstance(target, ast.Attribute) and target.attr in KERNEL_FUNCTIONS and
                    isinstance(target.value, ast.Name) and target.value.id in modules))
        if reaches:
            calls.append((node.lineno, any(keyword.arg == "run_context" for keyword in node.keywords)))
    return calls


def _census(root: Path) -> dict[str, list[tuple[int, bool]]]:
    return {str(path.relative_to(root)): calls for path in sorted(root.rglob("*.py"))
            if (calls := _kernel_calls(path))}


def test_every_call_in_src_names_its_run_context(tmp_path):
    census = _census(SRC)
    unnamed = {name: [line for line, named in calls if not named] for name, calls in census.items()}
    assert not any(unnamed.values()), f"kernel calls that leave run_context unnamed: {unnamed}"
    # The census resolves the transports' calls; a name match alone would also catch an adapter's own
    # adjudicate (done_receipt calls adapter.adjudicate), which is not the kernel.
    assert {"cli.py", "bundle.py", "a2a_server.py", "dsse.py"} <= set(census)
    assert "adapters/done_receipt.py" not in census
    planted = tmp_path / "agent_evidence_verify"
    (planted / "adapters").mkdir(parents=True)
    (planted / "plain.py").write_text("from .core import adjudicate\nadjudicate(a, b, c)\n")
    (planted / "renamed.py").write_text("from .dsse import adjudicate_envelope as run\nrun(e, c, p, r, k)\n")
    (planted / "root.py").write_text("from . import adjudicate\nadjudicate(a, b, c, run_context=x)\n"
                                     "adjudicate(a, b, c)\n")
    (planted / "module.py").write_text("from . import core\ncore.adjudicate(a, b, c, **options)\n")
    (planted / "adapters" / "deep.py").write_text("from ..core import adjudicate\nadjudicate(a, b, c)\n")
    (planted / "absolute.py").write_text(
        "import agent_evidence_verify.core as kernel\nkernel.adjudicate(a, b, c)\n")
    (planted / "other.py").write_text("adapter.adjudicate(a, b, c)\n")
    found = _census(planted)
    assert found == {"plain.py": [(2, False)], "renamed.py": [(2, False)],
                     "root.py": [(2, True), (3, False)], "module.py": [(2, False)],
                     "adapters/deep.py": [(2, False)], "absolute.py": [(2, False)]}

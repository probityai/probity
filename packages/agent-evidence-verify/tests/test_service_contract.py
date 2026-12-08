"""A service that follows the contract returns the command line's bytes, but for run_context."""

import base64
import hashlib
import json
import tempfile
from pathlib import Path, PurePosixPath

import pytest
from agent_evidence_verify.bundle import create_bundle, replay_bundle
from agent_evidence_verify.cli import main
from agent_evidence_verify.core import CaseError, adjudicate, canonical_json
from agent_evidence_verify.run_context import RunContext

DOCS = Path(__file__).resolve().parents[1] / "docs"
EXAMPLE = Path(__file__).resolve().parents[1] / "examples/source-coverage"
SCHEMA = json.loads((DOCS / "verifier-service-request.schema.json").read_text())
EXAMPLES = (("case.json", "policy-june.json"),
            ("case.json", "policy-april.json"),
            ("case-complete.json", "policy-complete.json"))


def build_request(case_name: str, policy_name: str) -> dict:
    case = json.loads((EXAMPLE / case_name).read_text())
    artifacts = {}
    for item in case["artifacts"].values():
        raw = (EXAMPLE / item["path"]).read_bytes()
        artifacts[item["path"]] = {"encoding": "base64", "bytes": base64.b64encode(raw).decode()}
    return {"contract": "probity-verify-service/v1", "case": case,
            "policy": json.loads((EXAMPLE / policy_name).read_text()),
            "artifacts": artifacts}


def handle(request: dict, deployment_mode: str = "self-host") -> tuple[int, bytes]:
    """Reference handler: the whole of what a conforming service does.

    ``deployment_mode`` is the service's own configuration (who operates it), never a member of
    the request. The policy is the request's, so the trust root source is ``request``.
    """
    context = RunContext(deployment_mode, "request")
    if (not isinstance(request, dict) or not set(request) <= set(SCHEMA["properties"])
            or not set(SCHEMA["required"]) <= set(request)):
        return 400, canonical_json({"error": "request does not match the schema"})
    if request.get("contract") != SCHEMA["properties"]["contract"]["const"]:
        return 400, canonical_json({"error": "unsupported contract"})
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, blob in request["artifacts"].items():
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts:
                return 422, canonical_json({"error": f"artifact path {name} leaves the root"})
            target = root.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(base64.b64decode(blob["bytes"], validate=True))
        try:
            decision = adjudicate(request["case"], request["policy"], root,
                                  require_witness_scope=request.get("require_witness_scope", "PEER"),
                                  run_context=context)
        except CaseError as exc:
            return 422, canonical_json({"error": str(exc)})
    return 200, canonical_json(decision)


def cli_bytes(case_name: str, policy_name: str, capsys) -> bytes:
    argv = [str(EXAMPLE / case_name), "--policy", str(EXAMPLE / policy_name), "--json"]
    assert main(argv) == 0
    return capsys.readouterr().out.encode()


def without_run_context(raw: bytes) -> tuple[bytes, dict]:
    """The decision bytes with the member run_context removed, and that member."""
    decision = json.loads(raw)
    context = decision.pop("run_context")
    return canonical_json(decision), context


def test_body_equals_the_command_line_bytes_but_run_context(capsys, tmp_path):
    for case_name, policy_name in EXAMPLES:
        command_line, offline = without_run_context(cli_bytes(case_name, policy_name, capsys))
        assert offline == {"deployment_mode": "offline", "trust_root_source": "consumer_file"}
        bundle = tmp_path / f"{case_name}-{policy_name}.zip"
        create_bundle(EXAMPLE / case_name, EXAMPLE / policy_name, bundle)
        assert without_run_context(canonical_json(replay_bundle(bundle))) == (command_line, offline)
        for mode in ("self-host", "hosted"):
            status, body = handle(build_request(case_name, policy_name), mode)
            assert status == 200
            served, context = without_run_context(body)
            assert context == {"deployment_mode": mode, "trust_root_source": "request"}
            assert served == command_line
            # A reader that drops only run_context from the command line's output reproduces the body.
            assert canonical_json({**json.loads(command_line), "run_context": context}) == body


def test_a_tampered_artifact_changes_the_decision_and_still_matches_the_cli(tmp_path, capsys):
    request = build_request("case.json", "policy-june.json")
    original = handle(request)[1]
    blob = request["artifacts"]["source.html"]
    blob["bytes"] = base64.b64encode(base64.b64decode(blob["bytes"]) + b" ").decode()
    status, body = handle(request)
    assert status in (200, 422)
    assert body != original
    if status == 200:
        for name, entry in request["artifacts"].items():
            (tmp_path / name).write_bytes(base64.b64decode(entry["bytes"]))
        (tmp_path / "case.json").write_text(json.dumps(request["case"]))
        (tmp_path / "policy.json").write_text(json.dumps(request["policy"]))
        assert main([str(tmp_path / "case.json"), "--policy", str(tmp_path / "policy.json"), "--json"]) == 0
        assert without_run_context(body)[0] == without_run_context(capsys.readouterr().out.encode())[0]


def test_a_path_that_climbs_out_is_refused():
    request = build_request("case.json", "policy-june.json")
    request["artifacts"]["../escape.txt"] = {"encoding": "base64", "bytes": ""}
    status, body = handle(request)
    assert status == 422
    assert json.loads(body)["error"].startswith("artifact path")


def test_request_example_matches_the_schema_members():
    request = build_request("case.json", "policy-june.json")
    assert set(request) <= set(SCHEMA["properties"])
    assert set(SCHEMA["required"]) <= set(request)


@pytest.mark.parametrize("member", ["policy", "case", "artifacts", "contract"])
def test_a_request_without_a_required_member_is_400_and_never_a_decision(member):
    request = build_request("case-complete.json", "policy-complete.json")
    del request[member]
    status, body = handle(request, "hosted")
    assert status == 400
    assert "decision" not in json.loads(body)


def test_request_pins_decide_and_no_operator_policy_is_merged():
    """Under (hosted, request) the deciding policy is the request's own bytes, pins included."""
    honest = build_request("case-complete.json", "policy-complete.json")
    repinned = build_request("case-complete.json", "policy-complete.json")
    witness = next(iter(repinned["policy"]["witnesses"].values()))
    witness["sha256"] = "0" * 64
    decisions = []
    for request in (honest, repinned):
        status, body = handle(request, "hosted")
        assert status == 200
        decision = json.loads(body)
        assert decision["policy_sha256"] == hashlib.sha256(canonical_json(request["policy"])).hexdigest()
        assert decision["run_context"] == {"deployment_mode": "hosted", "trust_root_source": "request"}
        decisions.append(decision)
    assert decisions[0]["decision"] == "supported"
    assert decisions[1]["decision"] != "supported"
    assert decisions[0]["policy_sha256"] != decisions[1]["policy_sha256"]
    # The contract has no member through which a service could carry a policy of its own.
    assert set(SCHEMA["properties"]) == {"contract", "case", "policy", "require_witness_scope", "artifacts"}
    assert SCHEMA["additionalProperties"] is False

"""The refusal-code registry and the lint that holds every check to it."""

from __future__ import annotations

import ast
import copy
import json
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from probity_records import refusal_codes, refusal_lint
from probity_records.refusal_lint import Config, lint_source

REGISTRY = json.loads(
    resources.files("probity_records")
    .joinpath("refusal_codes.json")
    .read_text(encoding="utf-8")
)
CFG = Config(
    carriers=frozenset({"Hop"}),
    refusal_calls=frozenset({"_refuse"}),
    raisers=frozenset({"Refused"}),
    exempt_functions=frozenset({"grade"}),
    located_lists=frozenset({"problems"}),
    assigned=frozenset({"result"}),
)
KNOWN = frozenset({"grant_revoked", "permit_missing", "edge_absent"})


def findings(source: str, config: Config = CFG) -> list[str]:
    return [f.problem for f in lint_source("m.py", source, KNOWN, config)]


def test_every_check_of_this_package_reports_only_registered_codes() -> None:
    assert refusal_lint.lint_package() == []


def _failures(node: object) -> list[str]:
    if isinstance(node, dict):
        return [
            s
            for k, v in node.items()
            for s in (
                [x for x in v if isinstance(x, str)]
                if k == "failures" and isinstance(v, list)
                else _failures(v)
            )
        ]
    return [s for x in node for s in _failures(x)] if isinstance(node, list) else []


def test_every_verdict_in_the_shared_vectors_names_a_registered_code() -> None:
    """Both verifiers report these strings byte for byte, so this holds the TypeScript twin to the registry too."""
    vectors = Path(__file__).resolve().parents[1] / "vectors" / "shared"
    unregistered = set()
    for path in sorted(vectors.glob("*.json")):
        for failure in _failures(json.loads(path.read_text(encoding="utf-8"))):
            if not refusal_codes.is_registered(failure):
                unregistered.add((path.name, failure))
    assert not unregistered


def test_every_module_is_linted_or_excluded_with_a_reason() -> None:
    """A new check under a new module name cannot escape the lint: every module is in one of the two lists."""
    modules = {p.stem for p in Path(refusal_lint.__file__).parent.glob("*.py")}
    linted, excluded = set(refusal_lint.PACKAGE_MODULES), set(refusal_lint.NOT_LINTED)
    assert not linted & excluded
    assert modules == linted | excluded
    assert all(reason.strip() for reason in refusal_lint.NOT_LINTED.values())


def test_the_registry_is_sorted_unique_snake_and_every_identifier_is_derived() -> None:
    codes = refusal_codes.CODES
    assert len(codes) == len(REGISTRY["codes"]) > 300
    for entry in REGISTRY["codes"]:
        assert (
            entry["uri"]
            == refusal_codes.REGISTRY + "/" + entry["code"]
            == codes[entry["code"]].uri
        )


@pytest.mark.parametrize(
    ("edit", "why"),
    [
        (lambda d: d["codes"].reverse(), "out of order"),
        (
            lambda d: d["codes"].insert(1, copy.deepcopy(d["codes"][0])),
            "out of order or repeated",
        ),
        (lambda d: d["codes"][0].update(code="grant-revoked"), "snake-case"),
        (lambda d: d["codes"][0].update(uri="https://example.com/x"), "identifier"),
        (lambda d: d["codes"][0].update(extra="x"), "exactly the string members"),
        (lambda d: d["codes"][0].update(meaning=""), "meaning"),
        (lambda d: d["codes"][0].update(meaning="café"), "meaning"),
        (lambda d: d["codes"][0].update(check="Grants"), "dotted"),
        (lambda d: d.update(registry="https://example.com/r"), "this registry"),
        (lambda d: d.update(version=2), "this registry"),
        (lambda d: d.update(codes=[]), "non-empty"),
        (
            lambda d: d["codes"][0].update(
                code="line_1", uri=refusal_codes.REGISTRY + "/line_1"
            ),
            "form of a location",
        ),
        (
            lambda d: d["codes"][0].update(
                code="principal_agent", uri=refusal_codes.REGISTRY + "/principal_agent"
            ),
            "form of a location",
        ),
    ],
)
def test_a_registry_that_is_not_exactly_the_format_is_refused(edit, why: str) -> None:  # type: ignore[no-untyped-def]
    data = copy.deepcopy(REGISTRY)
    edit(data)
    with pytest.raises(refusal_codes.RegistryError, match=why):
        refusal_codes.parse(data)


def test_a_refusal_string_names_its_code_before_the_detail() -> None:
    assert refusal_codes.code_of("grant_revoked:2") == "grant_revoked"
    assert refusal_codes.is_registered("delegation_holder_unregistered:3")
    assert not refusal_codes.is_registered("delegation-holder-unregistered")
    with pytest.raises(KeyError, match="unregistered refusal code 'no_such_code'"):
        refusal_codes.lookup("no_such_code:x")


def test_a_located_refusal_names_the_code_after_its_locations() -> None:
    """The verifiers' own output, ``line_3:principal_agent:principal_expired``, reads as its code."""
    assert (
        refusal_codes.code_of("line_3:principal_agent:principal_expired")
        == "principal_expired"
    )
    assert refusal_codes.code_of(
        "keys_line_2:session_key_delegation_invalid:delegation_unverified"
    ) == ("session_key_delegation_invalid")
    assert (
        refusal_codes.code_of("binding_0:approval_signature_unverified")
        == "approval_signature_unverified"
    )
    assert refusal_codes.lookup("line_7:grant_revoked:1").code == "grant_revoked"
    assert not refusal_codes.is_registered("line_7")
    assert (
        refusal_codes.code_of("principal_sponsor_not_registered")
        == "principal_sponsor_not_registered"
    )


# ---- the lint: one passing and one refused case per position, so dropping any rule turns a test red ----------------


@pytest.mark.parametrize(
    ("source", "refused"),
    [
        ('def f():\n    return "grant_revoked"\n', []),
        ('def f():\n    return "grant-revoked"\n', ["refusal code not in snake form"]),
        (
            'def f():\n    return None, "no_such_code"\n',
            ["refusal code not registered"],
        ),
        ('def f():\n    return Hop(False, "permit_missing")\n', []),
        (
            'def f():\n    return Hop(False, "replayed")\n',
            ["refusal code not in snake form"],
        ),
        ('def f():\n    raise Refused("grant_revoked", "any prose detail")\n', []),
        (
            'def f():\n    raise Refused("stale-epoch: prose")\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(x):\n    _refuse(x, "no_such_code")\n',
            ["refusal code not registered"],
        ),
        (
            'def f(j):\n    j.append("refusal", reason="no-edge")\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(reason):\n    return reason == "permit-missing"\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(reason):\n    return reason in {"edge_absent", "no_such_code"}\n',
            ["refusal code not registered"],
        ),
        (
            'NO_EDGE = "no-edge"\ndef f():\n    return NO_EDGE\n',
            ["refusal code not in snake form"],
        ),
        (
            'FORGED = frozenset({"bad-signature"})\ndef f(reason):\n    return reason in FORGED\n',
            ["refusal code not in snake form"],
        ),
        ('UNUSED = "not-a-refusal"\n', []),
        ('MARK = "aid1!"\ndef f(k):\n    return MARK + k\n', []),
        (
            'MARK = "id-v1"\ndef f(k):\n    return MARK + k\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(r):\n    return f"delegation-{r}"\n',
            ["refusal code composed at run time"],
        ),
        (
            'def f(r):\n    return "delegation-" + r\n',
            ["refusal code composed at run time"],
        ),
        ('def f(d):\n    return None, f"grant_revoked:{d}"\n', []),
        (
            'def f(d):\n    return None, f"no_such_code:{d}"\n',
            ["refusal code not registered"],
        ),
        ('def f(problems, w):\n    problems.append(f"{w}:grant_revoked:{1}")\n', []),
        (
            'def f(problems, w, n):\n    problems.append(f"{w}:binding_{n}:permit_missing")\n',
            [],
        ),
        ('def f(problems, w, p):\n    problems.append(f"{w}:{p}")\n', []),
        (
            'def f(problems, o):\n    problems.append(f"exception_{o}")\n',
            ["refusal code composed at run time"],
        ),
        (
            'def f(problems, w, r):\n    problems.append(f"{w}:{r}_allow_without_evidence")\n',
            ["refusal code composed at run time"],
        ),
        (
            'def f(problems):\n    problems.append("no-such")\n',
            ["refusal code not in snake form"],
        ),
        ('def grade(b):\n    return "act-chain"\n', []),
        (
            'def f():\n    result = "grant-invalid"\n',
            ["refusal code not in snake form"],
        ),
        ('def f():\n    return "ok"\n', []),
        (
            'def f():\n    return {"decision": "deny", "reason": "grant-revoked"}\n',
            ["refusal code not in snake form"],
        ),
        ('def f():\n    return "sha256:" + "0" * 64\n', []),
        ('def f(x):\n    return x.decode("utf-8")\n', []),
        ('def f(r, e):\n    raise Refused(f"{r}: {e} under change")\n', []),
        (
            'def f(r, e):\n    raise Refused(f"{r}_x: {e}")\n',
            ["refusal code composed at run time"],
        ),
        (
            'A = ("permit-missing",)\nB = ("edge_absent",)\ndef f(reason):\n    return reason in A + B\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(problems, i):\n    problems.append(f"entry {i}: grant-x")\n',
            ["refusal code not in snake form"],
        ),
        ('def f(problems, i, e):\n    problems.append(f"entry {i}: {e}")\n', []),
        # a local the function returns is judged where it is bound
        (
            'def f():\n    r = "grant-revoked"\n    return r\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f():\n    r = "grant-revoked"\n    return None, r\n',
            ["refusal code not in snake form"],
        ),
        ('def f():\n    r = "not-returned"\n    return 1\n', []),
        (
            'def f(b):\n    problems = [f"need_{n}" for n in b]\n    return problems\n',
            ["refusal code composed at run time"],
        ),
        ("def f(b):\n    problems = [c for c in b]\n    return problems\n", []),
        (
            'def f(x):\n    return x or "grant-revoked"\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(x):\n    return [c for c in x] or ["grant-revoked"]\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(x):\n    return [f"need_{n}" for n in x]\n',
            ["refusal code composed at run time"],
        ),
        ('def f():\n    return (r := "grant-x")\n', ["refusal code not in snake form"]),
        (
            'def f():\n    return (False, *("grant-x",))\n',
            ["refusal code not in snake form"],
        ),
        (
            'def f(x):\n    return "grant-%s" % x\n',
            ["refusal code composed at run time"],
        ),
        ('def f(x):\n    return "%d items" % x\n', []),
        (
            'def f(x):\n    return "grant_{}".format(x)\n',
            ["refusal code composed at run time"],
        ),
        (
            'def f(x):\n    return "_".join(["grant", x])\n',
            ["refusal code composed at run time"],
        ),
        ('def f(x):\n    return "".join(x)\n', []),
        (
            'def f(x):\n    raise Refused("%s" % x)\n',
            ["refusal code composed at run time"],
        ),
        ('def f():\n    yield "grant-revoked"\n', ["refusal code not in snake form"]),
        ('f = lambda: "grant-revoked"\n', ["refusal code not in snake form"]),
        # every way a problem joins a located list
        (
            'def f(problems):\n    problems.extend(["grant-x"])\n',
            ["refusal code not in snake form"],
        ),
        ('def f(problems):\n    problems.extend(["grant_revoked"])\n', []),
        (
            'def f(problems, c):\n    problems.append("grant-x" if c else "grant_revoked")\n',
            ["refusal code not in snake form"],
        ),
        ('def f():\n    problems = ["grant-x"]\n', ["refusal code not in snake form"]),
        (
            'def f(problems):\n    problems += ["no_such_code"]\n',
            ["refusal code not registered"],
        ),
        # a literal location is not a code; the code after it is judged
        (
            'def f(problems, why):\n    problems.append(f"principal_sponsor:{why}")\n',
            [],
        ),
        ('def f(problems):\n    problems.append("line_3:grant_revoked")\n', []),
        (
            'def f(problems):\n    problems.append("line_3:no_such_code")\n',
            ["refusal code not registered"],
        ),
    ],
)
def test_the_lint_reads_every_refusal_position(source: str, refused: list[str]) -> None:
    assert findings(source) == refused


def test_a_name_configured_for_one_file_applies_to_that_file_only() -> None:
    config = Config(raisers=frozenset({"m.py::ValueError"}))
    assert [
        f.problem
        for f in lint_source("m.py", 'raise ValueError("grant-x")\n', KNOWN, config)
    ] == ["refusal code not in snake form"]
    assert lint_source("other.py", 'raise ValueError("grant-x")\n', KNOWN, config) == []


def test_a_call_names_the_positions_that_hold_codes_and_an_exempt_call_holds_none() -> (
    None
):
    config = Config(
        refusal_calls=frozenset({"_refuse@1"}), exempt_calls=frozenset({"set_policy"})
    )
    assert lint_source("m.py", '_refuse("mint", "edge_absent")\n', KNOWN, config) == []
    assert [
        f.problem
        for f in lint_source("m.py", '_refuse("mint", "no-edge")\n', KNOWN, config)
    ] == ["refusal code not in snake form"]
    assert (
        lint_source("m.py", 'set_policy([], reason="initial-policy")\n', KNOWN, config)
        == []
    )
    assert [
        f.problem
        for f in lint_source(
            "m.py", 'other([], reason="initial-policy")\n', KNOWN, config
        )
    ] == ["refusal code not in snake form"]


def test_unknown_lint_settings_are_refused() -> None:
    with pytest.raises(ValueError, match="unknown lint settings"):
        Config.load({"carrier": ["Hop"]})


def test_registry_files_are_read_for_their_codes_alone(tmp_path) -> None:  # type: ignore[no-untyped-def]
    extra = tmp_path / "extra.json"
    extra.write_text(
        json.dumps({"codes": [{"code": "private_code"}]}), encoding="utf-8"
    )
    assert refusal_lint.registered(extra) == {"private_code"}
    extra.write_text(
        json.dumps({"codes": [{"code": "private-code"}]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="not a snake-case code"):
        refusal_lint.registered(extra)


def test_the_cli_exits_one_on_a_finding(tmp_path) -> None:  # type: ignore[no-untyped-def]
    source = tmp_path / "m.py"
    source.write_text('def f():\n    return "no-edge"\n', encoding="utf-8")
    config = tmp_path / "lint.json"
    config.write_text("{}", encoding="utf-8")
    assert refusal_lint.main(["--config", str(config), str(source)]) == 1
    source.write_text('def f():\n    return "edge_absent"\n', encoding="utf-8")
    assert refusal_lint.main(["--config", str(config), str(source)]) == 0


def test_the_verifier_packages_identity_and_authority_checks_report_only_registered_codes() -> (
    None
):
    """The key authority and actor marker checks of agent-evidence-verify, read from this repository's tree."""
    source = (
        Path(__file__).resolve().parents[2]
        / "agent-evidence-verify"
        / "src"
        / "agent_evidence_verify"
    )
    assert refusal_lint.lint_verifier(source) == []


def test_a_verifier_reason_outside_the_registry_is_refused() -> None:
    source = 'def f():\n    return "unauthorized", "key_somehow_odd"\n'
    found = lint_source(
        "key_authority.py", source, refusal_codes.CODES, refusal_lint.VERIFIER_CONFIG
    )
    assert [f.problem for f in found] == ["refusal code not registered"]
    assert not lint_source(
        "key_authority.py",
        'def f():\n    return "authorized", "key_pinned"\n',
        refusal_codes.CODES,
        refusal_lint.VERIFIER_CONFIG,
    )


def test_an_exempt_function_nested_in_a_checked_one_leaves_its_labels_alone() -> None:
    source = (
        "def check():\n"
        "    def grade():\n"
        "        label = 'not_a_registered_code'\n"
        "        return label\n"
        "    return grade\n"
    )
    assert findings(source) == []


def test_the_dnssec_refusal_codes_of_the_key_authority_check_are_registered() -> None:
    """The ``dnssec_<reason>`` codes are values of one table, which the lint does not read as refusal positions."""
    import ast

    path = (
        Path(__file__).resolve().parents[2]
        / "agent-evidence-verify"
        / "src"
        / "agent_evidence_verify"
        / "key_authority.py"
    )
    table: Any = next(
        n.value
        for n in ast.parse(path.read_text(encoding="utf-8")).body
        if isinstance(n, ast.Assign)
        and any(getattr(t, "id", "") == "_DNSSEC_REFUSALS" for t in n.targets)
    )
    codes = {v.value for v in table.values}
    assert len(codes) == 19
    assert codes <= set(refusal_codes.CODES)


def test_the_receiver_policy_refusal_codes_are_registered_under_their_check() -> None:
    """A receiver built on these records refuses a request its route policy does not admit with one of two codes; a
    receiver in any language names the refusal by the same identifier."""
    for code in ("receiver_policy_denied", "receiver_agent_rule_missing"):
        entry = refusal_codes.lookup(code)
        assert entry.check == "receiver.policy"
        assert entry.uri == refusal_codes.REGISTRY + "/" + code


_PEER_AND_REQUEST_CODES = {
    "peer.certificate": ("peer_chain_malformed", "peer_not_an_svid", "peer_trust_domain_not_pinned",
                         "peer_bundle_not_scoped_for_role", "peer_chain_unverified",
                         "agent_certificate_not_the_registered_identity"),
    "peer.forwarded": ("peer_forwarded_malformed", "peer_forwarded_unpinned", "peer_forwarded_wrong_request",
                       "peer_forwarded_wrong_credentials", "peer_forwarded_stale", "peer_forwarded_replayed"),
    "peer.channel": ("peer_channel_not_authenticated",),
    "possession.proof": ("principal_cnf_not_the_proven_key",),
    "receiver.request": ("receiver_path_not_normal", "receiver_header_repeated", "receiver_authorization_malformed",
                         "receiver_reserved_header", "receiver_method_override", "receiver_body_too_large",
                         "receiver_request_malformed", "receiver_streaming_unsupported"),
    "gateway.request": ("credential_header_repeated",),
}  # fmt: skip
#: The checks whose every registered code the table names; ``possession.proof`` holds codes of other checks too.
_EXACT_CHECKS = frozenset(_PEER_AND_REQUEST_CODES) - {"possession.proof"}


def test_the_peer_certificate_and_request_form_codes_are_registered_under_their_checks() -> (
    None
):
    """A verifier of a peer's X.509-SVID, of a certificate chain a pinned proxy forwarded, and a receiver or gateway
    that reads a request's form each name a refusal by one identifier, whichever language it is written in."""
    for check, codes in _PEER_AND_REQUEST_CODES.items():
        for code in codes:
            entry = refusal_codes.lookup(code)
            assert entry.check == check
            assert entry.uri == refusal_codes.REGISTRY + "/" + code
            assert entry.meaning


def test_no_peer_or_request_form_code_is_registered_that_the_table_does_not_name() -> (
    None
):
    """The registry holds exactly the codes of the checks this table names: a code added to ``peer.*``,
    ``receiver.request`` or ``gateway.request`` without a test here is a code nobody judged."""
    table = {c for check in _EXACT_CHECKS for c in _PEER_AND_REQUEST_CODES[check]}
    held = {
        e.code
        for e in refusal_codes.CODES.values()
        if e.check.startswith("peer.") or e.check in _EXACT_CHECKS
    }
    assert held == table


def test_a_repeated_credential_header_has_one_code_for_each_reader_that_refuses_it() -> (
    None
):
    """The receiver and the gateway each refuse a repeated credential header before reading any credential, under
    their own check and with their own meaning, so a reader of a published refusal knows which of the two refused."""
    receiver = refusal_codes.lookup("receiver_header_repeated")
    gateway = refusal_codes.lookup("credential_header_repeated")
    assert (receiver.check, gateway.check) == ("receiver.request", "gateway.request")
    assert receiver.meaning != gateway.meaning


_RUNTIME_GATE_CODES = {
    "identity.principals": ("instance_certificate_malformed", "instance_certificate_untrusted",
                            "instance_key_not_confirmed", "instance_malformed", "instance_missing",
                            "instance_not_this_agent", "instance_outside_window", "principal_agent_not_active",
                            "principal_agent_not_autonomous", "principal_agent_not_registered",
                            "principal_agent_revoked", "principal_credential_unexpected", "principal_instance_missing",
                            "principal_instance_revoked", "principal_sponsor_departed",
                            "principal_standing_grant_revoked", "principals_need_act_chain",
                            "principals_one_token_under_two_token", "principals_session_not_the_instance_session",
                            "principals_two_tokens", "session_changed", "session_model_changed",
                            "principal_issuer_not_delegation", "token_act_invalid",
                            "token_authorization_details_invalid", "token_chain_mismatch", "token_claims_invalid",
                            "token_cnf_invalid", "token_dlg_invalid"),
    "gateway.admission": ("approval_unavailable", "arguments_not_bound", "binding_not_proven", "standing_grant_refused",
                          "token_tools_not_read", "token_tools_refused", "token_tools_unevaluable"),
    "approval.approver": ("approver_not_authenticated",),
    "approval.oidc": ("oidc_code_rejected", "token_outside_validity"),
    "mesh.permit": ("permit_authority_mismatch", "permit_effect_binding_malformed", "permit_effect_binding_missing",
                    "permit_epoch_unavailable", "permit_malformed", "permit_no_window_key", "permit_store_full",
                    "permit_store_rolled_back", "permit_window_refused"),
    "gateway.stamp": ("stamp_no_sponsor", "stamp_no_window_key", "stamp_sponsor_replaced"),
    "mesh.revocation": ("credential_rotated", "revocation_unevaluable"),
    "revocation.rotation": ("rotation_chain_fork", "rotation_chain_gap", "rotation_chain_malformed",
                            "rotation_chain_rollback", "rotation_chain_unverified", "rotation_notice_malformed",
                            "rotation_notice_past_hold", "rotation_notice_signer_not_a_root",
                            "rotation_notice_unverified", "rotation_notice_wrong_list"),
    "mesh.tool": ("data_rooted", "screen_held"),
    "mesh.provenance": ("call_not_derived",),
    "mesh.write": ("key_ambiguous", "key_bound_to_other_writer", "key_unbound", "store_name_not_canonical"),
    "mesh.read": ("reader_not_bound", "value_not_last_written", "value_unwritten", "writer_unattributed",
                  "writer_without_rule"),
    "rail.revoke": ("chain_hash_malformed", "chain_id_malformed", "chain_view_malformed", "revoke_already_tracked",
                    "revoke_not_for_mandate", "route_malformed", "route_not_private"),
    "rail.stablecoin": ("allowance_malformed", "allowance_not_compiled", "amount_invalid", "rail_fenced",
                        "recipient_not_allowed", "stamp_missing"),
    "rail.card": ("card_amount_invalid", "card_capture_not_admitted", "card_capture_over_hold",
                  "card_currency_mismatch", "card_network_failed", "card_over_mandate", "card_settled_is_final",
                  "card_stamp_missing", "card_unknown_authorization"),
}  # fmt: skip
_RUNTIME_GATE_CHECKS = frozenset(
    {
        "revocation.rotation",
        "gateway.admission",
        "approval.approver",
        "mesh.tool",
        "mesh.provenance",
        "mesh.write",
        "mesh.read",
        "rail.revoke",
        "rail.stablecoin",
        "rail.card",
    }
)
#: The condition each rail and store code refuses, as its raise site states it: a meaning that drops it fails here.
_RUNTIME_GATE_MEANINGS = {
    "store_name_not_canonical": ("printable ASCII", "300 characters", "write or read"),
    "reader_not_bound": ("writes are bound", "read binding", "withheld"),
    "value_unwritten": ("no write ran",),
    "value_not_last_written": ("not the one last written",),
    "writer_unattributed": ("checks delegation", "no principals"),
    "writer_without_rule": ("no rule for",),
    "route_malformed": ('"public" or "private:<relay>"',),
    "route_not_private": ("public pool", "front-run", "not allowed explicitly"),
    "chain_id_malformed": ("one token of visible ASCII",),
    "chain_hash_malformed": ("the chain answered", "0x and 64 hex digits"),
    "chain_view_malformed": ("head or finalized block", "whole number"),
    "revoke_not_for_mandate": ("not a revoke of the one mandate",),
    "revoke_already_tracked": ("already tracks another revoke", "has not reverted"),
    "allowance_malformed": ("exactly the approve arguments", "pauser"),
    "allowance_not_compiled": ("brokered", "only a compiled allowance"),
    "rail_fenced": ("revoke of the mandate was requested", "no new transfer"),
    "stamp_missing": ("actor stamp digest", "calldata"),
    "recipient_not_allowed": ("not one the allowance names", "before submitting"),
    "amount_invalid": ("canonical decimal string of base units", "before submitting"),
    "card_unknown_authorization": ("no hold under the authorization id",),
    "card_stamp_missing": ("actor stamp digest",),
    "card_amount_invalid": ("positive whole number of minor units", "2^53 - 1"),
    "card_currency_mismatch": ("three upper-case letters", "mandate's currency"),
    "card_over_mandate": ("above the mandate's cap",),
    "card_network_failed": ("network", "nothing changed"),
    "card_capture_not_admitted": ("not authorized and uncaptured",),
    "card_capture_over_hold": ("at most the hold's amount",),
    "card_settled_is_final": ("settled", "only from the network"),
}
#: Each runtime gate code's meaning, and each meaning this registry widened to more readers, word for word. A meaning
#: that drops a disjunct or turns an "or" into an "and" keeps every phrase pinned above, so only the whole text
#: holds it: a change to a published meaning is a change to this table too.
_RUNTIME_GATE_MEANING_TEXTS = {
    "jcs_refused": (
        "the record's bytes are not admitted as canonical JSON (the detail names the defect); verify_journal refuses "
        "a journal line and check_signed_record refuses one record"
    ),
    "allowance_malformed": (
        "an allowance does not hold exactly the approve arguments, or its pauser is not an address (the zero address "
        "names none)"
    ),
    "allowance_not_compiled": (
        "the rail is given a brokered capability result, or one with no allowance document, to install; it installs "
        "only a compiled allowance"
    ),
    "amount_invalid": (
        "the transfer's amount is not a canonical decimal string of base units (no sign, space or leading zero) "
        "within the token's 256-bit range; the rail refuses it before submitting"
    ),
    "authority_chain_violation": (
        "the authority-chain guard refuses the chain an action rests on: the router refuses a delivery whose grant "
        "chain crosses a data role, and the tool gate refuses a tool call whose chain the guard refuses"
    ),
    "call_not_derived": "a tool call or message is not the one an accepted action of the agent named",
    "card_amount_invalid": "an authorization's amount is not a positive whole number of minor units at most 2^53 - 1",
    "card_capture_not_admitted": (
        "a capture is asked of a hold that is not authorized and uncaptured: it is void-pending, voided or already "
        "captured"
    ),
    "card_capture_over_hold": (
        "a capture amount is not a positive whole number of minor units at most the hold's amount"
    ),
    "card_currency_mismatch": (
        "an authorization's currency is not three upper-case letters, or is not the mandate's currency"
    ),
    "card_network_failed": (
        "the card network's authorize or capture call failed; no hold or capture is assumed and nothing changed"
    ),
    "card_over_mandate": "an authorization's amount is above the mandate's cap",
    "card_settled_is_final": (
        "the proxy is asked to reverse a settled card payment; a reversal comes only from the network, as a new "
        "linked event"
    ),
    "card_stamp_missing": (
        "an authorization does not carry the actor stamp digest (64 lower-case hex digits) for the network's metadata"
    ),
    "card_unknown_authorization": "the card proxy holds no hold under the authorization id named",
    "chain_hash_malformed": (
        "a block hash the chain answered the revoke adapter (in its view, an ancestor read, a receipt or a transfer) "
        "is not 0x and 64 hex digits, so it is read as neither a match nor a reorg"
    ),
    "chain_id_malformed": "the chain id the revoke adapter is given is not one token of visible ASCII",
    "chain_view_malformed": (
        "the chain's view names a head or finalized block whose height is not a whole number of zero or more"
    ),
    "credential_rotated": "the credential was issued at or before a rotation of its subject, so it is the replaced one",
    "data_rooted": "the authority chain of a tool call crosses a data role, so data and not a principal asked for it",
    "instance_certificate_malformed": (
        "the instance certificate header is not base64url JSON within the size bound, or the certificate it carries "
        "is malformed"
    ),
    "instance_certificate_untrusted": (
        "the instance certificate is not signed by a lifecycle authority the tenant pins, or the tenant pins none"
    ),
    "instance_key_not_confirmed": "the agent token does not confirm the key the instance certificate certifies",
    "instance_malformed": "a decision record's instance member is not exactly the instance format",
    "instance_missing": (
        "a decision record names no instance where the tenant pins a lifecycle authority or the block names a "
        "standing grant"
    ),
    "instance_not_this_agent": (
        "the instance certificate certifies another agent than the one the request authenticates as"
    ),
    "instance_outside_window": "the call's instant is outside the instance certificate's validity window",
    "key_ambiguous": "the run's key binding binds the written key to two agents",
    "key_bound_to_other_writer": "the run's key binding binds the written key to another agent than the writer",
    "key_unbound": "the run's key binding binds the written key to no agent of the mesh",
    "permit_authority_mismatch": "the permit names another authority root than the one that certified its window key",
    "permit_effect_binding_malformed": "an effect permit's effect binding is not exactly the format",
    "permit_effect_binding_missing": "an effect is presented with a permit that binds no effect",
    "permit_epoch_unavailable": "the current revocation epoch of the effect's subjects cannot be read",
    "permit_malformed": "the permit is not an object with claims",
    "permit_no_window_key": "no window key covers the instant a permit would be issued",
    "permit_store_full": "the permit store holds only live spends and cannot record the permit",
    "permit_store_rolled_back": "the permit store is behind its anchor, so the permit's spend cannot be trusted",
    "permit_window_refused": (
        "the permit's window certificate does not verify under a pinned authority root at its issue instant"
    ),
    "principal_agent_not_active": "the agent's registry entry is not active",
    "principal_agent_not_autonomous": (
        "an autonomous request names an agent the registry does not allow to run autonomously"
    ),
    "principal_agent_not_registered": "the agent the credential names is not in the agent registry",
    "principal_agent_revoked": "the agent is revoked",
    "principal_credential_unexpected": (
        "a request carries a sponsor credential where the sponsor comes from the registry"
    ),
    "principal_instance_missing": (
        "a request presents no instance certificate where the tenant pins a lifecycle authority or the request names "
        "a session"
    ),
    "principal_instance_revoked": "the key of the instance that sent the request is revoked",
    "principal_sponsor_departed": "the sponsor the call answers to has departed or is revoked",
    "principal_standing_grant_revoked": "the agent's standing grant, or the grant root that signed it, is revoked",
    "principals_differ_from_permit": (
        "a later record of a permit names other parties than the allow it rests on; the mesh write gate refuses with "
        "it a write whose verified principals are another agent's, or whose permit binds other principals than the "
        "ones verified for the write"
    ),
    "principals_missing": (
        "principals are missing where a reader requires them: the decision record writer refuses to sign, and the "
        "decision record reader refuses to read, a decision record that carries no principals block where the "
        "identity profile requires one; the gateway's call stage refuses, on a tenant that checks identity, a call "
        "that carries no verified principals; the deferred-work dispatch refuses, on a worker that pins a principals "
        "gate, deferred work that carries no principals; and the mesh write gate refuses, on a run that checks "
        "delegation, an agent's write that names no verified principals"
    ),
    "principals_need_act_chain": (
        "under the strict profile, the user token carries no act claim, the RFC 8693 delegation chain"
    ),
    "principals_one_token_under_two_token": (
        "under two-token presentation the user and the agent present the same token"
    ),
    "principals_session_not_the_instance_session": (
        "the session the request names is not the session its instance certificate certifies"
    ),
    "principals_two_tokens": "a one-token request also carries a separate agent token",
    "rail_fenced": "a revoke of the mandate was requested, so the rail submits no new transfer",
    "reader_not_bound": (
        "on a run whose writes are bound, an agent of the run reads a store the read binding does not name it for, so "
        "the value is withheld"
    ),
    "recipient_not_allowed": (
        "the transfer's recipient is not one the allowance names; the rail refuses it before submitting"
    ),
    "revocation_unevaluable": "no revocation list has been proved in force recently enough to judge the work",
    "revoke_already_tracked": (
        "the revoke adapter already tracks another revoke of its mandate, and that revoke is included or has not "
        "reverted in a block the chain's head holds"
    ),
    "revoke_not_for_mandate": (
        "the transaction handed to the revoke adapter is not a revoke of the one mandate the adapter tracks"
    ),
    "rotation_chain_fork": "a served rotation chain holds another notice at the sequence the reader already holds",
    "rotation_chain_gap": (
        "a served rotation chain skips a sequence number, or a notice does not name its predecessor's digest"
    ),
    "rotation_chain_malformed": "the served rotations are not an array of signed notices",
    "rotation_chain_rollback": "a served rotation chain ends before the notice the reader already holds",
    "rotation_chain_unverified": "a notice of a served rotation chain is refused, so the whole chain is",
    "rotation_notice_malformed": "a rotation notice is not exactly the format",
    "rotation_notice_past_hold": "a rotation notice arrives after its hold has passed, so the fence does not take it",
    "rotation_notice_signer_not_a_root": "a rotation notice is not signed by a pinned root",
    "rotation_notice_unverified": "a rotation notice's signature does not verify",
    "rotation_notice_wrong_list": "a rotation notice names another revocation list than the one the reader holds",
    "route_malformed": (
        "a revoke's submission route is not exactly \"public\" or \"private:<relay>\" with one lower-case relay token"
    ),
    "route_not_private": (
        "the revoke adapter is set to send the revoke through the public pool, where it can be front-run, and the "
        "public route was not allowed explicitly"
    ),
    "screen_held": "a result screen held the tool's output, so it is not delivered",
    "session_changed": "an MCP session already bound to one certified session presents another",
    "session_model_changed": (
        "a certified session presents another model than the one it first ran; the gateway's identity gate refuses "
        "the call, and the lifecycle authority refuses to certify the session"
    ),
    "stamp_missing": "a transfer does not carry the actor stamp digest (64 lower-case hex digits) for its calldata",
    "stamp_no_sponsor": "an autonomous stamp or release names no sponsor the agent answers to",
    "stamp_no_window_key": (
        "no window key covers the instant the release would be stamped, so nothing is stamped or released"
    ),
    "stamp_sponsor_replaced": "the stamp names another sponsor than the one the request arrived for",
    "store_name_not_canonical": (
        "a write or read names a store the journal cannot state exactly: the name is empty, holds a character outside "
        "printable ASCII, or is longer than 300 characters"
    ),
    "value_not_last_written": "the value read back is not the one last written to that store key",
    "value_unwritten": "a value is read back from a store key no write ran to",
    "writer_unattributed": (
        "on a run that checks delegation, the value read back was written by an agent whose write named no principals"
    ),
    "writer_without_rule": "the value read back was written by an agent the reader has no rule for",
    # the gateway's token authority (a delegated token and the tool bound it carries), its admission stages and the
    # approver's sign-in
    "approval_unavailable": "the call needs an approval and the gateway has no approver channel configured to ask for one",
    "approver_not_authenticated": (
        "the one approving is not authenticated as the approver the approval names: not a listed approver, without "
        "the passkey or identity-provider principal the approval needs, or signed in or signed for as another"
    ),
    "arguments_not_bound": (
        "the request's proof of possession binds its key but not its body, and the tool is not read-only, so the "
        "arguments could change in transit"
    ),
    "binding_not_proven": (
        "a one-token or strict tenant admits no call that reaches admission without a proven possession binding"
    ),
    "oidc_code_rejected": (
        "the identity provider's token endpoint refused the approver's authorization code or answered without an "
        "identity token"
    ),
    "principal_issuer_not_delegation": (
        "a one-token request presents a token from an issuer the tenant does not pin as a delegation issuer"
    ),
    "standing_grant_refused": (
        "an autonomous call is outside the agent's standing grant: the grant does not name the tool or does not "
        "admit its arguments; the detail is the grant rule's reason"
    ),
    "token_act_invalid": (
        "the delegated token's act claim is not a chain of actors that each name a sub, or its current actor is not "
        "the token's client"
    ),
    "token_authorization_details_invalid": (
        "the token's authorization_details claim is not exactly one probity_tools entry whose tools are a valid grant "
        "tool map, or a delegated token carries no such entry"
    ),
    "token_chain_mismatch": (
        "the delegated token's chain digest does not recompute from its claims or is not its last epoch, or its "
        "parent is not the epoch before it"
    ),
    "token_claims_invalid": "the delegated token's aud claim is not a list or its client_id claim is not a string",
    "token_cnf_invalid": "the delegated token's cnf claim does not name a jkt key thumbprint",
    "token_dlg_invalid": (
        "the delegated token's dlg claim is not exactly parent, depth, max_depth, chain and epochs, with one epoch "
        "more than its depth"
    ),
    "token_outside_validity": (
        "the approver's identity token is outside its validity window, from iat to exp, by more than the clock "
        "allowance"
    ),
    "token_tools_not_read": (
        "on a tenant that checks identity, a call reaches the token tools stage with the tool bounds of its tokens "
        "never read"
    ),
    "token_tools_refused": (
        "a tool bound that a token of the request carries does not admit the call, or does not admit the arguments "
        "an evaluator rewrote; the detail is the grant rule's reason"
    ),
    "token_tools_unevaluable": (
        "checking the call against a token's tool bound raised an error, so the call is refused and never admitted"
    ),
    "journal_line_unreadable": (
        "a whole line of the journal after the last line this writer admitted does not parse as a signed statement, "
        "its seq is not one more than the line before or its prev not that line's SHA-256, or its erases member is "
        "not one the writer admits; Journal.head, Journal.append, Journal.gap, Journal.checkpoint, Journal.erase and "
        "Journal.finish_erasures raise it and witness.LagGate returns it, nothing is written (Journal.finish_erasures "
        "first destroys the keys the admitted lines erase), and every later call refuses the same way until the "
        "bytes are resolved"
    ),
}  # fmt: skip


def test_the_runtime_gate_codes_are_registered_under_their_checks() -> None:
    """The gateway's identity, permit, stamp and revocation gates, its admission stages (the token tool bound, the
    possession binding, the standing grant, the approval channel) and its approver sign-in, and the mesh's tool,
    provenance and write gates name each public refusal by one registered identifier."""
    for check, codes in _RUNTIME_GATE_CODES.items():
        for code in codes:
            entry = refusal_codes.lookup(code)
            assert entry.check == check
            assert entry.uri == refusal_codes.REGISTRY + "/" + code
            assert entry.meaning


def test_no_rotation_or_mesh_gate_code_is_registered_that_the_table_does_not_name() -> (
    None
):
    """The checks the runtime gates opened hold exactly the codes of the table: a code added to one of them without a
    test here is a code nobody judged."""
    table = {c for check in _RUNTIME_GATE_CHECKS for c in _RUNTIME_GATE_CODES[check]}
    held = {
        e.code for e in refusal_codes.CODES.values() if e.check in _RUNTIME_GATE_CHECKS
    }
    assert held == table


def test_a_session_that_changed_model_has_one_code_for_both_readers_that_refuse_it() -> (
    None
):
    """The gateway's identity gate refuses a call whose certified session presents another model, and the lifecycle
    authority refuses to certify that session: both name one code, whose meaning names both readers."""
    meaning = refusal_codes.lookup("session_model_changed").meaning
    assert "identity gate" in meaning
    assert "lifecycle authority" in meaning


@pytest.mark.parametrize("code", sorted(_RUNTIME_GATE_MEANINGS))
def test_each_rail_and_store_code_means_what_its_raise_site_refuses(code: str) -> None:
    """Each rail and store code's meaning states the condition its raise site refuses, not only its check."""
    meaning = refusal_codes.lookup(code).meaning
    for phrase in _RUNTIME_GATE_MEANINGS[code]:
        assert phrase in meaning, (code, phrase)


def test_every_rail_and_store_code_has_its_meaning_pinned() -> None:
    """A code added to a rail check or to the store checks without a pinned meaning is a meaning nobody judged."""
    added = {c for check in ("mesh.read", "rail.revoke", "rail.stablecoin", "rail.card")
             for c in _RUNTIME_GATE_CODES[check]} | {"store_name_not_canonical"}  # fmt: skip
    assert added == set(_RUNTIME_GATE_MEANINGS)


#: Each registered code that more than one reader refuses under, with its check and every reader its meaning names.
_REFUSING_READERS = {
    "principals_missing": ("identity.principals", ("decision record writer", "decision record reader",
                                                   "gateway's call stage", "deferred-work dispatch",
                                                   "mesh write gate")),
    "principals_differ_from_permit": ("journal.verify", ("later record of a permit", "mesh write gate")),
    "authority_chain_violation": ("mesh.route", ("router refuses a delivery", "tool gate refuses a tool call")),
    "jcs_refused": ("journal.verify", ("verify_journal", "check_signed_record")),
    "journal_line_unreadable": ("journal.append", ("Journal.head", "Journal.append", "Journal.gap",
                                                   "Journal.checkpoint", "Journal.erase", "Journal.finish_erasures",
                                                   "LagGate")),
}  # fmt: skip

_JOURNAL_APPEND_INADMISSIBLE = (
    "the line this call would write is not JSON the package's reader admits (the detail names the jcs-admit defect: "
    "NaN, a lone surrogate, a number no double holds, nesting or size past the limit); nothing was written"
)


def test_journal_line_unreadable_meaning_names_every_raiser() -> None:
    """The journal's cached head refuses a whole line it cannot admit from every caller that reads it, and the writer
    refuses a line no reader admits: both codes are the append check's, and each meaning is pinned word for word."""
    entry = refusal_codes.lookup("journal_line_unreadable")
    assert entry.check == "journal.append"
    for raiser in ("Journal.head", "Journal.append", "Journal.gap", "Journal.checkpoint", "witness.LagGate"):
        assert raiser in entry.meaning, raiser
    assert entry.meaning == _RUNTIME_GATE_MEANING_TEXTS["journal_line_unreadable"]
    inadmissible = refusal_codes.lookup("journal_append_inadmissible")
    assert (inadmissible.check, inadmissible.meaning) == ("journal.append", _JOURNAL_APPEND_INADMISSIBLE)


def test_jcs_refused_meaning_names_both_of_its_readers() -> None:
    """jcs_refused is refused by verify_journal for a journal line and by check_signed_record for one record, so its
    meaning names both and its check stays journal.verify."""
    entry = refusal_codes.lookup("jcs_refused")
    assert entry.check == "journal.verify"
    for reader in ("verify_journal", "check_signed_record"):
        assert reader in entry.meaning, reader


@pytest.mark.parametrize("code", sorted(_RUNTIME_GATE_MEANING_TEXTS))
def test_each_runtime_gate_meaning_is_its_pinned_text_word_for_word(code: str) -> None:
    """A published meaning is exactly the text pinned for it: a narrowed, widened or reworded meaning fails here."""
    assert refusal_codes.lookup(code).meaning == _RUNTIME_GATE_MEANING_TEXTS[code]


def test_every_runtime_gate_and_widened_code_has_its_whole_meaning_pinned() -> None:
    """A runtime gate code, or a code widened to another reader, whose meaning is not pinned word for word is a
    meaning nobody judged."""
    table = {c for codes in _RUNTIME_GATE_CODES.values() for c in codes}
    assert table | set(_REFUSING_READERS) == set(_RUNTIME_GATE_MEANING_TEXTS)


@pytest.mark.parametrize("code", ["amount_invalid", "recipient_not_allowed"])
def test_a_stablecoin_refusal_speaks_for_the_rail_not_the_contract(code: str) -> None:
    """The rail refuses a malformed amount or a recipient the allowance does not name before it submits the transfer.
    A reason the chain's contract writes in a receipt is not a refusal code, so neither meaning speaks for it."""
    meaning = refusal_codes.lookup(code).meaning
    assert "before submitting" in meaning
    assert "contract" not in meaning


@pytest.mark.parametrize("code", sorted(_REFUSING_READERS))
def test_a_code_several_readers_refuse_names_every_reader(code: str) -> None:
    """A code that several readers refuse under keeps its check, and its meaning names every one of them, so a reader
    of a published refusal knows which of them may have refused."""
    check, readers = _REFUSING_READERS[code]
    entry = refusal_codes.lookup(code)
    assert entry.check == check
    for reader in readers:
        assert reader in entry.meaning, (code, reader)


_PASSPORT_CODES = {
    "passport.check": ("passport_check_age_invalid", "passport_check_body_invalid",
                       "passport_check_evaluated_in_future", "passport_check_identity_unresolved",
                       "passport_check_irreversible_reuse", "passport_check_issuer_mismatch",
                       "passport_check_not_reusable", "passport_check_observation_invalid",
                       "passport_check_revision_below_floor", "passport_check_revision_withdrawn",
                       "passport_check_revoked", "passport_check_scope_entry", "passport_check_stale",
                       "passport_check_status_not_ok", "passport_check_subject_mismatch", "passport_check_superseded",
                       "passport_check_unanswered"),
    "passport.receipt": ("passport_receipt_action_mismatch", "passport_receipt_decision_mismatch",
                         "passport_receipt_malformed", "passport_receipt_proceed_unsupported",
                         "passport_receipt_signature_unverified", "passport_receipt_type_unexpected"),
    "passport.stake": ("passport_signer_stake_exceeds_policy", "passport_signer_stake_mismatch",
                       "passport_signer_stake_undetermined", "passport_signer_stake_value_unknown"),
}  # fmt: skip


def test_the_passport_check_and_receipt_hold_exactly_their_codes() -> None:
    """The passport check predicate and its receipt reader each name a refusal by one of their own registered codes,
    and the retired clock-order code is gone (an observation out of order is ``passport_check_observation_invalid``)."""
    for check, codes in _PASSPORT_CODES.items():
        held = {e.code for e in refusal_codes.CODES.values() if e.check == check}
        assert held == set(codes)
    assert not refusal_codes.is_registered("passport_check_clock_order")


_HEAD_MEANINGS = {
    "revocation_head_shape": "a revocation head is not exactly the format",
    "revocation_head_signer_not_a_root":
        "a revocation head is signed by a key that is not a root of the state it is judged against",
    "revocation_head_signature_unverified":
        "a revocation head's signature does not verify under its issuer key and the head domain",
    "revocation_head_from_future": "a revocation head was issued more than the clock skew after the reader's time",
    "revocation_head_other_chain": "a revocation head names another chain of lists than the one the reader pins",
    "revocation_head_fork": "a revocation head names the state's seq with another digest",
    "revocation_head_behind": "a revocation head names a later list than the state holds",
    "revocation_head_stale": "a revocation head names an earlier list than the state holds",
    "revocation_head_expired":
        "the reader's time plus the clock skew is at or past the end of the revocation head's window",
}


def test_the_revocation_head_codes_are_registered_under_their_check() -> None:
    from probity_records import revocation

    assert revocation.HEAD_REFUSAL_CODES == tuple(_HEAD_MEANINGS)
    assert revocation.HEAD_OUTCOMES == ("current", "behind", "stale", "fork", "expired", "other_chain", "unverified")
    for code, meaning in _HEAD_MEANINGS.items():
        entry = refusal_codes.lookup(code)
        assert (entry.check, entry.meaning) == ("revocation.head", meaning), code
        assert entry.uri == refusal_codes.REGISTRY + "/" + code
    assert {e.code for e in refusal_codes.CODES.values() if e.check == "revocation.head"} == set(_HEAD_MEANINGS)
    query = refusal_codes.lookup("unknown_revocation_kind")
    assert (query.check, query.meaning) == (
        "revocation.query", "a revocation query names a subject kind the list format does not define")


#: The eleven codes of the sealed-value and erasure item. Each is registered if and only if a module of this package
#: raises or reports it: a registered code nothing raises, and a raised code not registered, both fail.
_SEALED_ITEM_CODES = ("subject_key_destroyed", "subject_key_unknown", "subject_keys_unavailable",
                      "sealed_value_refused", "journal_predicate_reserved_member", "subject_keys_inside_journal",
                      "sealed_not_opened", "subject_key_destroyed_without_erasure", "erasure_refused",
                      "erasure_incomplete", "erasure_proof_marker_too_short")  # fmt: skip
#: Code and the module that first raises it, one row added by the change that first raises the code, never removed.
_SEALED_ITEM_RAISED_BY = {
    "subject_key_destroyed": "sealed",
    "subject_key_unknown": "sealed",
    "subject_keys_unavailable": "sealed",
    "sealed_value_refused": "sealed",
    "journal_predicate_reserved_member": "journal",
    "subject_keys_inside_journal": "journal",
    "sealed_not_opened": "sealed",
    "subject_key_destroyed_without_erasure": "sealed",
}


def _codes_in(module: Path) -> set[str]:
    """The codes a module's code spells: a string constant that is the code, or that leads with ``<code>:``. A string
    that is a statement of its own (a docstring, or text left as a note) raises and reports nothing, so it never
    counts."""
    tree = ast.parse(module.read_text(encoding="utf-8"))
    notes = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in notes:
            found |= {c for c in _SEALED_ITEM_CODES if node.value == c or node.value.startswith(c + ":")}
    return found


def test_a_code_named_only_in_a_docstring_or_a_note_is_not_raised(tmp_path: Path) -> None:
    module = tmp_path / "planted.py"
    module.write_text('"""erasure_incomplete"""\n'
                      'UNKNOWN = "subject_key_unknown"\n'
                      'def f(x):\n'
                      '    """erasure_proof_marker_too_short: named in a docstring only"""\n'
                      '    "sealed_not_opened: a note, not a report"\n'
                      '    raise ValueError(f"erasure_refused: {x}")\n')  # fmt: skip
    assert _codes_in(module) == {"subject_key_unknown", "erasure_refused"}


def test_each_sealed_value_and_erasure_code_is_registered_iff_a_module_raises_it() -> None:
    src = Path(refusal_lint.__file__).parent
    registered = {entry["code"] for entry in REGISTRY["codes"]}
    by_module = {p.stem: _codes_in(p) for p in sorted(src.glob("*.py"))}
    for code, module in _SEALED_ITEM_RAISED_BY.items():
        assert code in registered, f"{code} is not registered"
        assert code in by_module.get(module, set()), f"{code} is not raised by {module}"
    raised: set[str] = set().union(*by_module.values())
    for code in _SEALED_ITEM_CODES:
        assert (code in registered) == (code in raised), f"{code}: registered {code in registered}, raised {code in raised}"


#: The check of each sealed-value code raised so far, and every reader its meaning names. The reserved-member code is
#: the writer's; the three key store answers are the store's, which verify_journal relays once per subject; the codes
#: only verify_journal reports, sealed_value_refused among them, are its.
_SEALED_ITEM_CHECKS = {
    "subject_key_destroyed": ("sealed.keys", ("key store",)),
    "subject_key_unknown": ("sealed.keys", ("key store", "verify_journal")),
    "subject_keys_unavailable": ("sealed.keys", ("key store", "verify_journal")),
    "sealed_value_refused": ("journal.verify", ("Journal.append", "verify_journal")),
    "journal_predicate_reserved_member": ("journal.append", ()),
    "subject_keys_inside_journal": ("journal.append", ()),
    "sealed_not_opened": ("journal.verify", ("verify_journal",)),
    "subject_key_destroyed_without_erasure": ("journal.verify", ()),
}  # fmt: skip


@pytest.mark.parametrize("code", sorted(_SEALED_ITEM_CHECKS))
def test_each_sealed_value_code_names_its_check_and_every_reader(code: str) -> None:
    check, readers = _SEALED_ITEM_CHECKS[code]
    entry = refusal_codes.lookup(code)
    assert entry.check == check
    for reader in readers:
        assert reader in entry.meaning, (code, reader)


#: The erase line's two codes: the module that raises or reports each, its check, every reader its meaning names, and
#: for erasure_refused every detail it carries.
_ERASE_LINE_CODES = {
    "erasure_refused": ("sealed", "journal.erase", ("Journal.erase", "verify_journal", "handles_malformed",
                                                    "checked_type", "subject_keys_absent", "subject_already_erased",
                                                    "subject_key_destroyed", "subject_key_unknown",
                                                    "subject_keys_unavailable", "erases_malformed",
                                                    "Journal.finish_erasures", "erase_unverified")),
    "erasure_incomplete": ("sealed", "journal.verify", ("verify_journal", "Journal.finish_erasures")),
}  # fmt: skip


def test_erasure_refused_and_erasure_incomplete_are_registered_iff_raised_and_name_their_readers() -> None:
    src = Path(refusal_lint.__file__).parent
    by_module = {p.stem: _codes_in(p) for p in sorted(src.glob("*.py"))}
    registered = {entry["code"] for entry in REGISTRY["codes"]}
    raised: set[str] = set().union(*by_module.values())
    for code, (module, check, named) in _ERASE_LINE_CODES.items():
        assert code in registered and code in raised, code
        assert code in by_module[module], f"{code} is not raised by {module}"
        entry = refusal_codes.lookup(code)
        assert entry.check == check
        for text in named:
            assert text in entry.meaning, (code, text)
    unreadable = refusal_codes.lookup("journal_line_unreadable").meaning
    for reader in ("Journal.erase", "Journal.finish_erasures"):
        assert reader in unreadable, reader

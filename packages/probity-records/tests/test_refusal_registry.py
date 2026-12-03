"""The refusal-code registry and the lint that holds every check to it."""

from __future__ import annotations

import copy
import json
from importlib import resources
from pathlib import Path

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
    table = next(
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
                            "principals_two_tokens", "session_changed", "session_model_changed"),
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
    "recipient_not_allowed": ("not one the allowance names", "contract reverts"),
    "amount_invalid": ("canonical decimal string of base units", "contract reverts"),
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


def test_the_runtime_gate_codes_are_registered_under_their_checks() -> None:
    """The gateway's identity, permit, stamp and revocation gates and the mesh's tool, provenance and write gates name
    each public refusal by one registered identifier."""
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


@pytest.mark.parametrize(
    ("code", "check", "first", "second"),
    [
        ("principals_missing", "identity.principals", "decision record", "mesh write gate"),
        ("principals_differ_from_permit", "journal.verify", "later record of a permit", "mesh write gate"),
        ("authority_chain_violation", "mesh.route", "router refuses a delivery", "tool gate refuses a tool call"),
    ],
)  # fmt: skip
def test_a_code_with_two_refusing_readers_names_both(
    code: str, check: str, first: str, second: str
) -> None:
    """A code that two readers refuse under keeps its check, and its meaning names both readers, so a reader of a
    published refusal knows either may have refused."""
    entry = refusal_codes.lookup(code)
    assert entry.check == check
    assert first in entry.meaning
    assert second in entry.meaning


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
}  # fmt: skip


def test_the_passport_check_and_receipt_hold_exactly_their_codes() -> None:
    """The passport check predicate and its receipt reader each name a refusal by one of their own registered codes,
    and the retired clock-order code is gone (an observation out of order is ``passport_check_observation_invalid``)."""
    for check, codes in _PASSPORT_CODES.items():
        held = {e.code for e in refusal_codes.CODES.values() if e.check == check}
        assert held == set(codes)
    assert not refusal_codes.is_registered("passport_check_clock_order")

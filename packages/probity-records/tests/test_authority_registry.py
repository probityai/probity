"""The conformance registry's proof format: the declared vectors, and the inputs a verifier must refuse beside them."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from probity_records import authority_registry as ar
from probity_records import authority_registry_vectors as av
from probity_records import refusal_codes, witness
from probity_records.core import canonical

VECTORS = json.loads((Path(__file__).resolve().parents[1] / "vectors" / "shared" / "authority_registry.json")
                     .read_text(encoding="utf-8"))
T0, T1 = ar.parse_time(av.T_MIN), ar.parse_time(av.T_MAX)
OPS = {av._kid(av.OPERATOR): av._raw(av.OPERATOR)}


def run(inp: dict[str, Any]) -> ar.Verdict:
    pinned = None
    if inp["pinned"]:
        p = inp["pinned"]
        pinned = witness.Checkpoint(p["origin"], p["size"], base64.b64decode(p["root"]))
    return ar.verify(canonical(inp["bundle"]), policy=inp["policy"], trust_root=inp["trust_root"],
                     operator_keys={k: base64.b64decode(v) for k, v in inp["operator_keys"].items()}, pinned=pinned,
                     t_min=ar.parse_time(inp["t_min"]), t_max=ar.parse_time(inp["t_max"]), require=inp["require"])


def verify(bundle: dict[str, Any], **kw: Any) -> ar.Verdict:
    args: dict[str, Any] = {"policy": av.policy(), "trust_root": av.trust_root(), "operator_keys": OPS,
                            "t_min": T0, "t_max": T1, "require": "in_force" if "log" in bundle else "published"}
    args.update(kw)
    return ar.verify(canonical(bundle), **args)


def code_of(bundle: dict[str, Any], **kw: Any) -> str:
    with pytest.raises(ar.AuthorityRegistryError) as info:
        verify(bundle, **kw)
    return info.value.code


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_each_vector_passes_or_fails_as_declared(vector: dict[str, Any]) -> None:
    expected = vector["expected"]
    if expected["verdict"] == "pass":
        assert run(vector["input"]).grade == expected["grade"]
    else:
        with pytest.raises(ar.AuthorityRegistryError) as info:
            run(vector["input"])
        assert info.value.code == expected["code"]


def test_the_vectors_are_the_generators_output_and_cover_both_verdicts() -> None:
    assert json.loads(json.dumps(av.vectors())) == VECTORS
    assert len(VECTORS) == 39
    assert {v["expected"]["verdict"] for v in VECTORS} == {"pass", "fail"}
    assert all(refusal_codes.is_registered(v["expected"]["code"]) for v in VECTORS if "code" in v["expected"])


def test_a_full_log_verdict_names_withdrawals_replays_and_ignored_leaves() -> None:
    gw, tool = av.listing("gw"), av.listing("tool")
    late = av.withdrawal(gw, av.GW, effective_from="2026-11-25T00:00:00Z")
    verdict = verify(av.bundle([gw, tool, gw, late], 0))
    assert verdict.grade == ar.GRADE_IN_FORCE
    assert verdict.in_force_until == "2026-11-25T00:00:00Z"
    assert verdict.withdrawals[0]["signed_by"] == av._kid(av.GW) and verdict.withdrawals[0]["index"] == 3
    assert verdict.ignored == ((2, "listing_replayed"),)
    assert verdict.size == 4 and verdict.origin == av.ORIGIN and verdict.cosigned_by == ("w1", "w2")
    assert any("reason and date" in t for t in verdict.testimony)


def test_published_grade_keeps_the_lifecycle_as_testimony() -> None:
    verdict = verify(av.bundle([av.listing("gw")], 0, full=False))
    assert verdict.grade == ar.GRADE_PUBLISHED and verdict.withdrawals == ()
    assert verdict.testimony[0].startswith("withdrawal and supersession")


def test_a_key_compromise_ends_every_listing_of_the_key_and_silences_the_key() -> None:
    gw = av.listing("gw")
    gw2 = av.listing("gw", supersedes=av.sdigest(gw), valid_from="2026-11-25T00:00:00Z",
                     version="2.0.0")
    compromise = av.withdrawal(gw2, av.OPERATOR, reason="key_compromise", effective_from="2026-11-10T00:00:00Z")
    after = av.withdrawal(gw, av.GW, effective_from="2026-12-20T00:00:00Z")  # signed by the key after compromise
    state = ar.replay([gw, gw2, compromise, after], av.ORIGIN, OPS)
    assert state.ignored == [(3, "withdrawal_signer_unauthorized")]
    assert code_of(av.bundle([gw, gw2, compromise], 0)) == "listing_withdrawn"


def test_withdrawals_that_cannot_take_effect_are_listed() -> None:
    gw = av.listing("gw")
    early = av.withdrawal(gw, av.OPERATOR)  # placed before its target
    forged = av.withdrawal(gw, av.STRANGER)
    state = ar.replay([early, gw, forged, b"not json"], av.ORIGIN, OPS)
    assert state.ignored == [(0, "withdrawal_target_unknown"), (2, "withdrawal_signer_unauthorized"),
                             (3, "registry_envelope_noncanonical")]


def _env(leaf: bytes) -> dict[str, Any]:
    return json.loads(leaf)


def _leaf(env: dict[str, Any]) -> bytes:
    return ar.leaf_bytes(env)


def _mutations() -> list[tuple[str, bytes]]:
    gw = av.listing("gw")
    out = []
    env = _env(gw); env["extra"] = 1; out.append(("extra member", _leaf(env)))
    env = _env(gw); env["signatures"].append(dict(env["signatures"][0])); out.append(("two signatures", _leaf(env)))
    env = _env(gw); env["signatures"][0]["keyid"] = env["signatures"][0]["keyid"].upper()
    out.append(("uppercase keyid", _leaf(env)))
    env = _env(gw); env["signatures"][0]["sig"] = env["signatures"][0]["sig"].rstrip("=")
    out.append(("unpadded sig", _leaf(env)))
    env = _env(gw); env["payload"] += "\n"; out.append(("payload with a newline", _leaf(env)))
    env = _env(gw)
    sig = bytearray(base64.b64decode(env["signatures"][0]["sig"]))
    s = (int.from_bytes(sig[32:], "little") + ar.ED25519_ORDER).to_bytes(32, "little")
    env["signatures"][0]["sig"] = base64.b64encode(bytes(sig[:32]) + s).decode()
    out.append(("S plus the group order", _leaf(env)))
    out.append(("spaced JSON", json.dumps(_env(gw), indent=1).encode()))
    return out


@pytest.mark.parametrize(("name", "leaf"), _mutations(), ids=[m[0] for m in _mutations()])
def test_an_envelope_outside_its_one_spelling_is_refused(name: str, leaf: bytes) -> None:
    assert code_of(av.bundle([leaf, av.listing("tool")], 0, full=False)) == "registry_envelope_noncanonical"
    assert ar.replay([leaf], av.ORIGIN, OPS).ignored == [(0, "registry_envelope_noncanonical")]


def test_the_inclusion_leaf_must_be_a_readable_listing() -> None:
    gw = av.listing("gw")
    assert code_of(av.bundle([gw, av.withdrawal(gw, av.GW)], 1, full=False)) == "listing_not_a_listing"
    other_type = ar.leaf_bytes({**_env(gw), "payloadType": "application/vnd.in-toto+json"})
    assert code_of(av.bundle([other_type], 0, full=False)) == "registry_statement_malformed"
    assert code_of(av.bundle([av.unknown_statement(av.GW)], 0, full=False)) == "registry_statement_unknown"
    assert ar.replay([other_type], av.ORIGIN, OPS).ignored == [(0, "registry_statement_malformed")]


def _statement_leaf(statement: dict[str, Any], key: Any = av.GW) -> bytes:
    return ar.leaf_bytes(ar.envelope(statement, key, av._raw(key)))


def _listing_statement() -> dict[str, Any]:
    env = _env(av.listing("gw"))
    return json.loads(base64.b64decode(env["payload"]))


@pytest.mark.parametrize("change", [
    {"extra": 1}, {"valid_until": "2026-10-01T00:00:00Z"}, {"supersedes": "zz"}, {"registry": ""},
    {"subject": {"component_kind": "robot"}}, {"subject": {"public_key_b64": base64.b64encode(b"x" * 32).decode()}},
    {"implementation": {"name": ""}}, {"conformance": {"suite_digest": "short"}}, {"_type": "something-else/1"},
    {"_type": "authority-registry-statement/9.9"}, {"kind": "revocation"},
], ids=lambda c: next(iter(c)))
def test_a_malformed_listing_is_refused(change: dict[str, Any]) -> None:
    s = _listing_statement()
    for k, v in change.items():
        s[k] = {**s[k], **v} if isinstance(v, dict) and isinstance(s.get(k), dict) else v
    expected = "registry_statement_unknown" if change.get("_type", "").startswith(ar.STATEMENT_FAMILY) \
        or "kind" in change else "registry_statement_malformed"
    assert code_of(av.bundle([_statement_leaf(s)], 0, full=False)) == expected


NO_STRINGS = pytest.mark.parametrize("value", [["tool"], {"kind": "tool"}, None, 1],
                                     ids=["list", "object", "null", "int"])


@NO_STRINGS
def test_a_component_kind_that_is_no_string_is_malformed_not_raised(value: Any) -> None:
    """A list or an object raised ``TypeError`` from the set lookup, before any signature check, so one such leaf
    by any key broke the verdict on every other listing in the log."""
    s = _listing_statement()
    s["subject"] = {**s["subject"], "component_kind": value}
    leaf = av.signed_leaf(ar.PAYLOAD_TYPE, s, av.STRANGER)
    assert code_of(av.bundle([leaf], 0, full=False)) == "registry_statement_malformed"
    gw = av.listing("gw")
    assert ar.replay([gw, leaf], av.ORIGIN, OPS).ignored == [(1, "registry_statement_malformed")]
    assert verify(av.bundle([gw, leaf], 0)).grade == ar.GRADE_IN_FORCE


@NO_STRINGS
def test_a_withdrawal_reason_that_is_no_string_is_malformed_not_raised(value: Any) -> None:
    gw = av.listing("gw")
    s = json.loads(base64.b64decode(_env(av.withdrawal(gw, av.OPERATOR))["payload"]))
    leaf = _statement_leaf({**s, "reason": value}, av.OPERATOR)
    assert ar.replay([gw, leaf], av.ORIGIN, OPS).ignored == [(1, "registry_statement_malformed")]
    assert verify(av.bundle([gw, leaf], 0)).grade == ar.GRADE_IN_FORCE


def test_a_payload_that_is_not_canonical_json_is_refused() -> None:
    body = b'{"kind": "listing"}'
    env = {"payloadType": ar.PAYLOAD_TYPE, "payload": base64.b64encode(body).decode(),
           "signatures": [{"keyid": av._kid(av.GW), "sig": base64.b64encode(av.GW.sign(ar.pae(ar.PAYLOAD_TYPE, body)))
                           .decode()}]}
    assert code_of(av.bundle([ar.leaf_bytes(env)], 0, full=False)) == "registry_statement_malformed"
    dup = b'{"a":1,"a":2}'
    env["payload"] = base64.b64encode(dup).decode()
    assert code_of(av.bundle([ar.leaf_bytes(env)], 0, full=False)) == "registry_statement_malformed"


def test_a_malformed_withdrawal_has_no_effect() -> None:
    gw = av.listing("gw")
    bad = {"_type": ar.STATEMENT_TYPE, "kind": "withdrawal", "registry": av.ORIGIN, "target": "00",
           "reason": "retired", "effective_from": "2026-11-15T00:00:00Z"}
    elsewhere = {**bad, "target": witness.leaf_hash(gw).hex(), "registry": "registry.example/other"}
    state = ar.replay([gw, _statement_leaf(bad), _statement_leaf(elsewhere)], av.ORIGIN, OPS)
    assert state.ignored == [(1, "registry_statement_malformed"), (2, "registry_origin_mismatch")]


def test_listings_that_cannot_take_effect_are_listed() -> None:
    gw, other = av.listing("gw"), av.listing("other")
    second_root = av.listing("gw", version="9.9.9")  # supersedes null while the key already has a listing
    s = _listing_statement(); s["registry"] = "registry.example/other"
    moved = av.listing("gw", supersedes=av.sdigest(gw), valid_from="2026-11-20T00:00:00Z")
    s2 = json.loads(base64.b64decode(_env(moved)["payload"]))
    s2["subject"] = {**s2["subject"], "component_id": "gw:renamed"}
    state = ar.replay([gw, second_root, _statement_leaf(s), listing_by_tool(), other, _statement_leaf(s2)],
                      av.ORIGIN, OPS)
    assert state.ignored == [(1, "listing_not_established"), (2, "registry_origin_mismatch"),
                             (3, "listing_signature_invalid"), (5, "listing_not_established")]
    malformed = _listing_statement(); malformed["valid_from"] = "yesterday"
    assert ar.replay([_statement_leaf(malformed)], av.ORIGIN, OPS).ignored == [(0, "registry_statement_malformed")]
    rekeyed = av.rekeyed(gw, av._kid(av.TOOL))
    assert ar.replay([rekeyed], av.ORIGIN, OPS).ignored == [(0, "registry_envelope_noncanonical")]
    assert code_of(av.bundle([rekeyed], 0, full=False)) == "registry_envelope_noncanonical"


def listing_by_tool() -> bytes:
    return av.listing("gw", signer=av.TOOL, version="3.0.0")


@pytest.mark.parametrize("bundle", [
    {"_type": "x", "inclusion": {}}, {"_type": ar.BUNDLE_TYPE},
    {"_type": ar.BUNDLE_TYPE, "inclusion": {"proof": 1, "leaf": ""}},
    {"_type": ar.BUNDLE_TYPE, "inclusion": {"proof": "", "leaf": "@@"}},
    {"_type": ar.BUNDLE_TYPE, "inclusion": {"proof": "", "leaf": ""}, "log": ["@@"]},
    {"_type": ar.BUNDLE_TYPE, "inclusion": {"proof": "", "leaf": ""}, "consistency": {"proof": ["AA=="]}},
    {"_type": ar.BUNDLE_TYPE, "inclusion": {"proof": "", "leaf": ""}, "other": 1},
], ids=range(7))
def test_a_malformed_bundle_is_refused(bundle: dict[str, Any]) -> None:
    assert code_of(bundle) == "registry_bundle_malformed"


def test_bundle_bytes_that_are_not_json_are_refused() -> None:
    with pytest.raises(ar.AuthorityRegistryError) as info:
        ar.verify(b'{"a":1,"a":1}', policy=av.policy(), trust_root=av.trust_root(), t_min=T0, t_max=T1,
                  require="published")
    assert info.value.code == "registry_bundle_malformed"


def test_a_malformed_tlog_proof_reports_the_witness_code() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    b["inclusion"]["proof"] = "not a proof"
    assert code_of(b) == "proof_malformed"


def test_the_reviewers_inputs_are_checked() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    assert code_of(b, t_min=T1, t_max=T0) == "registry_time_invalid"
    assert code_of(b, operator_keys={"00" * 32: av._raw(av.OPERATOR)}) == "registry_input_invalid"
    broken = av.trust_root()
    broken["keys"][0]["key_id"] = "00" * 32
    assert code_of(b, trust_root=broken) == "trust_root_invalid"
    twice = av.trust_root()
    twice["keys"].append(dict(twice["keys"][0]))
    assert code_of(b, trust_root=twice) == "trust_root_invalid"
    other_component = av.trust_root()
    other_component["keys"][0]["component_id"] = "gw:else"
    assert code_of(b, trust_root=other_component) == "listing_subject_mismatch"


def test_a_pinned_checkpoint_of_another_origin_is_refused() -> None:
    gw = av.listing("gw")
    pinned = witness.Checkpoint("registry.example/other", 1, witness.leaf_hash(gw))
    assert code_of(av.bundle([gw], 0, consistency=[]), pinned=pinned) == "registry_origin_mismatch"


def test_the_log_must_hold_the_inclusion_leaf_at_its_index() -> None:
    gw, tool = av.listing("gw"), av.listing("tool")
    assert code_of(av.bundle([gw, tool], 0, log=[tool, gw])) == "registry_log_root_mismatch"
    assert code_of(av.bundle([gw, tool], 0, log=[gw, av.listing("other")])) == "registry_log_root_mismatch"


def test_receipt_interval_and_time_grammar() -> None:
    lo, hi = ar.interval("2026-11-20T10:10:00Z", 500)
    assert (lo.isoformat(), hi.isoformat()) == ("2026-11-20T10:09:59.500000+00:00", "2026-11-20T10:10:00.500000+00:00")
    for bad in [("2026-11-20 10:10:00", 0), ("2026-11-20T10:10:00Z", -1), ("2026-11-20T10:10:00Z", True)]:
        with pytest.raises(ar.AuthorityRegistryError) as info:
            ar.interval(*bad)
        assert info.value.code == "registry_time_invalid"
    for text in ("2026-02-30T00:00:00Z", 5, "2026-11-20T10:10:00+00:00", "\u0662026-11-20T10:10:00Z",
                 "2026-11-20T10:10:00.1234567Z", "2026-11-20T24:00:00Z"):
        with pytest.raises(ar.AuthorityRegistryError) as info:
            ar.parse_time(text)
        assert info.value.code == "registry_time_invalid"
    assert ar.parse_time("2026-11-20T10:10:00.25Z") == datetime(2026, 11, 20, 10, 10, 0, 250000, tzinfo=UTC)


def test_every_code_the_module_raises_is_registered() -> None:
    source = Path(ar.__file__).read_text(encoding="utf-8")
    import re

    codes = set(re.findall(r'"((?:listing|registry|withdrawal|statement|trust_root)_[a-z_]+)"', source))
    assert codes and all(refusal_codes.is_registered(c) for c in codes), sorted(
        c for c in codes if not refusal_codes.is_registered(c))


# ---- F1: the caller names the grade it requires -----------------------------------------------------------------


def test_a_published_bundle_is_refused_when_the_caller_requires_in_force() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    assert code_of(b, require="in_force") == "registry_grade_short"
    assert verify(b, require="published").grade == ar.GRADE_PUBLISHED
    full = av.bundle([av.listing("gw")], 0)
    assert verify(full, require="published").grade == ar.GRADE_IN_FORCE
    assert verify(full, require="in_force").grade == ar.GRADE_IN_FORCE
    for bad in ("in-force", "", None, 1, True):
        assert code_of(b, require=bad) == "registry_input_invalid"


def test_the_required_grade_has_no_default() -> None:
    import inspect

    param = inspect.signature(ar.verify).parameters["require"]
    assert param.kind is inspect.Parameter.KEYWORD_ONLY and param.default is inspect.Parameter.empty


# ---- F2 and F3: signature first, then classification ------------------------------------------------------------


def _unknown(state: ar.Lifecycle) -> list[tuple[int, str, str]]:
    return [tuple(u) for u in state.unknown]  # type: ignore[misc]


@pytest.mark.parametrize("form", sorted(av.UNKNOWN_FORMS))
def test_an_unknown_statement_is_scoped_by_its_signer(form: str) -> None:
    gw, tool = av.listing("gw"), av.listing("tool")
    by_operator = av.unknown_statement(av.OPERATOR, form)
    by_tool = av.unknown_statement(av.TOOL, form)
    by_gw = av.unknown_statement(av.GW, form)
    by_stranger = av.unknown_statement(av.STRANGER, form)
    state = ar.replay([gw, tool, by_operator, by_tool, by_gw, by_stranger], av.ORIGIN, OPS)
    assert _unknown(state) == [(2, "registry_statement_unknown", "*"),
                               (3, "registry_statement_unknown", av._kid(av.TOOL)),
                               (4, "registry_statement_unknown", av._kid(av.GW))]
    assert state.ignored == [(5, "statement_signer_ineligible")]
    assert code_of(av.bundle([gw, tool, by_operator], 0)) == "registry_statement_unknown"
    assert code_of(av.bundle([gw, tool, by_gw], 0)) == "registry_statement_unknown"
    assert verify(av.bundle([gw, tool, by_tool], 0)).grade == ar.GRADE_IN_FORCE
    assert verify(av.bundle([gw, tool, by_stranger], 0)).grade == ar.GRADE_IN_FORCE


def test_an_unknown_statement_is_verified_over_its_own_payload_type() -> None:
    """The PAE covers the received payloadType: a genuine next-version statement verifies, so it counts."""
    gw = av.listing("gw")
    ptype, statement = av.UNKNOWN_FORMS["version"]
    forged = av.signed_leaf(ar.PAYLOAD_TYPE, statement, av.OPERATOR)  # signed over 0.1, sent as 0.2
    env = json.loads(forged)
    env["payloadType"] = ptype
    state = ar.replay([gw, ar.leaf_bytes(env)], av.ORIGIN, OPS)
    assert state.unknown == [] and state.ignored == [(1, "statement_unsigned")]
    genuine = av.unknown_statement(av.OPERATOR)
    assert _unknown(ar.replay([gw, genuine], av.ORIGIN, OPS)) == [(1, "registry_statement_unknown", "*")]


def test_an_unknown_statement_by_an_eligible_keyid_without_its_signature_is_unsigned() -> None:
    gw = av.listing("gw")
    ptype, statement = av.UNKNOWN_FORMS["kind"]
    as_gw = av.signed_leaf(ptype, statement, av.STRANGER, keyid=av._kid(av.GW))
    as_operator = av.signed_leaf(ptype, statement, av.STRANGER, keyid=av._kid(av.OPERATOR))
    state = ar.replay([gw, as_gw, as_operator], av.ORIGIN, OPS)
    assert state.unknown == [] and state.ignored == [(1, "statement_unsigned"), (2, "statement_unsigned")]
    assert verify(av.bundle([gw, as_gw, as_operator], 0)).grade == ar.GRADE_IN_FORCE


def test_eligibility_is_judged_at_the_statements_own_index() -> None:
    gw = av.listing("gw")
    early = av.unknown_statement(av.GW)  # before the key is established: ignored
    state = ar.replay([early, gw], av.ORIGIN, OPS)
    assert state.ignored == [(0, "statement_signer_ineligible")] and state.unknown == []
    assert verify(av.bundle([early, gw], 1)).grade == ar.GRADE_IN_FORCE
    # A later compromise of the key does not lift an entry the key made while eligible; after it, the key is ineligible.
    gw2 = av.listing("gw", supersedes=av.sdigest(gw), valid_from="2026-11-25T00:00:00Z", version="2.0.0")
    compromise = av.withdrawal(gw, av.OPERATOR, reason="key_compromise", effective_from="2026-12-30T00:00:00Z")
    late = av.unknown_statement(av.GW, "type")
    state = ar.replay([gw, gw2, av.unknown_statement(av.GW), compromise, late], av.ORIGIN, OPS)
    assert _unknown(state) == [(2, "registry_statement_unknown", av._kid(av.GW))]
    assert state.ignored == [(4, "statement_signer_ineligible")]


@pytest.mark.parametrize(("payload_type", "outcome"), [
    ("Application/VND.Authority-Registry-Statement+JSON;version=0.1", "unknown"),
    ("application/vnd.authority-registry-statement+json;VERSION=0.1", "unknown"),
    ("application/vnd.authority-registry-statement+json", "unknown"),
    ("application/vnd.authority-registry-statement+json;version=0.1;profile=x", "unknown"),
    ("application/vnd.authority-registry-statement+json; version=0.1", "malformed"),
    ("application/vnd.authority-registry-statement+json;version=\"0.1\"", "malformed"),
    ("application/vnd.authority-registry-statement+json;version=0.1;version=0.2", "malformed"),
    ("application/vnd.authority-registry-statement+json;version=0.1;Version=0.2", "malformed"),
    ("application/vnd.authority-registry-statement+json;version", "malformed"),
    ("application/vnd.authority-registry-statement+json;version=0.1;", "malformed"),
    ("application/vnd.authority-registry-statementK+json;version=0.1", "malformed"),
    ("application", "malformed"),
    ("", "malformed"),
    ("application/vnd.in-toto+json", "foreign"),
    ("text/vnd.authority-registry-statement+json;version=0.1", "foreign"),
])
def test_the_payload_type_grammar(payload_type: str, outcome: str) -> None:
    gw = av.listing("gw")
    _, statement = av.UNKNOWN_FORMS["version"]
    leaf = av.signed_leaf(payload_type, statement, av.OPERATOR)
    state = ar.replay([gw, leaf], av.ORIGIN, OPS)
    if outcome == "unknown":
        assert _unknown(state) == [(1, "registry_statement_unknown", "*")] and state.ignored == []
    else:
        assert state.unknown == [] and state.ignored == [(1, "registry_statement_malformed")]


def test_the_inclusion_leaf_is_of_the_supported_type_exactly() -> None:
    _, statement = av.UNKNOWN_FORMS["version"]
    folded = av.signed_leaf("APPLICATION/vnd.authority-registry-statement+json;version=0.1", statement, av.GW)
    assert code_of(av.bundle([folded], 0, full=False)) == "registry_statement_unknown"
    for form in av.UNKNOWN_FORMS:
        assert code_of(av.bundle([av.unknown_statement(av.GW, form)], 0, full=False)) == "registry_statement_unknown"


# ---- F4: every public entry point refuses with a registered code ------------------------------------------------


def _refused(call: Any, *args: Any, **kw: Any) -> str:
    try:
        call(*args, **kw)
    except ar.AuthorityRegistryError as exc:
        assert refusal_codes.is_registered(exc.code), exc.code
        return exc.code
    raise AssertionError(f"{call.__name__}{args!r} returned instead of refusing")


def test_r1_probes_p6_p7_p8() -> None:
    assert _refused(ar.interval, "2026-11-20T10:10:00Z", 10**15) == "registry_time_invalid"
    naive0, naive1 = datetime(2026, 11, 20, 10, 9, 59), datetime(2026, 11, 20, 10, 10, 1)
    b = av.bundle([av.listing("gw")], 0, full=False)
    assert code_of(b, t_min=naive0, t_max=naive1) == "registry_time_naive"
    assert code_of(b, t_min=T0, t_max=naive1) == "registry_time_naive"
    plus5 = timezone(timedelta(hours=5))
    assert code_of(b, t_min=T0.astimezone(plus5), t_max=T1) == "registry_time_naive"
    broken = av.trust_root()
    broken["keys"][0] = "not an object"
    assert code_of(b, trust_root=broken) == "trust_root_invalid"


JUNK: tuple[Any, ...] = (None, True, 0, -1, 10**30, 1.5, "", "x", b"x", [], {}, [1], {"a": 1},
                         datetime(2026, 1, 1))


def test_trust_root_keys_refuses_every_malformed_document() -> None:
    good = av.trust_root()
    docs: list[Any] = [*JUNK, {"_type": "authority-trust-root/0.1"}, {**good, "_type": "other/0.1"}]
    for member in ("component_id", "key_id", "kind", "public_key_b64", "valid_from", "valid_until"):
        for value in (None, 1, True, [], {}, ""):
            doc = json.loads(json.dumps(good))
            doc["keys"][0][member] = value
            docs.append(doc)
        doc = json.loads(json.dumps(good))
        del doc["keys"][0][member]
        docs.append(doc)
    doc = json.loads(json.dumps(good))
    doc["keys"] = {"a": 1}
    docs.append(doc)
    doc = json.loads(json.dumps(good))
    doc["keys"][0]["valid_until"] = doc["keys"][0]["valid_from"]
    docs.append(doc)
    doc = json.loads(json.dumps(good))
    doc["keys"][0]["extra"] = "x"
    docs.append(doc)
    doc = json.loads(json.dumps(good))
    doc["keys"][0]["public_key_b64"] = doc["keys"][0]["public_key_b64"][:-2] + "B="  # stray low bits
    docs.append(doc)
    for doc in docs:
        assert _refused(ar.trust_root_keys, doc) == "trust_root_invalid", doc


def test_parse_time_and_interval_refuse_every_malformed_input() -> None:
    for value in JUNK:
        _refused(ar.parse_time, value)
        _refused(ar.interval, value, 0)
        if not (isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**12):
            _refused(ar.interval, "2026-11-20T10:10:00Z", value)
    assert _refused(ar.interval, "9999-12-31T23:59:59Z", 1000) == "registry_time_invalid"
    assert _refused(ar.interval, "0001-01-01T00:00:00Z", 1000) == "registry_time_invalid"


def test_read_listing_and_replay_refuse_inputs_of_the_wrong_type() -> None:
    gw = av.listing("gw")
    for value in JUNK:
        if not isinstance(value, bytes):
            assert _refused(ar.read_listing, value, av.ORIGIN, 0) == "registry_input_invalid"
            assert _refused(ar.replay, [value], av.ORIGIN, OPS) == "registry_input_invalid"
        if not isinstance(value, str) or value == "":
            assert _refused(ar.read_listing, gw, value, 0) == "registry_input_invalid"
            assert _refused(ar.replay, [gw], value, OPS) == "registry_input_invalid"
        if not (isinstance(value, int) and not isinstance(value, bool) and value >= 0):
            assert _refused(ar.read_listing, gw, av.ORIGIN, value) == "registry_input_invalid"
        if not isinstance(value, (list, tuple)):
            assert _refused(ar.replay, value, av.ORIGIN, OPS) == "registry_input_invalid"
        if value is not None and not isinstance(value, dict):
            assert _refused(ar.replay, [gw], av.ORIGIN, value) == "registry_input_invalid"
    for ops in ({"00" * 32: av._raw(av.OPERATOR)}, {av._kid(av.OPERATOR): "raw"}, {1: av._raw(av.OPERATOR)},
                {av._kid(av.OPERATOR): av._raw(av.OPERATOR)[:31]}):
        assert _refused(ar.replay, [gw], av.ORIGIN, ops) == "registry_input_invalid"


def test_verify_refuses_every_malformed_reviewer_input() -> None:
    b = canonical(av.bundle([av.listing("gw")], 0, full=False))
    good: dict[str, Any] = {"policy": av.policy(), "trust_root": av.trust_root(), "operator_keys": OPS,
                            "t_min": T0, "t_max": T1, "require": "published"}
    for value in JUNK:
        for name in ("policy", "trust_root", "operator_keys", "t_min", "t_max", "pinned", "now", "max_age",
                     "require"):
            if name in ("operator_keys", "pinned", "now", "max_age") and value is None:
                continue
            if name == "operator_keys" and value == {}:
                continue
            if name in ("now", "max_age") and isinstance(value, int) and not isinstance(value, bool) \
                    and 0 <= value < 2**63:
                continue
            _refused(ar.verify, b, **{**good, name: value})
        if not isinstance(value, (bytes, str)):
            assert _refused(ar.verify, value, **good) == "registry_input_invalid"


# ---- F5: the trust root's key window ----------------------------------------------------------------------------


def _windowed(valid_from: str, valid_until: str) -> dict[str, Any]:
    doc = av.trust_root()
    doc["keys"][0]["valid_from"], doc["keys"][0]["valid_until"] = valid_from, valid_until
    return doc


def test_the_key_window_must_hold_over_the_whole_interval() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    assert verify(b, trust_root=_windowed("2026-11-20T10:09:59.500000Z", "2026-11-20T10:10:00.500001Z")).grade
    assert code_of(b, trust_root=_windowed("2026-11-20T10:09:59.500001Z", "2026-12-01T00:00:00Z")) \
        == "listing_key_window"
    assert code_of(b, trust_root=_windowed("2026-11-01T00:00:00Z", "2026-11-20T10:10:00.500000Z")) \
        == "listing_key_window"
    assert code_of(b, trust_root=_windowed("2026-11-01T00:00:00Z", "2026-11-10T00:00:00Z")) == "listing_key_window"


def test_a_trusted_key_carries_its_window() -> None:
    keys = ar.trust_root_keys(av.trust_root())
    entry = keys[av._kid(av.GW)]
    assert entry.valid_from == datetime(2026, 11, 1, tzinfo=UTC)
    assert entry.valid_until == datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)


# ---- F6: a statement has one identity, its digest ---------------------------------------------------------------


def test_a_verdict_names_the_statement_digest_and_the_leaf_hash() -> None:
    gw = av.listing("gw")
    verdict = verify(av.bundle([gw], 0))
    env = json.loads(gw)
    assert verdict.statement_digest == hashlib.sha256(base64.b64decode(env["payload"])).hexdigest() == av.sdigest(gw)
    assert verdict.leaf_hash == witness.leaf_hash(gw).hex() != verdict.statement_digest
    assert ar.read_listing(gw, av.ORIGIN, 0).statement_digest == av.sdigest(gw)


def test_a_second_signature_over_one_statement_is_the_same_listing() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    gw = av.listing("gw")
    again = av.resigned(gw, av.GW)
    assert again != gw and av.sdigest(again) == av.sdigest(gw)
    env = json.loads(again)
    Ed25519PublicKey.from_public_bytes(av._raw(av.GW)).verify(
        base64.b64decode(env["signatures"][0]["sig"]), ar.pae(env["payloadType"], base64.b64decode(env["payload"])))
    state = ar.replay([gw, again], av.ORIGIN, OPS)
    assert state.ignored == [(1, "listing_replayed")] and list(state.listings) == [av.sdigest(gw)]
    assert code_of(av.bundle([gw, again], 1)) == "listing_not_established"
    # A withdrawal names the statement, so it ends every copy, whichever copy the bundle names.
    ended = [again, gw, av.withdrawal(gw, av.GW)]
    assert code_of(av.bundle(ended, 1)) == "listing_withdrawn"
    assert code_of(av.bundle(ended, 0)) == "listing_withdrawn"
    assert verify(av.bundle([again, gw], 0)).leaf_hash == witness.leaf_hash(again).hex()


def test_supersedes_names_a_statement_digest_never_a_leaf_hash() -> None:
    gw = av.listing("gw")
    by_leaf = av.listing("gw", supersedes=witness.leaf_hash(gw).hex(), valid_from="2026-11-15T00:00:00Z",
                         version="1.1.0")
    state = ar.replay([gw, by_leaf], av.ORIGIN, OPS)
    assert state.ignored == [(1, "listing_not_established")]
    by_leaf_w = av.signed_leaf(ar.PAYLOAD_TYPE, {"_type": ar.STATEMENT_TYPE, "kind": "withdrawal",
                                                 "registry": av.ORIGIN, "target": witness.leaf_hash(gw).hex(),
                                                 "reason": "retired", "effective_from": "2026-11-15T00:00:00Z"},
                               av.GW)
    assert ar.replay([gw, by_leaf_w], av.ORIGIN, OPS).ignored == [(1, "withdrawal_target_unknown")]


# ---- F7 ---------------------------------------------------------------------------------------------------------


def test_the_module_docstring_names_the_envelope_reader() -> None:
    assert ar.__doc__ is not None and "``_envelope_of``" in ar.__doc__ and "envelope_problem" not in ar.__doc__

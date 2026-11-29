"""The conformance registry's proof format: the declared vectors, and the inputs a verifier must refuse beside them."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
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
                     t_min=ar.parse_time(inp["t_min"]), t_max=ar.parse_time(inp["t_max"]))


def verify(bundle: dict[str, Any], **kw: Any) -> ar.Verdict:
    args: dict[str, Any] = {"policy": av.policy(), "trust_root": av.trust_root(), "operator_keys": OPS,
                            "t_min": T0, "t_max": T1}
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
    assert len(VECTORS) == 33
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
    gw2 = av.listing("gw", supersedes=witness.leaf_hash(gw).hex(), valid_from="2026-11-25T00:00:00Z",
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
    assert code_of(av.bundle([av.unknown_version("gw")], 0, full=False)) == "registry_statement_unknown"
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
    moved = av.listing("gw", supersedes=witness.leaf_hash(gw).hex(), valid_from="2026-11-20T00:00:00Z")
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
        ar.verify(b'{"a":1,"a":1}', policy=av.policy(), trust_root=av.trust_root(), t_min=T0, t_max=T1)
    assert info.value.code == "registry_bundle_malformed"


def test_a_malformed_tlog_proof_reports_the_witness_code() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    b["inclusion"]["proof"] = "not a proof"
    assert code_of(b) == "proof_malformed"


def test_the_reviewers_inputs_are_checked() -> None:
    b = av.bundle([av.listing("gw")], 0, full=False)
    assert code_of(b, t_min=T1, t_max=T0) == "listing_time_invalid"
    assert code_of(b, operator_keys={"00" * 32: av._raw(av.OPERATOR)}) == "listing_trust_root_invalid"
    broken = av.trust_root()
    broken["keys"][0]["key_id"] = "00" * 32
    assert code_of(b, trust_root=broken) == "listing_trust_root_invalid"
    twice = av.trust_root()
    twice["keys"].append(dict(twice["keys"][0]))
    assert code_of(b, trust_root=twice) == "listing_trust_root_invalid"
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
        with pytest.raises(ar.AuthorityRegistryError):
            ar.interval(*bad)
    assert ar.parse_time("2026-02-30T00:00:00Z") is None
    assert ar.parse_time(5) is None
    assert ar.parse_time("2026-11-20T10:10:00.25Z") == datetime(2026, 11, 20, 10, 10, 0, 250000, tzinfo=UTC)


def test_every_code_the_module_raises_is_registered() -> None:
    source = Path(ar.__file__).read_text(encoding="utf-8")
    import re

    codes = set(re.findall(r'"((?:listing|registry|withdrawal)_[a-z_]+)"', source))
    assert codes and all(refusal_codes.is_registered(c) for c in codes)

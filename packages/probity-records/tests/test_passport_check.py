"""passport-check/v1: the caller rule of AI Passport Revocation Check v1 and the receipt that records it.

Families of attack, each a group below: encoding and case, white space and separators, order and duplicates, limits of
integers and time, concurrent answers (state_version ordering), and a second reader (the AI Passport conformance
suite's own caller cases, vendored under interop/servicenow-ai-passport at ServiceNow/ai-passport ae3134d).
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from probity_records import passport_check as pc
from probity_records import passport_check_vectors as pv
from probity_records.core import (
    admitted_loads,
    canonical,
    sign_envelope,
    statement,
    unb64,
)
from probity_records.grants import micros

PACKAGE = Path(__file__).resolve().parents[1]
VECTORS = PACKAGE / "vectors" / "shared" / "passport_check.json"
INTEROP = PACKAGE / "interop" / "servicenow-ai-passport"
#: sha256 of conformance/vectors/revocation-check.json at ServiceNow/ai-passport ae3134d407156a7a91e0cbdea5ad26fa762d2e7d
SUITE_SHA256 = "4fa945f2352f1235ae8a76cd75ecba42cf3256104bb4e11a797dcb6430f1a80e"

NOW = pv.NOW
T0 = micros(NOW)
S = 1_000_000


def obs(**kw: Any) -> pc.Observation:
    return pv.observation(**kw)[0]


def body(**changes: Any) -> bytes:
    return json.dumps(pv.answer(**changes)).encode()


def outcome(o: pc.Observation) -> tuple[str, str]:
    d = pc.decide(o)
    return d.outcome, d.code


def keys(*signers: Any) -> list[Ed25519PublicKey]:
    return [s.public for s in signers]


# --- the vectors file -------------------------------------------------------------------------------------------------


def test_the_vectors_file_is_what_the_generator_writes() -> None:
    assert VECTORS.read_text(encoding="utf-8") == pv.render()


def _judge(vector: dict[str, Any]) -> dict[str, Any]:
    inp = vector["input"]
    trusted = [Ed25519PublicKey.from_public_bytes(unb64(k)) for k in inp["keys"]]
    try:
        receipt = pc.verify_receipt(inp["envelope"], trusted, action_sha256=inp["action_sha256"])
    except pc.PassportCheckRefused as exc:
        return {"verdict": "fail", "failures": [exc.code]}
    return {"verdict": "pass", "outcome": receipt.decision.outcome, "code": receipt.decision.code}


@pytest.mark.parametrize("vector", json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"], ids=lambda v: v["id"])
def test_every_vector_gets_its_declared_verdict(vector: dict[str, Any]) -> None:
    assert _judge(vector) == vector["expected"]


def test_the_vectors_cover_every_outcome_and_every_receipt_refusal() -> None:
    expected = [v["expected"] for v in json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]]
    assert {e["outcome"] for e in expected if e["verdict"] == "pass"} == set(pc.OUTCOMES)
    assert {e["failures"][0] for e in expected if e["verdict"] == "fail"} == {
        "passport_receipt_action_mismatch", "passport_receipt_decision_mismatch", "passport_receipt_malformed",
        "passport_receipt_proceed_unsupported", "passport_receipt_signature_unverified",
        "passport_receipt_type_unexpected"}  # fmt: skip


# --- second reader: the conformance suite's caller cases ---------------------------------------------------------------


def _adapter() -> Any:
    spec = importlib.util.spec_from_file_location("servicenow_adapter", INTEROP / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _suite_cases() -> list[tuple[str, dict[str, Any], str]]:
    """conformance/run.py caller_cases(): the caller vectors, then each responder vector's answer as a caller sees it."""
    raw = (INTEROP / "revocation-check.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == SUITE_SHA256
    suite = json.loads(raw)
    cases = [(v["id"], v["input"], v["expected"]["outcome"]) for v in suite["caller"]]
    cases += [(v["id"] + "-caller", {"holds_passport": v["caller"]["holds_passport"], "previously_applied": None,
                                     "received": v["expected_response"]}, v["caller"]["outcome"])
              for v in suite["responder"]]  # fmt: skip
    return cases


def test_the_suite_has_41_caller_cases_and_33_responder_answers() -> None:
    ids = [c[0] for c in _suite_cases()]
    assert len(ids) == 74 and sum(i.endswith("-caller") for i in ids) == 33


@pytest.mark.parametrize("case", _suite_cases(), ids=lambda c: c[0])
def test_the_rule_gives_the_suites_outcome(case: tuple[str, dict[str, Any], str]) -> None:
    _, inp, expected = case
    assert pc.decide(_adapter().translate(inp)).outcome == expected


def test_every_suite_case_signs_into_a_receipt_the_reader_accepts() -> None:
    adapter = _adapter()
    for cid, inp, expected in _suite_cases():
        o = adapter.translate(inp)
        stamps = {"decidedAt": _rfc3339(o.decided_at_us)}
        if isinstance(o.received, pc.Response):
            stamps["receivedAt"] = _rfc3339(o.received.received_at_us)
        pred = pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                               timestamps=stamps)
        receipt = pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))
        assert receipt.decision.outcome == expected, cid


def _rfc3339(us: int) -> str:
    from datetime import UTC, datetime, timedelta

    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=us)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- encoding and case ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("directive", ["max-age=60", "MAX-AGE=60", "Max-Age=60", "mAx-AgE=60"])
def test_directive_names_compare_ascii_case_insensitively(directive: str) -> None:
    assert pc.freshness([directive]) == pc.Freshness(60, False)


@pytest.mark.parametrize("directive", ["NO-STORE", "No-Cache", "no-cache"])
def test_no_store_and_no_cache_in_any_case_make_an_answer_single_use(directive: str) -> None:
    assert pc.freshness([directive, "max-age=60"]).once


@pytest.mark.parametrize("name", ["max-\u0130ge", "\uff4dax-age", "max\u2010age", "max-age\u200b"])
def test_a_name_with_any_character_outside_ascii_is_not_max_age(name: str) -> None:
    assert pc.freshness([f"{name}=60"]).lifetime_s is None


def test_max_age_zero_is_single_use_and_refuses_an_age() -> None:
    assert pc.freshness(["max-age=0"]).once
    assert outcome(obs(cache=("max-age=0",))) == ("proceed", "ok")
    assert outcome(obs(cache=("max-age=0",), age=("0",))) == ("deny", "passport_check_stale")
    assert outcome(obs(cache=("no-cache",), age=("0",))) == ("deny", "passport_check_stale")


def test_a_percent_encoded_subject_is_another_subject() -> None:
    o = obs(body=body(subject="7a1f3c9e5b2d4e8f%39a0b1c2d3e4f5a6b"))
    assert outcome(o) == ("deny", "passport_check_subject_mismatch")


def test_an_upper_case_action_digest_is_malformed() -> None:
    pred = pv.predicate(pv.observation())
    pred["action"]["sha256"] = pv.ACTION_SHA.upper()
    env = pc.sign_receipt(pv.SIGNER, pred)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_a_predicate_type_under_the_older_host_spelling_is_the_same_type() -> None:
    pred = pv.predicate(pv.observation())
    alias = pc.PASSPORT_CHECK.replace("https://probityai.github.io/", "https://probityai.org/")
    env = sign_envelope(pv.SIGNER, canonical(statement(pv.ACTION, pv.ACTION_SHA, alias, pred)))
    assert pc.verify_receipt(env, keys(pv.SIGNER)).decision.outcome == "proceed"


# --- white space and separators ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("line", [" max-age=60 ", "\tmax-age=60", ",,max-age=60,", "private, max-age=60",
                                  "max-age=60 , must-revalidate"])
def test_optional_white_space_and_empty_list_members_are_dropped(line: str) -> None:
    assert pc.freshness([line]).lifetime_s == 60


@pytest.mark.parametrize("line", ["max-age = 60", "max-age =60", 'max-age="60"', "max-age=", "max-age=-1",
                                  "max-age=6 0", "max-age=60s", "max-age=٦٠", "max-age=+60"])
def test_a_max_age_outside_the_grammar_leaves_no_lifetime(line: str) -> None:
    assert pc.freshness([line]).once


@pytest.mark.parametrize("age", [" 30", "30 ", "3 0", "", "-0", "+0", "0x10", "٣"])
def test_an_age_outside_the_grammar_denies(age: str) -> None:
    assert outcome(obs(age=(age,))) == ("deny", "passport_check_age_invalid")


def test_field_lines_join_into_one_list() -> None:
    assert pc.freshness(["no-transform", "max-age=60"]).lifetime_s == 60


# --- order and duplicates ---------------------------------------------------------------------------------------------


def test_the_first_max_age_counts_across_field_lines() -> None:
    assert pc.freshness(["max-age=60", "max-age=3600"]).lifetime_s == 60
    assert pc.freshness(["max-age=60, max-age=3600"]).lifetime_s == 60


def test_a_bad_first_max_age_is_not_rescued_by_a_later_good_one() -> None:
    assert pc.freshness(['max-age="60", max-age=60']).lifetime_s is None


@pytest.mark.parametrize("member", ["revoked", "subject", "min_required_revision", "state_version", "evaluated_at"])
def test_a_body_with_any_member_twice_denies(member: str) -> None:
    good = pv.answer()
    text = json.dumps(good)[:-1] + f', "{member}": {json.dumps(good[member])}}}'
    assert outcome(obs(body=text.encode())) == ("deny", "passport_check_body_invalid")


def test_a_duplicate_deep_inside_revoked_scopes_denies() -> None:
    raw = json.dumps(pv.answer()).replace('"revoked_scopes": []', '"revoked_scopes": [{"a": 1, "a": 2}]')
    assert outcome(obs(body=raw.encode())) == ("deny", "passport_check_body_invalid")


def test_duplicate_scope_entries_still_revoke() -> None:
    o = obs(body=body(revoked_scopes=[{"x": {}}, {"x": {}}]))
    assert outcome(o) == ("deny", "passport_check_scope_entry")


def test_a_receipt_payload_with_a_duplicate_member_is_malformed() -> None:
    pred = pv.predicate(pv.observation())
    text = canonical(statement(pv.ACTION, pv.ACTION_SHA, pc.PASSPORT_CHECK, pred)).decode()
    text = text.replace('"predicate":{', '"predicate":{"action":{},', 1)
    env = sign_envelope(pv.SIGNER, text.encode())
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_member_order_in_the_body_does_not_matter() -> None:
    good = pv.answer()
    reordered = json.dumps(dict(reversed(list(good.items())))).encode()
    assert outcome(obs(body=reordered)) == ("proceed", "ok")


def test_a_signature_entry_order_does_not_let_an_untrusted_key_in() -> None:
    env = pc.sign_receipt(pv.OTHER, pv.predicate(pv.observation()))
    env["signatures"].append({"keyid": pv.SIGNER.key_id, "sig": env["signatures"][0]["sig"]})
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_signature_unverified$"):
        pc.verify_receipt(env, keys(pv.SIGNER))


# --- limits of integers and time --------------------------------------------------------------------------------------


def _at(seconds: float) -> str:
    return _rfc3339(T0 + round(seconds * S))


def test_the_current_age_reaching_the_lifetime_is_stale_and_one_microsecond_less_is_not() -> None:
    edge = obs(cache=("max-age=60",), received=NOW, decided=_at(60), reused=True)
    inside = obs(cache=("max-age=60",), received=NOW, decided=_at(60 - 1e-6), reused=True)
    assert outcome(edge) == ("deny", "passport_check_stale")
    assert outcome(inside) == ("proceed", "ok")


def test_age_plus_time_resident_counts_toward_the_lifetime() -> None:
    assert outcome(obs(age=("50",), received=NOW, decided=_at(10), reused=True)) == ("deny", "passport_check_stale")
    assert outcome(obs(age=("50",), received=NOW, decided=_at(9), reused=True)) == ("proceed", "ok")


def test_evaluated_at_older_than_lifetime_plus_skew_is_stale_at_the_microsecond() -> None:
    old = _at(-(60 + 300) - 1e-6)
    edge = _at(-(60 + 300))
    assert outcome(obs(body=body(evaluated_at=old))) == ("deny", "passport_check_stale")
    assert outcome(obs(body=body(evaluated_at=edge))) == ("proceed", "ok")


def test_evaluated_at_beyond_the_skew_in_the_future_denies() -> None:
    assert outcome(obs(body=body(evaluated_at=_at(300 + 1e-6)))) == ("deny", "passport_check_evaluated_in_future")
    assert outcome(obs(body=body(evaluated_at=_at(300)))) == ("proceed", "ok")


def test_the_irreversible_limit_holds_at_the_microsecond() -> None:
    assert outcome(obs(decided=_at(5), reused=True, irreversible=True)) == ("proceed", "ok")
    late = obs(decided=_at(5 + 1e-6), reused=True, irreversible=True)
    assert outcome(late) == ("deny", "passport_check_irreversible_reuse")


def test_an_answer_applied_past_the_skew_after_arrival_is_a_reuse() -> None:
    assert outcome(obs(cache=(), decided=_at(300))) == ("proceed", "ok")
    assert outcome(obs(cache=(), decided=_at(300 + 1e-6))) == ("deny", "passport_check_not_reusable")


def test_decided_before_received_denies_in_the_rule_and_is_malformed_in_a_receipt() -> None:
    assert outcome(obs(received=_at(1), decided=NOW)) == ("deny", "passport_check_clock_order")
    pred = pv.predicate(pv.observation())
    pred["received"]["receivedAt"] = _at(1)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


@pytest.mark.parametrize(("digits", "lifetime"), [("9" * 15, 999_999_999_999_999), ("9" * 16, None),
                                                  ("0", 0), ("00060", 60)])
def test_max_age_digits_are_bounded(digits: str, lifetime: int | None) -> None:
    assert pc.freshness([f"max-age={digits}"]).lifetime_s == lifetime


def test_an_age_of_sixteen_digits_denies() -> None:
    assert outcome(obs(age=("1" * 16,))) == ("deny", "passport_check_age_invalid")


@pytest.mark.parametrize(("member", "value", "ok"), [
    ("state_version", 2**53 - 1, True), ("state_version", 2**53, False), ("state_version", -1, False),
    ("state_version", True, False), ("state_version", 1.0, False), ("min_required_revision", False, False),
    ("min_required_revision", 2**53 - 1, True), ("min_required_revision", "1", False),
])  # fmt: skip
def test_integer_members_are_exact_non_negative_and_never_booleans(member: str, value: Any, ok: bool) -> None:
    got = outcome(obs(body=body(**{member: value}), revision=2**53 - 1))
    assert (got == ("proceed", "ok")) is ok


@pytest.mark.parametrize(("text", "ok"), [
    ("2026-10-15T14:03:11.123456Z", True), ("2026-10-15T14:03:11.1234567Z", False), ("2026-10-15T14:03:11", False),
    ("2026-10-15t14:03:11z", False), ("2026-10-15T14:03:60Z", False), ("2026-10-15 14:03:11Z", False),
    ("2026-10-15T14:03:11-00:00", True),
])  # fmt: skip
def test_evaluated_at_is_rfc_3339_with_an_offset(text: str, ok: bool) -> None:
    assert (outcome(obs(body=body(evaluated_at=text))) == ("proceed", "ok")) is ok


def test_a_body_over_the_bound_is_malformed_in_a_receipt_and_invalid_in_the_rule() -> None:
    big = b" " * pc.MAX_BODY_BYTES + json.dumps(pv.answer()).encode()
    assert outcome(obs(body=big)) == ("deny", "passport_check_body_invalid")
    pred = pv.predicate(pv.observation())
    pred["received"]["bodyB64"] = base64.b64encode(big).decode()
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


@pytest.mark.parametrize(("path", "value"), [
    (("received", "status"), 99), (("received", "status"), 600), (("received", "status"), True),
    (("received", "cacheControl"), ["x"] * 17), (("received", "age"), ["1" * 1025]),
    (("use", "irreversibleLimitS"), 86401), (("use", "irreversibleLimitS"), -1), (("use", "reused"), 0),
    (("passport", "revision"), True), (("received", "bodyB64"), "eyJ="), (("action", "name"), ""),
    (("action", "name"), "x" * 2049), (("asked",), {"subject": "a", "authority": "b"}),
    (("decision", "outcome"), "allow"), (("received", "outcome"), "response!"),
])  # fmt: skip
def test_every_member_outside_its_type_or_bound_is_malformed(path: tuple[str, ...], value: Any) -> None:
    pred = pv._with(pv.predicate(pv.observation()), path, value)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


# --- concurrent answers: state_version ordering (section 5.4) ---------------------------------------------------------


REVOKED13 = pv.answer(revoked=True, state_version=13, reason="withdrawn_by_operator")


def test_a_stale_not_revoked_answer_after_a_revoked_one_is_discarded() -> None:
    o = obs(body=body(state_version=12), applied=pc.Applied(REVOKED13, False))
    assert outcome(o) == ("deny", "passport_check_revoked")


def test_a_newer_not_revoked_answer_restores() -> None:
    o = obs(body=body(state_version=14), applied=pc.Applied(REVOKED13, False))
    assert outcome(o) == ("proceed", "ok")


def test_equal_versions_merge_to_the_more_restrictive() -> None:
    assert outcome(obs(body=body(state_version=13), applied=pc.Applied(REVOKED13, False)))[1] == "passport_check_revoked"
    floor = pv.answer(state_version=14, min_required_revision=5)
    assert outcome(obs(body=body(state_version=14), applied=pc.Applied(floor, False)))[0] == "refetch"
    scoped = pv.answer(state_version=14, revoked_scopes=[{"t": {}}])
    got = outcome(obs(body=body(state_version=14), applied=pc.Applied(scoped, False)))
    assert got == ("deny", "passport_check_scope_entry")


def test_an_expired_applied_answer_neither_merges_nor_rescues() -> None:
    assert outcome(obs(body=body(state_version=13), applied=pc.Applied(REVOKED13, True))) == ("proceed", "ok")
    got = outcome(obs(body=body(state_version=12), applied=pc.Applied(REVOKED13, True)))
    assert got == ("deny", "passport_check_superseded")


def test_an_applied_answer_for_another_subject_is_ignored() -> None:
    other = dict(REVOKED13, subject="another")
    assert outcome(obs(body=body(state_version=12), applied=pc.Applied(other, False))) == ("proceed", "ok")


def test_the_merge_never_lifts_a_revoked_older_answer_whatever_the_order_of_arrival() -> None:
    for newer, older in ((REVOKED13, pv.answer(state_version=13)), (pv.answer(state_version=13), REVOKED13)):
        got = outcome(obs(body=json.dumps(newer).encode(), applied=pc.Applied(older, False)))
        assert got == ("deny", "passport_check_revoked")


def test_an_applied_answer_that_is_not_an_answer_is_malformed_in_a_receipt() -> None:
    pred = pv.predicate(pv.observation(applied=pc.Applied(REVOKED13, False)))
    pred["applied"]["answer"] = dict(REVOKED13, revoked="true")
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


# --- the rest of the rule ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("status", [201, 204, 302, 400, 401, 403, 404, 429, 500, 503])
def test_every_status_but_200_denies_even_with_a_good_body(status: int) -> None:
    assert outcome(obs(status=status)) == ("deny", "passport_check_status_not_ok")


@pytest.mark.parametrize("reason", ["timeout", "unreachable"])
def test_no_answer_denies(reason: str) -> None:
    assert outcome(obs(unanswered=reason)) == ("deny", "passport_check_unanswered")


@pytest.mark.parametrize("revoked", [True, "false", 0, None])
def test_only_the_literal_false_proceeds(revoked: Any) -> None:
    assert outcome(obs(body=body(revoked=revoked)))[0] == "deny"


@pytest.mark.parametrize("older_revoked", ["true", 1, "false", 0, None])
@pytest.mark.parametrize("newer_version", [12, 13])
def test_an_applied_older_answer_whose_revoked_is_not_false_denies_revoked(older_revoked: Any, newer_version: int) -> None:
    """KILL: mutant 02 (`merged["revoked"] is not False` -> `is True`). A caller builds ``Applied`` by hand, so the merged
    ``revoked`` can be a non-boolean the section 5.1 check never saw; only the literal false proceeds."""
    older = dict(pv.answer(state_version=13), revoked=older_revoked)
    got = outcome(obs(body=body(state_version=newer_version), applied=pc.Applied(older, False)))
    assert got == ("deny", "passport_check_revoked")


def test_a_null_subject_denies_whatever_the_reason() -> None:
    assert outcome(obs(body=body(subject=None, reason="unresolved_identity"))) == (
        "deny", "passport_check_identity_unresolved")


def test_no_held_passport_and_a_floor_above_one_proceeds_when_asked_by_subject() -> None:
    o = pc.Observation(asked={"subject": pv.SUBJECT}, held=None, answered_by=pv.ISSUER,
                       received=obs(body=body(min_required_revision=9)).received, applied=None, decided_at_us=T0,
                       reused=False, irreversible=False)
    assert outcome(o) == ("proceed", "ok")


def test_asked_by_identity_the_answers_subject_must_still_be_the_held_one() -> None:
    o = pc.Observation(asked={"authority": "https://idp.example", "identifier": "a"},
                       held=pc.Held(pv.ISSUER, "other", 3, pv.PASSPORT_SHA), answered_by=pv.ISSUER,
                       received=obs().received, applied=None, decided_at_us=T0, reused=False, irreversible=False)
    assert outcome(o) == ("deny", "passport_check_subject_mismatch")


def test_the_reused_flag_of_a_receipt_cannot_be_lowered_to_dodge_the_irreversible_limit() -> None:
    # 30 s after receipt is within the skew, so a caller that calls it fresh is believed; past the skew it is not.
    o = obs(cache=("max-age=3600",), decided=_at(301), irreversible=True)
    assert outcome(o) == ("deny", "passport_check_irreversible_reuse")


def test_a_receipt_round_trips_and_names_its_signer() -> None:
    receipt = pc.verify_receipt(pv.envelope(pv.predicate(pv.observation())), keys(pv.OTHER, pv.SIGNER),
                                action_sha256=pv.ACTION_SHA)
    assert (receipt.decision, receipt.key_id, receipt.action_name) == (pc.Decision("proceed", "ok"),
                                                                        pv.SIGNER.key_id, pv.ACTION)


def test_a_flipped_payload_byte_breaks_the_signature() -> None:
    env = pv.envelope(pv.predicate(pv.observation()))
    raw = bytearray(base64.b64decode(env["payload"]))
    raw[-3] ^= 1
    env["payload"] = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_signature_unverified$"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_another_payload_type_is_refused_as_a_type() -> None:
    pred = pv.predicate(pv.observation())
    env = sign_envelope(pv.SIGNER, canonical(statement(pv.ACTION, pv.ACTION_SHA, pc.PASSPORT_CHECK, pred)),
                        payload_type="application/json")
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_type_unexpected$"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_predicate_of_refuses_timestamps_that_name_other_instants() -> None:
    o, stamps = pv.observation()
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                        timestamps=dict(stamps, decidedAt=pv.LATER))


def test_the_recorded_body_is_the_bytes_received_not_a_reparse() -> None:
    o, stamps = pv.observation(body=b'{"revoked":false , "subject":"' + pv.SUBJECT.encode() + b'","revoked_scopes":[],'
                               b'"min_required_revision":1,"evaluated_at":"' + NOW.encode() + b'","state_version":12}')
    pred = pv.predicate((o, stamps))
    assert base64.b64decode(pred["received"]["bodyB64"]) == o.received.body  # type: ignore[union-attr]
    assert admitted_loads(o.received.body)["revoked"] is False  # type: ignore[union-attr]

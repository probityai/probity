"""passport-check/v2: the caller rule of AI Passport Revocation Check v1 and the receipt that records it.

Families of attack, each a group below: encoding and case, white space and separators, order and duplicates, limits of
integers and time, concurrent answers (state_version ordering), and a second reader (the AI Passport conformance
suite's own caller cases, vendored under interop/servicenow-ai-passport at ServiceNow/ai-passport ae3134d).
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import importlib.util
import json
import threading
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
        pred = pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                               timestamps=_stamps_of(o))
        receipt = pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))
        assert receipt.decision.outcome == expected, cid


def _rfc3339(us: int) -> str:
    from datetime import UTC, datetime, timedelta

    moment = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=us)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- encoding and case ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("directive", ["max-age=60", "MAX-AGE=60", "Max-Age=60", "mAx-AgE=60"])
def test_directive_names_compare_ascii_case_insensitively(directive: str) -> None:
    assert pc.lifetime_us([directive]) == 60 * S


@pytest.mark.parametrize("directive", ["NO-STORE", "No-Cache", "no-cache"])
def test_no_store_and_no_cache_in_any_case_make_an_answer_single_use(directive: str) -> None:
    assert pc.lifetime_us([directive, "max-age=60"]) == 0


@pytest.mark.parametrize("name", ["max-\u0130ge", "\uff4dax-age", "max\u2010age", "max-age\u200b"])
def test_a_name_with_any_character_outside_ascii_is_not_max_age(name: str) -> None:
    assert pc.lifetime_us([f"{name}=60"]) == 0


def test_max_age_zero_is_single_use_and_refuses_an_age() -> None:
    assert pc.lifetime_us(["max-age=0"]) == 0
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
    assert pc.lifetime_us([line]) == 60 * S


@pytest.mark.parametrize("line", ["max-age = 60", "max-age =60", 'max-age="60"', "max-age=", "max-age=-1",
                                  "max-age=6 0", "max-age=60s", "max-age=٦٠", "max-age=+60", "max-age",
                                  "max-age, max-age=60"])
def test_a_max_age_outside_the_grammar_leaves_no_lifetime(line: str) -> None:
    assert pc.lifetime_us([line]) == 0


@pytest.mark.parametrize("age", [" 30", "30 ", "3 0", "", "-0", "+0", "0x10", "٣"])
def test_an_age_outside_the_grammar_denies(age: str) -> None:
    assert outcome(obs(age=(age,))) == ("deny", "passport_check_age_invalid")


def test_field_lines_join_into_one_list() -> None:
    assert pc.lifetime_us(["no-transform", "max-age=60"]) == 60 * S


# --- order and duplicates ---------------------------------------------------------------------------------------------


def test_the_first_max_age_counts_across_field_lines() -> None:
    assert pc.lifetime_us(["max-age=60", "max-age=3600"]) == 60 * S
    assert pc.lifetime_us(["max-age=60, max-age=3600"]) == 60 * S


def test_a_bad_first_max_age_is_not_rescued_by_a_later_good_one() -> None:
    assert pc.lifetime_us(['max-age="60", max-age=60']) == 0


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


def test_an_answer_applied_more_than_a_second_after_arrival_is_a_reuse() -> None:
    """Holding is read on the caller's one clock, so its bound is one second (the limit's resolution), not the skew."""
    assert outcome(obs(cache=(), decided=_at(1))) == ("proceed", "ok")
    assert outcome(obs(cache=(), decided=_at(1 + 1e-6))) == ("deny", "passport_check_not_reusable")
    assert outcome(obs(irreversible=True, limit=0, decided=_at(1))) == ("proceed", "ok")  # the first use limit 0 needs
    assert outcome(obs(irreversible=True, limit=0, decided=_at(1 + 1e-6))) == ("deny", "passport_check_irreversible_reuse")


def test_an_answer_received_after_the_decision_is_an_impossible_observation() -> None:
    assert outcome(obs(received=_at(1e-6), decided=NOW)) == ("deny", "passport_check_observation_invalid")
    late = pv.retained(pv.answer(state_version=13), received=_at(1e-6))
    assert outcome(obs(applied=late)) == ("deny", "passport_check_observation_invalid")
    for path in (("received", "receivedAt"), ("applied", "receivedAt")):
        pred = pv._with(pv.predicate(pv.observation(applied=ret(REVOKED13))), path, _at(1e-6))
        with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
            pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


@pytest.mark.parametrize(("digits", "lifetime"), [("9" * 15, 999_999_999_999_999), ("9" * 16, 0), ("0", 0),
                                                  ("00060", 60)])
def test_max_age_digits_are_bounded(digits: str, lifetime: int) -> None:
    assert pc.lifetime_us([f"max-age={digits}"]) == lifetime * S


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


def test_a_body_over_the_bound_is_malformed_in_a_receipt_and_outside_the_observation_in_the_rule() -> None:
    big = b" " * pc.MAX_BODY_BYTES + json.dumps(pv.answer()).encode()
    assert outcome(obs(body=big)) == ("deny", "passport_check_observation_invalid")
    edge = b" " * (pc.MAX_BODY_BYTES - len(json.dumps(pv.answer()))) + json.dumps(pv.answer()).encode()
    assert outcome(obs(body=edge)) == ("proceed", "ok")
    assert outcome(obs(applied=_ap(big, ("max-age=60",)))) == ("deny", "passport_check_observation_invalid")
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
#: A test value that removes the member instead of setting it.
DELETE = object()


def ret(earlier: dict[str, Any], *, expired: bool = False) -> pc.Applied:
    """The retained earlier answer, with the headers its age is derived from: received now under a lifetime of an hour,
    or evaluated and received an hour ago under one of a minute (fresh when it arrived, past its directive now)."""
    if expired:
        return pv.retained(dict(earlier, evaluated_at=pv.EARLIER), received=pv.EARLIER, cache=("max-age=60",))
    return pv.retained(earlier)


def test_a_stale_not_revoked_answer_after_a_revoked_one_is_discarded() -> None:
    o = obs(body=body(state_version=12), applied=ret(REVOKED13))
    assert outcome(o) == ("deny", "passport_check_revoked")


def test_a_newer_not_revoked_answer_restores() -> None:
    o = obs(body=body(state_version=14), applied=ret(REVOKED13))
    assert outcome(o) == ("proceed", "ok")


def test_equal_versions_merge_to_the_more_restrictive() -> None:
    assert outcome(obs(body=body(state_version=13), applied=ret(REVOKED13)))[1] == "passport_check_revoked"
    floor = pv.answer(state_version=14, min_required_revision=5)
    assert outcome(obs(body=body(state_version=14), applied=ret(floor)))[0] == "refetch"
    scoped = pv.answer(state_version=14, revoked_scopes=[{"t": {}}])
    got = outcome(obs(body=body(state_version=14), applied=ret(scoped)))
    assert got == ("deny", "passport_check_scope_entry")


def test_an_expired_applied_answer_neither_merges_nor_rescues() -> None:
    assert outcome(obs(body=body(state_version=13), applied=ret(REVOKED13, expired=True))) == ("proceed", "ok")
    got = outcome(obs(body=body(state_version=12), applied=ret(REVOKED13, expired=True)))
    assert got == ("deny", "passport_check_superseded")


def test_an_applied_answer_for_another_subject_is_ignored() -> None:
    other = dict(REVOKED13, subject="another")
    assert outcome(obs(body=body(state_version=12), applied=ret(other))) == ("proceed", "ok")


def test_the_merge_never_lifts_a_revoked_older_answer_whatever_the_order_of_arrival() -> None:
    for newer, older in ((REVOKED13, pv.answer(state_version=13)), (pv.answer(state_version=13), REVOKED13)):
        got = outcome(obs(body=json.dumps(newer).encode(), applied=ret(older)))
        assert got == ("deny", "passport_check_revoked")


def test_an_applied_answer_that_is_not_an_answer_is_malformed_in_a_receipt() -> None:
    pred = pv.predicate(pv.observation(applied=ret(REVOKED13)))
    pred["applied"]["bodyB64"] = base64.b64encode(json.dumps(dict(REVOKED13, revoked="true")).encode()).decode()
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
    # Held one second, a caller that calls it a first use is believed; held longer it is not, whatever the limit.
    for limit in (1, 5):
        o = obs(cache=("max-age=3600",), decided=_at(limit + 1e-6), irreversible=True, limit=limit)
        assert outcome(o) == ("deny", "passport_check_irreversible_reuse"), limit
    assert outcome(obs(cache=("max-age=3600",), decided=_at(1), irreversible=True, limit=1)) == ("proceed", "ok")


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


# --- repair r3: the age of an answer a caller reuses for an irreversible action ----------------------------------------


def _verify(o: pc.Observation) -> tuple[str, str]:
    """The receipt of ``o`` as signed with the decision the rule gives, read by ``verify_receipt``."""
    pred = pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                           timestamps=_stamps_of(o))
    got = pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))
    return got.decision.outcome, got.decision.code


def _signed_as_proceed(o: pc.Observation) -> dict[str, Any]:
    pred = pv.predicate((o, _stamps_of(o)), outcome="proceed", code="ok")
    return pc.sign_receipt(pv.SIGNER, pred)


def _stamps_of(o: pc.Observation) -> dict[str, str]:
    stamps = {"decidedAt": _rfc3339(o.decided_at_us)}
    if isinstance(o.received, pc.Response):
        stamps["requestedAt"] = _rfc3339(o.received.requested_at_us)
        stamps["receivedAt"] = _rfc3339(o.received.received_at_us)
    if o.applied is not None:
        stamps["appliedRequestedAt"] = _rfc3339(o.applied.requested_at_us)
        stamps["appliedReceivedAt"] = _rfc3339(o.applied.received_at_us)
    return stamps


def _reuse_cases() -> list[tuple[str, pc.Observation]]:
    far = body(evaluated_at=_at(290))
    return [
        ("L1 limit 0 at the evaluated instant", obs(reused=True, irreversible=True, limit=0)),
        ("L2 limit 0, evaluated_at ahead", obs(body=body(evaluated_at=_at(10)), decided=_at(1), reused=True,
                                                 irreversible=True, limit=0)),
        ("L3 evaluated_at 290 s ahead, held 200 s, limit 5 s", obs(body=far, cache=("max-age=600",), decided=_at(200),
                                                                    reused=True, irreversible=True)),
        ("L4 Age 200, held 1 s, limit 5 s", obs(cache=("max-age=600",), age=("200",), decided=_at(1), reused=True,
                                                 irreversible=True)),
        ("L4b Age 200, held 1 s, limit 5 s, evaluated_at ahead", obs(body=body(evaluated_at=_at(100)),
                                                                      cache=("max-age=600",), age=("200",),
                                                                      decided=_at(1), reused=True, irreversible=True)),
        ("held 200 s, flag lowered", obs(cache=("max-age=3600",), decided=_at(200), irreversible=True)),
    ]


@pytest.mark.parametrize(("label", "o"), _reuse_cases(), ids=lambda v: v if isinstance(v, str) else "")
def test_a_reused_answer_older_than_the_limit_by_any_clock_denies_and_its_receipt_is_refused(
        label: str, o: pc.Observation) -> None:
    assert outcome(o) == ("deny", "passport_check_irreversible_reuse"), label
    assert _verify(o) == ("deny", "passport_check_irreversible_reuse")
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_proceed_unsupported"):
        pc.verify_receipt(_signed_as_proceed(o), keys(pv.SIGNER))


@pytest.mark.parametrize("reused", [True, False])
@pytest.mark.parametrize("limit", [0, 1, 5, 86400])
def test_the_limit_is_judged_on_the_larger_of_the_two_ages(limit: int, reused: bool) -> None:
    """A reuse is judged on the larger of the responder's clock and Age plus holding, and limit 0 passes none. A first
    use (recorded as one and held at most a second) is judged on the Age alone; held longer it is a reuse."""
    for held_s, age_s, ahead_s in ((0, 0, 0), (limit, 0, 0), (0, limit, 0), (0, 0, min(limit, 300))):
        o = obs(body=body(evaluated_at=_at(ahead_s)), cache=("max-age=999999",), age=(str(age_s),) if age_s else (),
                decided=_at(held_s), reused=reused, irreversible=True, limit=limit)
        if not reused and held_s <= 1:
            passes = age_s <= limit
        else:
            passes = limit != 0 and max(held_s, age_s) <= limit
        assert (outcome(o) == ("proceed", "ok")) is passes, (limit, reused, held_s, age_s, ahead_s)


# --- first use: the Age a cache reports counts against the irreversible limit (ruling 2, option C) -------------------

#: The ruling's case table: (case, Age field values, seconds held, limit, irreversible, expected outcome and code).
_IRREVERSIBLE_REUSE = ("deny", "passport_check_irreversible_reuse")
_FIRST_USE_CASES = [
    ("A1 Age 200, limit 5", ("200",), 0, 5, True, _IRREVERSIBLE_REUSE),
    ("A2 Age 599, limit 0", ("599",), 0, 0, True, _IRREVERSIBLE_REUSE),
    ("c1 no Age, limit 0", (), 0, 0, True, ("proceed", "ok")),
    ("c2 Age 0, limit 0", ("0",), 0, 0, True, ("proceed", "ok")),
    ("c3 Age 0, held exactly 1 s, limit 0", ("0",), 1, 0, True, ("proceed", "ok")),
    ("c4 Age 1, limit 0", ("1",), 0, 0, True, _IRREVERSIBLE_REUSE),
    ("c5 Age 5, limit 5", ("5",), 0, 5, True, ("proceed", "ok")),
    ("c6 Age 6, limit 5", ("6",), 0, 5, True, _IRREVERSIBLE_REUSE),
    ("c7 Age 599, limit 0, reversible", ("599",), 0, 0, False, ("proceed", "ok")),
    ("c10 Age 599, held 0.5 s, limit 86400", ("599",), 0.5, 86400, True, ("proceed", "ok")),
    ("lifetime: Age 600 under max-age=600", ("600",), 0, 86400, True, ("deny", "passport_check_stale")),
]


def _first_use(age: tuple[str, ...], held_s: float = 0, limit: int = 5, irreversible: bool = True,
               **kw: Any) -> pc.Observation:
    return obs(cache=("max-age=600",), age=age, decided=_at(held_s), irreversible=irreversible, limit=limit, **kw)


@pytest.mark.parametrize(("label", "age", "held_s", "limit", "irreversible", "expected"), _FIRST_USE_CASES,
                         ids=[c[0] for c in _FIRST_USE_CASES])
def test_a_first_use_counts_the_age_a_cache_reports_against_the_irreversible_limit(
        label: str, age: tuple[str, ...], held_s: float, limit: int, irreversible: bool,
        expected: tuple[str, str]) -> None:
    """Section 5.3: freshness is computed per RFC 9111 "including Age", and an irreversible action never acts on an
    answer older than the limit. A first use is held to the limit by the Age a cache reports, not by its own holding."""
    o = _first_use(age, held_s, limit, irreversible)
    assert outcome(o) == expected, label
    assert _verify(o) == expected, label


def test_a_first_use_ignores_its_own_holding_but_not_the_age() -> None:
    assert outcome(_first_use(("0",), 0, 0)) == ("proceed", "ok")
    assert outcome(_first_use(("0",), 1, 0)) == ("proceed", "ok")  # held exactly one second: still a first use
    assert outcome(_first_use(("1",), 0, 0)) == _IRREVERSIBLE_REUSE
    assert outcome(_first_use(("0",), 1 + 1e-6, 0)) == _IRREVERSIBLE_REUSE  # held longer: a reuse, and limit 0
    assert outcome(_first_use(("5",), 1, 5)) == ("proceed", "ok")  # Age 5 held a second, limit 5: holding not added


@pytest.mark.parametrize("limit", [0, 1, 5, 86400])
def test_a_first_use_age_equal_to_the_limit_proceeds_and_one_more_second_denies(limit: int) -> None:
    def at_age(seconds: int) -> pc.Observation:
        return obs(cache=("max-age=999999",), age=(str(seconds),), irreversible=True, limit=limit)

    assert outcome(at_age(limit)) == ("proceed", "ok")
    assert outcome(at_age(limit + 1)) == _IRREVERSIBLE_REUSE


@pytest.mark.parametrize("age", [("1e3",), (" 0",), ("0 ",), ("٠",), ("0", "0"), ("",), ("+0",)])
@pytest.mark.parametrize("reused", [False, True])
@pytest.mark.parametrize("limit", [0, 5])
def test_a_malformed_age_denies_before_the_irreversible_limit(age: tuple[str, ...], reused: bool, limit: int) -> None:
    """An Age outside the grammar (an exponent, white space, a non-ASCII digit, two field lines, empty, a sign) is
    refused as such, before any limit reads it, for a first use and a reuse alike."""
    o = _first_use(age, 0, limit, reused=reused)
    assert outcome(o) == ("deny", "passport_check_age_invalid")
    assert outcome(_first_use(age, 0, limit, irreversible=False, reused=reused)) == ("deny", "passport_check_age_invalid")


@pytest.mark.parametrize("age", [("0",), ("5",), ("599",)])
def test_a_single_use_answer_with_an_age_is_stale_before_the_irreversible_limit(age: tuple[str, ...]) -> None:
    """Case c9 for an irreversible action: an answer no cache may serve that came with an Age is stale (step 3), before
    the first-use limit reads the Age, whatever its value."""
    assert outcome(obs(cache=(), age=age, irreversible=True, limit=0)) == ("deny", "passport_check_stale")
    assert outcome(obs(cache=("no-store, max-age=600",), age=age, irreversible=True, limit=0)) == (
        "deny", "passport_check_stale")


@pytest.mark.parametrize("age", [("1",), ("200",), ("599",)])
@pytest.mark.parametrize("limit", [0, 5])
def test_the_first_use_age_rule_does_not_reach_a_reversible_action(age: tuple[str, ...], limit: int) -> None:
    assert outcome(_first_use(age, 0, limit, irreversible=False)) == ("proceed", "ok")


@pytest.mark.parametrize(("age", "limit"), [(("599",), 0), (("200",), 5), (("6",), 5), (("1",), 0)])
def test_a_receipt_signed_as_proceed_on_a_cache_aged_first_use_is_refused(age: tuple[str, ...], limit: int) -> None:
    o = _first_use(age, 0, limit)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_proceed_unsupported") as refused:
        pc.verify_receipt(_signed_as_proceed(o), keys(pv.SIGNER))
    assert refused.value.code == "passport_receipt_proceed_unsupported"
    assert str(refused.value) == "passport_receipt_proceed_unsupported: passport_check_irreversible_reuse"


def test_the_first_use_age_rule_judges_the_new_answer_before_any_retained_one() -> None:
    """The rule reads only the new answer: a cache-aged first use denies whether a retained answer would be merged with
    it (equal versions), would decide instead of it (a lower new version), or is superseded by it (a higher one)."""
    young = pv.retained(pv.answer(state_version=13))
    for version in (12, 13, 14):
        aged = _first_use(("200",), 0, 5, body=body(state_version=version), applied=young)
        assert outcome(aged) == _IRREVERSIBLE_REUSE, version
        assert outcome(_first_use(("5",), 0, 5, body=body(state_version=version), applied=young)) == ("proceed", "ok")


# --- repair r3: a retained answer that decides, and the headers a reader rechecks it by ----------------------------------


def _retained_old(seconds: int, **changes: Any) -> pc.Applied:
    return pv.retained(pv.answer(state_version=13, evaluated_at=_at(-seconds), **changes))


def test_a_retained_answer_that_decides_is_judged_by_the_irreversible_limit() -> None:
    held = _retained_old(60)
    for newer in (body(state_version=12), body(state_version=12, revoked=True)):
        assert outcome(obs(body=newer, applied=held, irreversible=True)) == ("deny", "passport_check_irreversible_reuse")
        assert outcome(obs(body=newer, applied=held)) == ("proceed", "ok")  # reversible: the limit does not apply
    young = _retained_old(5)
    assert outcome(obs(body=body(state_version=12), applied=young, irreversible=True)) == ("proceed", "ok")
    assert outcome(obs(body=body(state_version=12), applied=pv.retained(pv.answer(state_version=13,
                                                                                   evaluated_at=_at(-5 - 1e-6))),
                       irreversible=True)) == ("deny", "passport_check_irreversible_reuse")
    assert outcome(obs(body=body(state_version=12), applied=young, irreversible=True, limit=0)) == (
        "deny", "passport_check_irreversible_reuse")


def test_a_retained_answer_held_long_or_aged_by_a_cache_is_older_than_it_says() -> None:
    fresh_answer = pv.answer(state_version=13)
    aged = pv.retained(fresh_answer, age=("100",))
    assert outcome(obs(body=body(state_version=12), applied=aged, irreversible=True)) == (
        "deny", "passport_check_irreversible_reuse")
    held = pv.retained(fresh_answer, received=_at(-100))
    assert outcome(obs(body=body(state_version=12), applied=held, irreversible=True)) == (
        "deny", "passport_check_irreversible_reuse")


def test_a_retained_answer_dated_beyond_the_skew_from_its_receipt_is_an_impossible_observation() -> None:
    """The rule could never have applied it when it arrived, so no caller applied it: the observation is impossible."""
    ahead = pv.retained(pv.answer(state_version=13, evaluated_at=_at(300 + 1e-6)))
    assert outcome(obs(body=body(state_version=12), applied=ahead)) == ("deny", "passport_check_observation_invalid")
    assert outcome(obs(body=body(state_version=12), applied=pv.retained(pv.answer(state_version=13,
                                                                                    evaluated_at=_at(300))))) == (
        "proceed", "ok")


def test_a_retained_answer_that_decides_gives_the_same_verdict_through_a_receipt() -> None:
    o = obs(body=body(state_version=12), applied=_retained_old(60), irreversible=True)
    assert _verify(o) == ("deny", "passport_check_irreversible_reuse")


_REVOKED = ("deny", "passport_check_revoked")
_SUPERSEDED = ("deny", "passport_check_superseded")
_IMPOSSIBLE = ("deny", "passport_check_observation_invalid")


@pytest.mark.parametrize(("cache", "age", "expected"), [
    (("max-age=60",), (), _REVOKED), (("max-age=0",), (), _SUPERSEDED), ((), (), _SUPERSEDED),
    (("no-store, max-age=60",), (), _SUPERSEDED), (("max-age=60",), ("59",), _SUPERSEDED),
    (("max-age=60",), ("60",), _IMPOSSIBLE), (("max-age=3600",), ("junk",), _IMPOSSIBLE),
    (("max-age=3600",), ("1", "1"), _IMPOSSIBLE), (("max-age=3600",), (), _REVOKED),
])  # fmt: skip
def test_whether_a_retained_answer_is_expired_is_derived_from_its_headers(cache: tuple[str, ...], age: tuple[str, ...],
                                                                         expected: tuple[str, str]) -> None:
    """The retained answer is received one second before the decision; a lower newer answer is superseded exactly when
    the retained one is past its directive, whatever the caller thinks. One stale or unreadable when it arrived could
    never have been applied, so recording it is an impossible observation."""
    applied = pv.retained(REVOKED13, received=_at(-1), cache=cache, age=age)
    assert outcome(obs(body=body(state_version=12), applied=applied)) == expected


def test_a_receipt_records_the_retained_answers_headers_and_no_bare_expired_flag() -> None:
    pred = pv.predicate(pv.observation(applied=ret(REVOKED13)))
    assert set(pred["applied"]) == {"issuer", "bodyB64", "requestedAt", "receivedAt", "cacheControl", "age"}
    assert pred["applied"]["issuer"] == pv.ISSUER
    assert base64.b64decode(pred["applied"]["bodyB64"]) == ret(REVOKED13).body
    assert "expired" not in json.dumps(pred["applied"])


@pytest.mark.parametrize(("member", "value"), [
    ("expired", False), ("receivedAt", "yesterday"), ("receivedAt", "2026-10-15T14:03:12Z"), ("cacheControl", "max-age=60"),
    ("cacheControl", [1]), ("age", ["1"] * 17), ("answer", None), ("bodyB64", "eyJ="),
    ("bodyB64", base64.b64encode(b'{"revoked": false}').decode()),
    ("issuer", None), ("issuer", ""), ("issuer", 5), ("issuer", "x" * 2049), ("issuer", DELETE),
    ("requestedAt", "yesterday"), ("requestedAt", "2026-10-15T14:03:11.000001Z"), ("requestedAt", DELETE),
    ("receivedAt", DELETE),
])  # fmt: skip
def test_a_retained_answer_record_outside_its_shape_is_malformed(member: str, value: Any) -> None:
    pred = pv.predicate(pv.observation(applied=ret(REVOKED13)))
    if value is DELETE:
        del pred["applied"][member]
    else:
        pred["applied"][member] = value
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))


def test_a_receipt_whose_retained_headers_make_it_expired_cannot_be_recorded_as_proceed() -> None:
    o = obs(body=body(state_version=12), applied=ret(REVOKED13, expired=True))
    env = pc.sign_receipt(pv.SIGNER, pc.predicate_of(
        o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
        timestamps=dict(_stamps_of(o))) | {"decision": {"outcome": "proceed", "code": "ok"}})
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_proceed_unsupported"):
        pc.verify_receipt(env, keys(pv.SIGNER))


@pytest.mark.parametrize("stamp", ["appliedReceivedAt", "appliedRequestedAt", "receivedAt", "requestedAt", "decidedAt"])
def test_predicate_of_wants_every_timestamp(stamp: str) -> None:
    o, stamps = pv.observation(applied=ret(REVOKED13))
    del stamps[stamp]
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL, timestamps=stamps)


@pytest.mark.parametrize("change", [{"received": None}, {"received": "x"}, {"asked": None}, {"applied": "x"}])
def test_predicate_of_records_only_an_observation_the_rule_reads(change: dict[str, Any]) -> None:
    o = _observation_with(**change)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                        timestamps={"decidedAt": NOW, "receivedAt": NOW})


# --- repair r3: an observation built by hand is checked as a receipt's is --------------------------------------------------

NAN, INF = float("nan"), float("inf")


def _observation_with(**changes: Any) -> pc.Observation:
    base = obs()
    return pc.Observation(**{**{f: getattr(base, f) for f in pc.Observation.__dataclass_fields__}, **changes})


def _resp(**changes: Any) -> pc.Response:
    base = obs().received
    assert isinstance(base, pc.Response)
    return pc.Response(**{**{f: getattr(base, f) for f in pc.Response.__dataclass_fields__}, **changes})


def _held(**changes: Any) -> pc.Held:
    base = obs().held
    assert base is not None
    return pc.Held(**{**{f: getattr(base, f) for f in pc.Held.__dataclass_fields__}, **changes})


_ANY: tuple[Any, ...] = (None, "x", "13", NAN, INF, -1, 1.5, True, {}, [], 2**53)
_BAD_SUBJECTS: tuple[Any, ...] = (5, NAN, INF, [], {}, True, "\ud800")
_BAD_APPLIED_MEMBERS = (
    [("revoked", v) for v in _ANY if v is not True] + [("revoked", "true"), ("revoked", 1), ("revoked", 0)]
    + [("revoked_scopes", v) for v in _ANY if v != []] + [("revoked_scopes", ""), ("revoked_scopes", 0)]
    + [(m, v) for m in ("min_required_revision", "state_version") for v in _ANY]
    + [("evaluated_at", v) for v in _ANY] + [("evaluated_at", "not a time"), ("evaluated_at", "2026-10-15T14:03:11")]
    + [("subject", v) for v in _BAD_SUBJECTS])  # fmt: skip


@pytest.mark.parametrize(("member", "value"), _BAD_APPLIED_MEMBERS)
@pytest.mark.parametrize("newer_version", [12, 13, 14])
def test_a_retained_answer_that_is_not_a_section_5_1_answer_denies_whatever_the_order(
        member: str, value: Any, newer_version: int) -> None:
    older = dict(pv.answer(state_version=13), **{member: value})
    got = outcome(obs(body=body(state_version=newer_version), applied=pv.retained(older)))
    assert got == ("deny", "passport_check_observation_invalid")


@pytest.mark.parametrize("member", ["subject", "revoked", "revoked_scopes", "min_required_revision", "evaluated_at",
                                    "state_version"])
def test_a_retained_answer_missing_a_member_denies(member: str) -> None:
    older = {k: v for k, v in pv.answer(state_version=13).items() if k != member}
    assert outcome(obs(applied=pv.retained(older))) == ("deny", "passport_check_observation_invalid")


def test_the_nan_state_version_that_hid_a_revoked_answer_denies() -> None:
    older = dict(REVOKED13, state_version=NAN)
    assert outcome(obs(applied=pv.retained(older))) == ("deny", "passport_check_observation_invalid")


_R13 = json.dumps(REVOKED13).encode()


def _ap(body: Any, cache: Any = (), age: Any = (), at: Any = T0) -> pc.Applied:
    """An applied answer built by hand, by keyword, from the held issuer, asked for and received at ``at``; its members
    may be of any type, so that the admission is what refuses them."""
    return pc.Applied(issuer=pv.ISSUER, body=body, cache_control=cache, age=age, requested_at_us=at, received_at_us=at)


@pytest.mark.parametrize("applied", [
    "not applied", {"body": _R13}, _ap(b'{"revoked": true}'), _ap(_R13, at=NAN), _ap(_R13, at=T0 + 1),
    _ap(_R13, ("max-age=60",) * 17), _ap(_R13, (1,)), _ap(_R13, age=(5,)), _ap(_R13, "max-age=60"),
    _ap(_R13, ["max-age=60"]), _ap(json.dumps(REVOKED13)), _ap(bytearray(_R13)), _ap(b""), _ap(b"[" + _R13 + b"]"),
    _ap(_R13[:-1] + b', "revoked": false}'),
])
def test_a_hand_built_applied_of_the_wrong_shape_denies(applied: Any) -> None:
    assert outcome(_observation_with(applied=applied)) == ("deny", "passport_check_observation_invalid")


@pytest.mark.parametrize(("member", "value"), [
    ("decided_at_us", NAN), ("decided_at_us", INF), ("decided_at_us", "0"), ("decided_at_us", None), ("decided_at_us", True),
    ("decided_at_us", T0 + 1.5), ("decided_at_us", 2**53), ("reused", 1), ("reused", None), ("irreversible", 0),
    ("irreversible_limit_s", NAN), ("irreversible_limit_s", -1), ("irreversible_limit_s", 86401),
    ("irreversible_limit_s", 5.0), ("irreversible_limit_s", True), ("irreversible_limit_s", None),
    ("answered_by", None), ("answered_by", ""), ("answered_by", 5), ("asked", None), ("asked", {}),
    ("asked", {"subject": 5}), ("asked", {"subject": "a", "authority": "b", "identifier": "c"}),
    ("asked", {"authority": "a"}), ("asked", ["subject"]), ("held", "held"), ("received", None), ("received", "x"),
    ("answered_by", "x" * 2049), ("asked", {"subject": "x" * 2049}), ("asked", {"subject": ""}),
    ("received", pc.Unanswered("gone")), ("received", pc.Unanswered(5)),  # type: ignore[arg-type]
])
def test_every_observation_member_outside_its_type_or_bound_denies_and_never_raises(member: str, value: Any) -> None:
    assert outcome(_observation_with(**{member: value})) == ("deny", "passport_check_observation_invalid")


@pytest.mark.parametrize(("member", "value"), [
    ("revision", NAN), ("revision", "3"), ("revision", -1), ("revision", True), ("revision", 3.0), ("revision", None),
    ("issuer", None), ("issuer", ""), ("subject", 5), ("sha256", "z" * 64), ("sha256", None), ("refetched", 0),
    ("refetched", None),
])
def test_every_held_member_outside_its_type_or_bound_denies(member: str, value: Any) -> None:
    assert outcome(_observation_with(held=_held(**{member: value}))) == ("deny", "passport_check_observation_invalid")


@pytest.mark.parametrize(("member", "value"), [
    ("status", NAN), ("status", "200"), ("status", None), ("status", True), ("status", 200.0), ("body", "{}"),
    ("body", None), ("body", bytearray(b"{}")), ("cache_control", "max-age=60"), ("cache_control", (5,)),
    ("cache_control", (None,)), ("cache_control", ("max-age=60",) * 17), ("cache_control", ("x" * 1025,)),
    ("age", (5,)), ("age", "5"), ("age", ("\ud800",)), ("received_at_us", NAN), ("received_at_us", "0"),
    ("received_at_us", None), ("received_at_us", INF), ("status", 99), ("status", 600), ("cache_control", ["max-age=60"]),
    ("requested_at_us", NAN), ("requested_at_us", None), ("requested_at_us", "0"), ("requested_at_us", T0 - 0.5),
    ("requested_at_us", True), ("requested_at_us", T0 + 1),
])
def test_every_response_member_outside_its_type_or_bound_denies(member: str, value: Any) -> None:
    got = outcome(_observation_with(received=_resp(**{member: value})))
    assert got == ("deny", "passport_check_observation_invalid")


def test_a_nan_clock_cannot_make_an_answer_fresh() -> None:
    assert outcome(_observation_with(decided_at_us=NAN, reused=True, irreversible=True)) == (
        "deny", "passport_check_observation_invalid")


def test_the_rule_given_something_that_is_not_an_observation_denies() -> None:
    junks: tuple[Any, ...] = (None, "obs", {}, 5)
    for junk in junks:
        assert pc.decide(junk) == pc.Decision("deny", "passport_check_observation_invalid")


def test_a_valid_observation_is_valid_and_an_unanswered_one_too() -> None:
    assert pc.observation_ok(obs()) and pc.observation_ok(obs(unanswered="timeout"))
    assert pc.observation_ok(_observation_with(held=None))


# --- repair r3: Cache-Control is read by its RFC 9110 grammar -----------------------------------------------------------------


QUOTED_COMMA = 'ext=", max-age=9999 ,", max-age=5'


def test_a_comma_inside_a_quoted_string_is_not_a_separator() -> None:
    assert pc.lifetime_us([QUOTED_COMMA]) == 5 * S
    assert outcome(obs(cache=(QUOTED_COMMA,), age=("100",), body=body(evaluated_at=_at(-100)))) == (
        "deny", "passport_check_stale")


def test_a_quoted_string_spanning_two_field_lines_spoils_the_field() -> None:
    """Field lines join only because each is a list of its own (RFC 9110 section 5.3), so each is read alone."""
    assert pc.lifetime_us(['ext="a', 'max-age=9999", max-age=5']) == 0
    assert pc.lifetime_us(['ext="a, max-age=9999", max-age=5']) == 5 * S


@pytest.mark.parametrize("line", [
    "max-age =5, max-age=600",      # white space before "="
    "max‐age=5, max-age=600",  # a Unicode hyphen
    "\x0bmax-age=5, max-age=600",   # a vertical tab is not optional white space
    "max-age=5, max-age=600, @bad",  # one directive outside the grammar spoils the field
    'max-age=5, ext="open',          # an open quoted-string
    'max-age=5, ext="a\x00b"',       # a control character in a quoted-string
    "max-age=5, =x", "max-age=5, a=", "max-age=5, a=b=c", "max-age=5, a b", "max-age=5, é=1",
    "max-age=5; max-age=600", "max-age=5\n, max-age=600",
])
def test_one_directive_outside_the_grammar_leaves_the_field_without_a_lifetime(line: str) -> None:
    assert pc.lifetime_us([line]) == 0
    assert outcome(obs(cache=(line,), age=("100",), body=body(evaluated_at=_at(-100)))) == (
        "deny", "passport_check_stale")
    assert outcome(obs(cache=(line,), decided=_at(1), reused=True)) == ("deny", "passport_check_not_reusable")
    assert outcome(obs(cache=(line,))) == ("proceed", "ok")  # applied once with no Age


@pytest.mark.parametrize("line", ['ext="a, b", max-age=5', 'ext="a\\"b, max-age=9", max-age=5', 'ext="é", max-age=5',
                                  "private,  ,max-age=5", "x-ext=token, MAX-AGE=5"])
def test_directives_inside_the_grammar_read_as_before(line: str) -> None:
    assert pc.lifetime_us([line]) == 5 * S


# --- repair r3: a DSSE envelope with exactly its members --------------------------------------------------------------------


def _signed() -> dict[str, Any]:
    return pv.envelope(pv.predicate(pv.observation()))


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(extra="x"), lambda e: e.update(payload_type="x"),
    lambda e: e["signatures"][0].update(z=1), lambda e: e["signatures"][0].update(keyid=5),
    lambda e: e["signatures"][0].pop("sig"), lambda e: e.update(signatures=[e["signatures"][0], "x"]),
    lambda e: e.update(signatures=[]), lambda e: e.update(signatures={}), lambda e: e.pop("signatures"),
    lambda e: e.update(signatures=5), lambda e: e.pop("payload"),
])
def test_an_envelope_with_a_member_nothing_signs_is_refused(mutate: Any) -> None:
    env = _signed()
    mutate(env)
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_signature_unverified"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_an_envelope_without_a_keyid_is_accepted() -> None:
    env = _signed()
    del env["signatures"][0]["keyid"]
    assert pc.verify_receipt(env, keys(pv.SIGNER)).decision.outcome == "proceed"


# --- design r4: one freshness judgment for every answer applied, and the record's one admission -------------------------


@pytest.mark.parametrize("cache", [(), ("no-store, max-age=60",), ("no-cache",), ("max-age=0",), ("max-age = 5",)])
@pytest.mark.parametrize("age", [("0",), ("1",)])
def test_a_single_use_answer_with_any_age_is_stale(cache: tuple[str, ...], age: tuple[str, ...]) -> None:
    """RFC 9111 section 5.1: an Age says a cache served the answer, and no cache may serve one that is single-use."""
    assert outcome(obs(cache=cache, age=age)) == ("deny", "passport_check_stale")
    assert outcome(obs(cache=cache)) == ("proceed", "ok")


def test_an_answer_with_a_lifetime_and_age_zero_is_fresh() -> None:
    assert outcome(obs(cache=("max-age=60",), age=("0",))) == ("proceed", "ok")


def test_a_reused_answer_evaluated_before_it_arrived_is_older_than_its_holding() -> None:
    """The responder's clock counts too: evaluated 30 s before it arrived, an answer reused at once is 30 s old."""
    o = obs(body=body(evaluated_at=_at(-30)), reused=True, irreversible=True)
    assert outcome(o) == ("deny", "passport_check_irreversible_reuse")
    assert outcome(obs(body=body(evaluated_at=_at(-5)), reused=True, irreversible=True)) == ("proceed", "ok")
    assert outcome(obs(body=body(evaluated_at=_at(-30)), reused=True)) == ("proceed", "ok")


def test_a_retained_answer_evaluated_long_before_its_receipt_is_an_impossible_observation() -> None:
    """Section 5.3's evaluated_at bound holds for the retained answer as for the new one, and at its own receipt:
    received just now under an hour's lifetime but evaluated a week ago, it was stale when it arrived, so no caller
    applied it. Recorded as applied, it is impossible, whatever the new answer's version (the merge at equal versions
    used to proceed past a revoked retained answer: a fail-open now closed)."""
    week = pv.retained(pv.answer(state_version=13, evaluated_at=_at(-7 * 86400)))
    assert outcome(obs(body=body(state_version=12), applied=week)) == _IMPOSSIBLE
    stale_revoked = pv.retained(dict(REVOKED13, evaluated_at=_at(-7 * 86400)))
    assert outcome(obs(body=body(state_version=13), applied=stale_revoked)) == _IMPOSSIBLE
    edge = pv.retained(pv.answer(state_version=13, evaluated_at=_at(-(3600 + 300))))
    assert outcome(obs(body=body(state_version=12), applied=edge)) == ("proceed", "ok")


def test_a_retained_answer_for_a_null_subject_never_counts() -> None:
    null = pv.retained(dict(REVOKED13, subject=None))
    assert outcome(obs(body=body(state_version=12), applied=null)) == ("proceed", "ok")


def test_a_retained_answer_that_decides_is_held_to_the_limit_but_one_that_merges_is_not() -> None:
    """A substituted retained answer is what the proceed rests on; in a merge it can only restrict."""
    old_floor = _retained_old(60, min_required_revision=1)
    assert outcome(obs(body=body(state_version=13), applied=old_floor, irreversible=True)) == ("proceed", "ok")
    assert outcome(obs(body=body(state_version=12), applied=old_floor, irreversible=True)) == (
        "deny", "passport_check_irreversible_reuse")


@pytest.mark.parametrize("envelope", [5, None, "x", [], {"payload": "", "payloadType": "", "signatures": [], "x": 1}])
def test_something_that_is_not_an_envelope_is_refused(envelope: Any) -> None:
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_signature_unverified"):
        pc.verify_receipt(envelope, keys(pv.SIGNER))


def test_the_retained_answer_is_recorded_as_the_bytes_received() -> None:
    raw = b'{"state_version":13 , "subject":"' + pv.SUBJECT.encode() + (b'","revoked":true,"revoked_scopes":[],'
                                                                       b'"min_required_revision":1,"evaluated_at":"'
                                                                       + NOW.encode() + b'"}')
    o = obs(body=body(state_version=12), applied=_ap(raw, ("max-age=60",)))
    pred = pv.predicate((o, _stamps_of(o)))
    assert base64.b64decode(pred["applied"]["bodyB64"]) == raw
    assert _verify(o) == ("deny", "passport_check_revoked")


def test_asked_by_subject_with_no_passport_held_the_answer_must_be_about_that_subject() -> None:
    o = pc.Observation(asked={"subject": "another"}, held=None, answered_by=pv.ISSUER, received=obs().received,
                       applied=None, decided_at_us=T0, reused=False, irreversible=False)
    assert outcome(o) == ("deny", "passport_check_subject_mismatch")


# --- v2, D4: a retained answer from another issuer is ignored, as one for another subject is ----------------------------

OTHER_ISSUER = "https://other-issuer.example.com"


def _receipt_outcome(obs_stamps: tuple[pc.Observation, dict[str, str]]) -> tuple[str, str]:
    """The decision a reader gets from the receipt of an observation signed with the decision the rule gives."""
    got = pc.verify_receipt(pv.envelope(pv.predicate(obs_stamps)), keys(pv.SIGNER))
    return got.decision.outcome, got.decision.code


def _refused(pred: dict[str, Any]) -> str:
    """The code ``verify_receipt`` refuses the signed ``pred`` with."""
    with pytest.raises(pc.PassportCheckRefused) as refused:
        pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER))
    return refused.value.code


@pytest.mark.parametrize("new_version", [12, 13, 14])
@pytest.mark.parametrize("new_revoked", [True, False])
@pytest.mark.parametrize("old_revoked", [True, False])
def test_a_retained_answer_from_another_issuer_is_ignored_whatever_the_order(new_version: int, new_revoked: bool,
                                                                             old_revoked: bool) -> None:
    """Revocation Check v1 sections 5.1 and 5.4: a subject is the issuer's opaque identifier and its state_version is
    kept per subject at one responder, so another issuer's answer for the same string is about another subject. It is
    ignored: neither merged, nor substituted for a lower new answer, nor a denial of its own."""
    older = pv.retained(pv.answer(state_version=13, revoked=old_revoked), issuer=OTHER_ISSUER)
    alone = ("deny", "passport_check_revoked") if new_revoked else ("proceed", "ok")
    observed = pv.observation(body(state_version=new_version, revoked=new_revoked), applied=older)
    assert outcome(observed[0]) == alone
    assert _receipt_outcome(observed) == alone


def test_a_retained_answer_from_another_issuer_does_not_decide_for_an_irreversible_action() -> None:
    """A lower new answer and a retained one 60 s old: from the same issuer the retained one decides and is held to the
    limit; from another issuer the new answer alone decides."""
    for issuer, expected in ((OTHER_ISSUER, ("proceed", "ok")), (pv.ISSUER, _IRREVERSIBLE_REUSE)):
        older = pv.retained(pv.answer(state_version=13, evaluated_at=_at(-60)), issuer=issuer)
        assert outcome(obs(body=body(state_version=12), applied=older, irreversible=True)) == expected, issuer


def test_a_retained_answer_from_the_same_issuer_still_decides() -> None:
    """Section 5.4 as written, the control of vector PC-53: a lower revoked new answer is discarded for a higher one
    from the same issuer."""
    older = pv.retained(pv.answer(state_version=13), issuer=pv.ISSUER)
    assert outcome(obs(body=body(state_version=12, revoked=True), applied=older)) == ("proceed", "ok")


def test_a_retained_answer_from_another_issuer_is_ignored_when_no_passport_is_held() -> None:
    """With no Passport held the answering issuer is the only issuer, so the retained answer is bound to it."""
    received = obs(body=body(state_version=12, revoked=True)).received
    for issuer, expected in ((OTHER_ISSUER, ("deny", "passport_check_revoked")), (pv.ISSUER, ("proceed", "ok"))):
        older = pv.retained(pv.answer(state_version=13), issuer=issuer)
        assert outcome(_observation_with(held=None, received=received, applied=older)) == expected, issuer


@pytest.mark.parametrize("issuer", ["HTTPS://ISSUER.EXAMPLE.COM", "https://Issuer.example.com",
                                    "https://issuer.example.com/", "https://issuer.example.com ",
                                    "https://issuer.example.com\u200b"])
def test_the_retained_issuer_is_compared_exactly(issuer: str) -> None:
    """Code-point equality, as for the new answer's issuer: no case folding, no URL normalisation."""
    older = pv.retained(pv.answer(state_version=13), issuer=issuer)
    assert outcome(obs(body=body(state_version=12, revoked=True), applied=older)) == ("deny", "passport_check_revoked")


@pytest.mark.parametrize("issuer", [None, "", 5, "x" * 2049, "\ud800", b"https://issuer.example.com"])
def test_a_hand_built_applied_with_an_issuer_outside_its_type_denies(issuer: Any) -> None:
    bad = dataclasses.replace(pv.retained(REVOKED13), issuer=issuer)
    assert outcome(obs(applied=bad)) == _IMPOSSIBLE


def test_asked_by_identity_another_issuers_answer_denies() -> None:
    """The issuer check binds whatever the caller asked by: a subject or an identity."""
    by_identity = {"authority": "https://idp.example", "identifier": "a"}
    o = _observation_with(asked=by_identity, answered_by=OTHER_ISSUER)
    assert outcome(o) == ("deny", "passport_check_issuer_mismatch")
    assert outcome(_observation_with(asked=by_identity)) == ("proceed", "ok")


# --- v2, D3: a retained answer is admitted only if the rule could have applied it when it arrived ------------------------


@pytest.mark.parametrize(("ahead_s", "admitted"), [(301, False), (300, True), (300 + 1e-6, False)])
@pytest.mark.parametrize("held_s", [0, 100])
def test_an_equal_version_retained_answer_dated_beyond_the_skew_from_its_receipt_is_an_impossible_observation(
        ahead_s: float, admitted: bool, held_s: int) -> None:
    """Skew is a relation between two clocks, judged where they met: at the retained answer's receipt. Holding it does
    not bring it within the skew, so an answer 301 s ahead of its receipt and held 100 s is as impossible as one decided
    on at once."""
    older = pv.retained(dict(REVOKED13, evaluated_at=_at(ahead_s - held_s)), received=_at(-held_s))
    assert outcome(obs(body=body(state_version=13), applied=older)) == (_REVOKED if admitted else _IMPOSSIBLE)


def test_a_receipt_recording_a_retained_answer_dated_beyond_the_skew_from_its_receipt_is_malformed() -> None:
    pred = pv.predicate(pv.observation(body(state_version=13),
                                       applied=pv.retained(dict(REVOKED13, evaluated_at=_at(300)))))
    assert pc.verify_receipt(pc.sign_receipt(pv.SIGNER, pred), keys(pv.SIGNER)).decision == pc.Decision(*_REVOKED)
    future = base64.b64encode(json.dumps(dict(REVOKED13, evaluated_at=_at(301))).encode()).decode()
    assert _refused(pv._with(pred, ("applied", "bodyB64"), future)) == "passport_receipt_malformed"


@pytest.mark.parametrize("irreversible", [False, True])
@pytest.mark.parametrize(("decided_s", "reused"), [(0, False), (1, False), (150, True), (299, True)])
def test_an_answer_dated_beyond_the_skew_when_it_arrived_stays_in_the_future_however_long_it_is_held(
        irreversible: bool, decided_s: int, reused: bool) -> None:
    """The new answer, 400 s ahead of its receipt: reused 150 s later it is only 250 s ahead of the decision, but its
    skew was judged when it arrived."""
    o = obs(body=body(evaluated_at=_at(400)), cache=("max-age=600",), decided=_at(decided_s), reused=reused,
            irreversible=irreversible)
    assert outcome(o) == ("deny", "passport_check_evaluated_in_future")
    edge = obs(body=body(evaluated_at=_at(300)), cache=("max-age=600",), decided=_at(decided_s), reused=reused)
    assert outcome(edge) == ("proceed", "ok")


def test_a_retained_answer_that_decides_must_have_been_applicable_when_it_arrived() -> None:
    """A lower new answer and a retained one 400 s ahead of its own receipt, received 150 s ago: 250 s ahead of the
    decision, it was beyond the skew when it arrived, so it never decides."""
    beyond = pv.retained(pv.answer(state_version=13, evaluated_at=_at(250)), received=_at(-150))
    assert outcome(obs(body=body(state_version=12), applied=beyond)) == _IMPOSSIBLE
    edge = pv.retained(pv.answer(state_version=13, evaluated_at=_at(150)), received=_at(-150))
    assert outcome(obs(body=body(state_version=12), applied=edge)) == ("proceed", "ok")


@pytest.mark.parametrize(("label", "cache", "age", "evaluated_s"), [
    ("Age equal to the lifetime", ("max-age=60",), ("60",), 0),
    ("a malformed Age", ("max-age=3600",), ("junk",), 0),
    ("single-use with an Age", (), ("0",), 0),
    ("evaluated beyond lifetime plus skew before its receipt", ("max-age=3600",), (), -(3600 + 300) - 1e-6),
])  # fmt: skip
@pytest.mark.parametrize("new_version", [12, 13, 14])
def test_a_retained_answer_stale_on_arrival_is_an_impossible_observation(
        label: str, cache: tuple[str, ...], age: tuple[str, ...], evaluated_s: float, new_version: int) -> None:
    """A retained answer is judged as a first use at its own receipt by the one judgment; failing it there, no caller
    applied it, whatever the new answer's version."""
    older = pv.retained(pv.answer(state_version=13, evaluated_at=_at(evaluated_s)), cache=cache, age=age)
    assert outcome(obs(body=body(state_version=new_version), applied=older)) == _IMPOSSIBLE, label


def test_a_retained_answer_fresh_on_arrival_at_the_edge_is_admitted() -> None:
    for older in (pv.retained(pv.answer(state_version=13), cache=("max-age=60",), age=("59",)),
                  pv.retained(pv.answer(state_version=13, evaluated_at=_at(-(3600 + 300))))):
        assert outcome(obs(body=body(state_version=12), applied=older)) == ("proceed", "ok")


def test_a_receipt_recording_a_retained_answer_stale_on_arrival_is_malformed() -> None:
    pred = pv.predicate(pv.observation(body(state_version=12), applied=pv.retained(pv.answer(state_version=13),
                                                                                    cache=("max-age=60",))))
    assert _refused(pv._with(pred, ("applied", "age"), ["60"])) == "passport_receipt_malformed"


def test_a_revoked_retained_answer_is_admitted() -> None:
    """The control: applying a revoked answer was a deny, which a caller can have done."""
    assert pc.observation_ok(obs(applied=ret(REVOKED13)))
    for version in (12, 13):
        assert outcome(obs(body=body(state_version=version), applied=ret(REVOKED13))) == _REVOKED


# --- v2, D2: the current age is RFC 9111 corrected_age_value plus resident time ------------------------------------------


def test_the_response_delay_counts_toward_the_current_age_at_the_microsecond() -> None:
    """RFC 9111 section 4.2.3: Age is read relative to when the request was sent (corrected_age_value = age_value +
    response_delay). Age 50 under max-age=60, its request sent 10 s before its receipt, is 60 s old on arrival."""
    assert outcome(obs(age=("50",), requested=_at(-10))) == ("deny", "passport_check_stale")
    assert outcome(obs(age=("50",), requested=_at(-10 + 1e-6))) == ("proceed", "ok")
    assert outcome(obs(age=("50",))) == ("proceed", "ok")


def test_the_response_delay_counts_toward_the_reuse_limit() -> None:
    reuse: dict[str, Any] = {"age": ("2",), "cache": ("max-age=600",), "reused": True, "irreversible": True}
    assert outcome(obs(requested=_at(-4), **reuse)) == _IRREVERSIBLE_REUSE  # 2 + 4 > 5
    assert outcome(obs(requested=_at(-3), **reuse)) == ("proceed", "ok")  # 2 + 3 = 5


@pytest.mark.parametrize("delay_s", [3, 86400])
def test_a_first_use_does_not_count_the_response_delay_against_the_irreversible_limit(delay_s: int) -> None:
    """Section 5.3: with a limit of 0 the caller obtains an answer for that action, so its own wait for that answer is
    not counted against the limit; the Age a cache reports is."""
    first: dict[str, Any] = {"cache": ("max-age=999999",), "requested": _at(-delay_s), "irreversible": True,
                             "limit": 0}
    assert outcome(obs(age=("0",), **first)) == ("proceed", "ok")
    assert outcome(obs(**first)) == ("proceed", "ok")
    assert outcome(obs(age=("1",), **first)) == _IRREVERSIBLE_REUSE


@pytest.mark.parametrize(("delay_s", "expected"), [(150, _SUPERSEDED), (100, _SUPERSEDED),
                                                   (100 - 1e-6, ("proceed", "ok"))])
def test_the_retained_answers_response_delay_counts(delay_s: float, expected: tuple[str, str]) -> None:
    """Vector PC-65 at the microsecond: Age 3400 under max-age=3600, received 100 s before the decision. With a 150 s
    round trip it was 3550 s old on arrival (admitted) and is 3650 s old now (past its directive)."""
    older = pv.retained(pv.answer(state_version=13, evaluated_at=_at(-3650)), cache=("max-age=3600",), age=("3400",),
                        received=_at(-100), requested=_at(-100 - delay_s))
    assert outcome(obs(body=body(state_version=12), applied=older)) == expected


def test_a_request_after_its_response_is_an_impossible_observation() -> None:
    """A negative response delay would make an answer younger than its Age."""
    assert outcome(obs(requested=_at(0.5), decided=_at(1))) == _IMPOSSIBLE
    assert outcome(obs(requested=_at(0), decided=_at(1))) == ("proceed", "ok")
    late = pv.retained(pv.answer(state_version=13), requested=_at(0.5))
    assert outcome(obs(applied=late, decided=_at(1))) == _IMPOSSIBLE
    for path in (("received", "requestedAt"), ("applied", "requestedAt")):
        pred = pv.predicate(pv.observation(applied=ret(REVOKED13), decided=_at(1)))
        assert _refused(pv._with(pred, path, _at(0.5))) == "passport_receipt_malformed", path


@pytest.mark.parametrize("stamp", ["requestedAt", "appliedRequestedAt"])
def test_predicate_of_refuses_a_requested_stamp_that_names_another_instant(stamp: str) -> None:
    o, stamps = pv.observation(applied=ret(REVOKED13))
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_malformed"):
        pc.predicate_of(o, action_name=pv.ACTION, action_sha256=pv.ACTION_SHA, responder_url=pv.URL,
                        timestamps=dict(stamps, **{stamp: _at(-2)}))


def test_response_and_applied_take_keywords_only() -> None:
    """Each holds two instants of one type, so a positional call could swap them with no type error."""
    with pytest.raises(TypeError):
        pc.Response(200, b"", (), (), T0, T0)  # type: ignore[misc]
    with pytest.raises(TypeError):
        pc.Applied(pv.ISSUER, b"", (), (), T0, T0)  # type: ignore[misc]
    r = pc.Response(status=200, body=b"", cache_control=(), age=(), requested_at_us=T0 - 1, received_at_us=T0)
    a = pc.Applied(issuer=pv.ISSUER, body=b"", cache_control=(), age=(), requested_at_us=T0 - 1, received_at_us=T0)
    assert (r.requested_at_us, a.requested_at_us, a.issuer) == (T0 - 1, T0 - 1, pv.ISSUER)


def test_a_v1_receipt_is_another_type() -> None:
    """v2 replaces v1 and reads v2 only: a well-formed v1 receipt (its predicate without requestedAt, under the v1
    type) is another type, not a malformed v2 one and not a decision mismatch."""
    assert pc.PASSPORT_CHECK.endswith("/predicate/v2/passport-check")
    pred = pv.predicate(pv.observation())
    del pred["received"]["requestedAt"]
    v1 = pc.PASSPORT_CHECK.replace("/predicate/v2/", "/predicate/v1/")
    env = sign_envelope(pv.SIGNER, canonical(statement(pv.ACTION, pv.ACTION_SHA, v1, pred)))
    with pytest.raises(pc.PassportCheckRefused, match="^passport_receipt_type_unexpected$"):
        pc.verify_receipt(env, keys(pv.SIGNER))


def test_an_answer_with_no_age_is_bounded_only_by_evaluated_at_plus_skew() -> None:
    """The documented departure of D2 (vector PC-68): Date is not recorded, so an answer an HTTP/1.0 cache served with
    no Age reads as fresh until its evaluated_at is the lifetime plus 300 s old."""
    assert outcome(obs(body=body(evaluated_at=_at(-200)))) == ("proceed", "ok")
    assert outcome(obs(body=body(evaluated_at=_at(-360)))) == ("proceed", "ok")
    assert outcome(obs(body=body(evaluated_at=_at(-360 - 1e-6)))) == ("deny", "passport_check_stale")


# --- r4 test gaps: guards the code had and no test held (mutants X16, X17, X18) ------------------------------------------


def test_a_lone_trailing_line_feed_leaves_no_lifetime_and_ends() -> None:
    """``\\Z``, not ``$``: a ``$`` matches before a final line feed, so the member loop would match the empty string
    there for ever. Run in a daemon thread with a bounded join, so a regression fails instead of hanging the suite."""
    got: list[int] = []
    worker = threading.Thread(target=lambda: got.append(pc.lifetime_us(["max-age=60\n"])), daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), "lifetime_us did not end on a field line with a trailing line feed"
    assert got == [0]


@pytest.mark.parametrize(("line", "lifetime"), [('ext="Ā", max-age=5', 0), ('ext="\U0010ffff", max-age=5', 0),
                                                ('ext="\xff", max-age=5', 5)])
def test_a_quoted_string_above_latin_1_spoils_the_field(line: str, lifetime: int) -> None:
    """RFC 9110 section 5.6.4: qdtext and quoted-pair reach obs-text, %x80-FF, and nothing above it."""
    assert pc.lifetime_us([line]) == lifetime * S


def test_a_single_use_answer_reused_with_an_age_is_not_reusable_first() -> None:
    assert outcome(obs(cache=(), age=("0",), decided=_at(1), reused=True)) == ("deny", "passport_check_not_reusable")

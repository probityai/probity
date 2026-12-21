"""AI Passport v1: the verifier (section 1 and 11) and the issuer's signing step (section 4).

Two readers. The AI Passport conformance suite's own verifier vectors (vendored under interop/servicenow-ai-passport at
ServiceNow/ai-passport 90c13ce, Apache-2.0) must each get their outcome AND the step that decided it. Then the attacks
the suite does not exercise, one family per group: headers that point at a key, the I-JSON bounds in the body and in the
protected header, received values of the wrong type, the status URI (another subject, dot segments, encoded
separators), the presenter's fields, the ranking of several issuers and the freshness of a higher-ranked answer, and a
configuration that would raise at decision time.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jcs_admit
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from probity_records import ai_passport as ap
from probity_records import passport_check as pc
from probity_records.core import canonical
from probity_records.grants import micros
from probity_records.identity import unb64url

PACKAGE = Path(__file__).resolve().parents[1]
INTEROP = PACKAGE / "interop" / "servicenow-ai-passport"
#: sha256 of conformance/vectors/passport-verification.json and jwks.json at ServiceNow/ai-passport
#: 90c13ce8ccff836847e9a2cdbb3565b6b8d77226 (byte-identical at ae3134d).
VERIFICATION_SHA256 = "db731da0bdf345b676e719713558678047203e0b12db7172896d3980ef1469be"
JWKS_SHA256 = "58032a795b1a12eb49520c70e5df2651655ba95d941fcec893e192b1aa49e396"

ISS = "https://issuer.example.com"
ISS2 = "https://issuer.example.org"
AUTH = "https://idp.example.net/tenant-42"
NOW_TEXT = "2026-10-15T14:03:11Z"
NOW = micros(NOW_TEXT)
S = 1_000_000
KEY = ec.generate_private_key(ec.SECP256R1())
KEY2 = ec.generate_private_key(ec.SECP256R1())
PUB = ap.Key("k1", "ES256", KEY.public_key())
PUB2 = ap.Key("k1", "ES256", KEY2.public_key())
#: The protected header of a Passport signed by ``jws`` below: the one a verifier takes (section 4).
HDR = {"alg": "ES256", "kid": "k1"}
UNRESOLVED_ISSUER = "https://issuer3.example.com"


def _suite() -> dict[str, Any]:
    raw = (INTEROP / "passport-verification.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == VERIFICATION_SHA256
    suite: dict[str, Any] = json.loads(raw)
    return suite


def _adapter() -> Any:
    spec = importlib.util.spec_from_file_location("servicenow_adapter", INTEROP / "adapter.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def body(**over: Any) -> dict[str, Any]:
    b: dict[str, Any] = {
        "schema_version": "1", "subject": "alice", "subject_type": "agent", "issuer": ISS, "revision": 1,
        "valid_from": "2026-10-01T00:00:00Z", "valid_to": "2026-12-30T00:00:00Z",
        "status": {"revocation_check": {"uri": ISS + "/revocation?subject={subject}"}},
        "bindings": [{"authority": {"id": AUTH}, "identifier": "alice@idp"}],
        "business_context": {"accountable": [{"role": "manager", "principal": "bob"}]},
    }  # fmt: skip
    b.update(over)
    return b


def b64(data: bytes) -> str:
    return ap._b64url(data)


def jws(passport: dict[str, Any], header: dict[str, Any] | bytes, key: ec.EllipticCurvePrivateKey = KEY, /,
        **entry: Any) -> bytes:  # fmt: skip
    """A Passport signed under any header, bypassing ``sign``'s checks, so the verifier meets what an attacker sends."""
    head = header if isinstance(header, bytes) else json.dumps(header).encode()
    protected = b64(head)
    # RFC 8785 bytes without the I-JSON profile ``canonical`` applies, so a body outside it is still signed and sent
    body_bytes = jcs_admit.admit(json.dumps(passport, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode())
    signing_input = protected.encode() + b"." + b64(body_bytes).encode()
    r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
    signed = dict(passport)
    signed["signatures"] = [{"protected": protected, "signature": b64(r.to_bytes(32) + s.to_bytes(32)), **entry}]
    return json.dumps(signed).encode()


def raw_of(passport: dict[str, Any], key: ec.EllipticCurvePrivateKey = KEY) -> bytes:
    return json.dumps(ap.sign(passport, key, "k1", now_us=NOW)).encode()


def answer(subject: str | None = "alice", _received: int = NOW, **over: Any) -> pc.Response:
    b: dict[str, Any] = {"subject": subject, "revoked": False, "revoked_scopes": [], "min_required_revision": 1,
                         "evaluated_at": NOW_TEXT, "state_version": 1}  # fmt: skip
    b.update(over)
    return pc.Response(status=200, body=json.dumps(b).encode(), cache_control=(), age=(), requested_at_us=_received,
                       received_at_us=_received)


GOOD = answer()


def anchors(*, responders: tuple[str, ...] = (), grants: tuple[ap.Grant, ...] | None = None) -> ap.Anchors:
    return ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}, responders, grants)})


def check(raw: bytes, a: ap.Anchors | None = None, **kw: Any) -> ap.Verdict:
    kw.setdefault("revocation", GOOD)
    return ap.verify(raw, anchors=a or anchors(), now_us=kw.pop("now_us", NOW), **kw)


def got(verdict: ap.Verdict) -> tuple[str, str]:
    return verdict.outcome, verdict.step


# --- first reader: the conformance suite's verifier vectors -----------------------------------------------------------


def test_the_vendored_suite_is_the_pinned_upstream_bytes() -> None:
    assert hashlib.sha256((INTEROP / "jwks.json").read_bytes()).hexdigest() == JWKS_SHA256
    assert len(_suite()["vectors"]) == 81


@pytest.mark.parametrize("vector", _suite()["vectors"], ids=lambda v: v["id"])
def test_every_verifier_vector_gets_its_outcome_and_step(vector: dict[str, Any]) -> None:
    suite = _suite()
    jwks = json.loads((INTEROP / "jwks.json").read_bytes())
    out = _adapter().verify_case({"role": "verifier", "id": vector["id"], "jwks": jwks, "issuer": suite["issuer"],
                                  "input": vector["input"]})  # fmt: skip
    assert (out["outcome"], out["step"]) == (vector["expected"]["outcome"], vector["expected"]["step"]), out["why"]


@pytest.mark.parametrize("vector", [v for v in _suite()["vectors"] if "canonical" in v["expected"]],
                         ids=lambda v: v["id"])  # fmt: skip
def test_the_issuer_canonical_form_and_content_hash_match_the_suite(vector: dict[str, Any]) -> None:
    inp = vector["input"]
    passport = inp["passport"] if "passport" in inp else json.loads(inp["passport_text"])
    unsigned = {k: v for k, v in passport.items() if k != "signatures"}
    assert canonical(unsigned).decode() == vector["expected"]["canonical"]
    assert ap.content_hash(passport) == vector["expected"]["content_hash_sha256"]


def test_signing_p01_reproduces_its_canonical_form_and_verifies() -> None:
    p01 = _suite()["vectors"][0]
    unsigned = {k: v for k, v in p01["input"]["passport"].items() if k != "signatures"}
    signed = ap.sign(unsigned, KEY, "k1", now_us=NOW)
    assert canonical({k: v for k, v in signed.items() if k != "signatures"}).decode() == p01["expected"]["canonical"]
    verdict = check(json.dumps(signed).encode(), revocation=answer(p01["input"]["passport"]["subject"]))
    assert got(verdict) == ("accept", "revocation")
    assert verdict.passport is not None and verdict.passport["subject"] == unsigned["subject"]


# --- F1: an accept with no presenter attributes no one ----------------------------------------------------------------


def test_an_accept_without_a_presenter_attributes_no_one() -> None:
    verdict = check(raw_of(body()))
    assert got(verdict) == ("accept", "revocation") and verdict.attributed is None


def test_an_accept_with_a_matched_presenter_names_its_pair() -> None:
    verdict = check(raw_of(body()), presenter=ap.Presenter(AUTH, "alice@idp"))
    assert got(verdict) == ("accept", "revocation") and verdict.attributed == (AUTH, "alice@idp")


def test_a_denied_verdict_attributes_no_one() -> None:
    verdict = check(raw_of(body()), presenter=ap.Presenter(AUTH, "alice@idp"), revocation=answer(revoked=True))
    assert got(verdict) == ("deny", "revocation") and verdict.attributed is None


# --- the issuer's signing step (F8: it never signs what the verifier rejects) -----------------------------------------


@pytest.mark.parametrize("passport, kid, typ", [
    (body(bindings="none"), "k1", "ai-passport+jws"),
    (body(signatures=[]), "k1", "ai-passport+jws"),
    (body(), "k1", "not-a-passport"),
    (body(name="﷐"), "k1", "ai-passport+jws"),
    (body(name="x￿"), "k1", "ai-passport+jws"),
    (body(extra=9007199254740992.0), "k1", "ai-passport+jws"),
    (body(extra=2**53), "k1", "ai-passport+jws"),
    (body(), "", "ai-passport+jws"),
    (body(), "k﷐", "ai-passport+jws"),
    (body(name="\ud800"), "k1", "ai-passport+jws"),
], ids=["no-bindings", "already-signed", "typ", "fdd0", "uffff", "float-2^53", "int-2^53", "empty-kid",
        "kid-nonchar", "lone-surrogate"])  # fmt: skip
def test_sign_refuses_what_the_verifier_would_reject(passport: dict[str, Any], kid: str, typ: str) -> None:
    with pytest.raises(ValueError):
        ap.sign(passport, KEY, kid, typ, now_us=NOW)


@pytest.mark.parametrize("over", [
    {"status": {"revocation_check": {"uri": ISS + "/revocation?subject=bob"}}},
    {"status": {"revocation_check": {"uri": "http://issuer.example.com/revocation?subject={subject}"}}},
    {"status": {"revocation_check": {"uri": ISS + "/a/../revocation?subject={subject}"}}},
    {"status": {"revocation_check": {"uri": ISS + "/revocation"}}},
    {"status": {}},
    {"parent": {"issuer": ISS2, "subject": "fleet"}},
    {"parent": {}},
    {"parent": {"subject": "fleet"}},
], ids=["other-subject", "http", "dot-segment", "no-query", "no-mechanism", "parent-other-issuer", "parent-empty",
        "parent-no-issuer"])
def test_sign_refuses_a_passport_every_verifier_would_deny(over: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        ap.sign(body(**over), KEY, "k1", now_us=NOW)


def test_sign_accepts_a_status_uri_on_a_responder_the_verifier_configures() -> None:
    signed = ap.sign(body(status={"revocation_check": {"uri": RESPONDER + "?subject={subject}"}}), KEY, "k1", now_us=NOW)
    assert got(check(json.dumps(signed).encode(), anchors(responders=(RESPONDER,)))) == ("accept", "revocation")
    assert got(check(json.dumps(signed).encode())) == ("deny", "status")


def test_sign_refuses_a_key_off_p256() -> None:
    with pytest.raises(ValueError):
        ap.sign(body(), ec.generate_private_key(ec.SECP384R1()), "k1", now_us=NOW)
    with pytest.raises(ValueError):
        ap.sign(body(), "not a key", "k1", now_us=NOW)  # type: ignore[arg-type]


def test_sign_refuses_a_passport_that_already_carries_signatures_by_its_own_rule() -> None:
    with pytest.raises(ValueError, match="already carries signatures"):
        ap.sign(body(signatures=[]), KEY, "k1", now_us=NOW)


def test_sign_refuses_an_empty_kid_by_its_own_rule() -> None:
    with pytest.raises(ValueError, match="non-empty kid") as caught:
        ap.sign(body(), KEY, "", now_us=NOW)
    assert not isinstance(caught.value, ap.AnchorsInvalid)


@pytest.mark.parametrize("typ", [None, 5, ["jose"]], ids=["none", "int", "list"])
def test_sign_refuses_a_typ_that_is_not_a_string(typ: Any) -> None:
    with pytest.raises(ValueError, match="typ string"):
        ap.sign(body(), KEY, "k1", typ, now_us=NOW)


@pytest.mark.parametrize("typ", ["ai-passport+jws", "AI-Passport+JWS", "application/ai-passport+jws", "JOSE",
                                 "application/jose"])  # fmt: skip
def test_every_section_4_typ_signs_and_verifies(typ: str) -> None:
    assert got(check(json.dumps(ap.sign(body(), KEY, "k1", typ, now_us=NOW)).encode())) == ("accept", "revocation")


# --- the protected header ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("extra", [{"jku": "https://evil.example/jwks"}, {"jwk": {"kty": "EC"}},
                                   {"x5u": "https://evil.example/c"}, {"x5c": ["AAAA"]}, {"x5t": "AAAA"},
                                   {"x5t#S256": "AAAA"}, {"b64": True}, {"b64": False}, {"crit": ["exp"]}],
                         ids=lambda e: next(iter(e)) + "=" + json.dumps(next(iter(e.values()))))  # fmt: skip
def test_a_header_naming_a_key_or_a_critical_parameter_is_refused(extra: dict[str, Any]) -> None:
    raw = jws(body(), {"alg": "ES256", "kid": "k1", **extra})
    assert got(check(raw)) == ("reject", "signature")


@pytest.mark.parametrize("header", [
    {"alg": "ES256", "kid": "k1", "typ": "JWT"},
    {"alg": "ES384", "kid": "k1"},
    {"alg": "none", "kid": "k1"},
    {"alg": "ES256", "kid": "k2"},
    {"alg": "ES256", "kid": ["k1"]},
    {"alg": "ES256", "kid": "k1", "typ": ["jose"]},
    {"alg": "ES256", "kid": "k1", "n": 2**53},
    {"alg": "ES256", "kid": "k1", "n": "￿"},
], ids=["typ-jwt", "alg-es384", "alg-none", "kid-unknown", "kid-list", "typ-list", "int-2^53", "uffff"])
def test_a_header_outside_section_4_is_refused(header: dict[str, Any]) -> None:
    assert got(check(jws(body(), header))) == ("reject", "signature")


def test_a_header_with_a_duplicate_member_is_refused() -> None:
    raw = jws(body(), b'{"alg":"ES256","kid":"k1","kid":"k1"}')
    assert got(check(raw)) == ("reject", "signature")


def test_a_header_that_is_not_an_object_is_refused() -> None:
    assert got(check(jws(body(), b'["ES256"]'))) == ("reject", "signature")


def test_a_header_with_its_own_valid_parameters_verifies() -> None:
    assert got(check(jws(body(), {"alg": "ES256", "kid": "k1"}))) == ("accept", "revocation")


@pytest.mark.parametrize("entry", [{"header": {"kid": "k1"}}, {"payload": ""}], ids=["header", "payload"])
def test_a_signature_entry_with_other_members_is_refused(entry: dict[str, Any]) -> None:
    assert got(check(jws(body(), {"alg": "ES256", "kid": "k1"}, **entry))) == ("reject", "signature")


def test_exactly_one_signature() -> None:
    signed = ap.sign(body(), KEY, "k1", now_us=NOW)
    signed["signatures"] = signed["signatures"] * 2
    assert got(check(json.dumps(signed).encode())) == ("reject", "signature")
    signed["signatures"] = []
    assert got(check(json.dumps(signed).encode())) == ("reject", "signature")


@pytest.mark.parametrize("change", ["padded", "standard-alphabet", "short"])
def test_a_signature_in_another_spelling_is_refused(change: str) -> None:
    signed = ap.sign(body(), KEY, "k1", now_us=NOW)
    sig = signed["signatures"][0]["signature"]
    sig = {"padded": sig + "=", "standard-alphabet": sig.replace("-", "+").replace("_", "/") + "+",
           "short": sig[:-4]}[change]  # fmt: skip
    signed["signatures"][0]["signature"] = sig
    assert got(check(json.dumps(signed).encode())) == ("reject", "signature")


def test_a_signature_longer_than_64_bytes_that_reads_as_the_same_r_and_s_is_refused() -> None:
    """``r || 0x00 || s`` is the same two integers as ``r || s``: only the length check refuses it."""
    signed = ap.sign(body(), KEY, "k1", now_us=NOW)
    assert got(check(json.dumps(signed).encode())) == ("accept", "revocation")  # control: the 64-byte original
    sig = unb64url(signed["signatures"][0]["signature"])
    longer = sig[:32] + b"\x00" + sig[32:]
    assert (int.from_bytes(longer[:32]), int.from_bytes(longer[32:])) == (
        int.from_bytes(sig[:32]), int.from_bytes(sig[32:]))  # fmt: skip
    signed["signatures"][0]["signature"] = b64(longer)
    assert got(check(json.dumps(signed).encode())) == ("reject", "signature")


@pytest.mark.parametrize("keep", [("protected",), ("signature",), ()], ids=["no-signature", "no-protected", "empty"])
def test_a_signature_entry_missing_a_member_is_refused(keep: tuple[str, ...]) -> None:
    signed = ap.sign(body(), KEY, "k1", now_us=NOW)
    signed["signatures"][0] = {k: v for k, v in signed["signatures"][0].items() if k in keep}
    assert got(check(json.dumps(signed).encode())) == ("reject", "signature")


def test_a_kid_from_another_issuers_jwks_never_verifies() -> None:
    a = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB2}), ISS2: ap.IssuerAnchor(ISS2, {"k1": PUB})})
    assert got(check(raw_of(body()), a)) == ("reject", "signature")


# --- I-JSON of the received bytes (F7) --------------------------------------------------------------------------------


def test_an_integral_float_beyond_2_53_respelled_is_refused() -> None:
    raw = raw_of(body(extra=1)).replace(b'"extra": 1', b'"extra": 9007199254740993.0')
    assert b"9007199254740993.0" in raw
    assert got(check(raw)) == ("reject", "signature")


@pytest.mark.parametrize("number", [b"1e20", b"-9007199254740992.0", b"9007199254740992", b"-9007199254740992"])
def test_every_number_at_or_beyond_2_53_is_refused(number: bytes) -> None:
    raw = raw_of(body(extra=1)).replace(b'"extra": 1', b'"extra": ' + number)
    assert got(check(raw)) == ("reject", "signature")


def test_a_number_just_inside_the_bound_is_read() -> None:
    assert got(check(raw_of(body(extra=2**53 - 1)))) == ("accept", "revocation")
    assert got(check(raw_of(body(extra=0.5)))) == ("accept", "revocation")


def _passport_of_size(size: int) -> bytes:
    """A signed Passport of exactly ``size`` bytes: the signature is a fixed 64 bytes, so only ``extra`` grows."""
    pad = size - len(jws(body(extra=""), HDR))
    return jws(body(extra="x" * pad), HDR)


def test_a_passport_of_exactly_1_mib_is_read_and_one_byte_more_is_refused() -> None:
    at = _passport_of_size(1 << 20)  # a literal, not ap.MAX_PASSPORT_BYTES: the bound moves with the constant otherwise
    assert len(at) == 1 << 20 and got(check(at)) == ("accept", "revocation")
    assert got(check(_passport_of_size((1 << 20) + 1))) == ("reject", "signature")


@pytest.mark.parametrize("size, outcome", [(4096, ("accept", "revocation")), (4097, ("reject", "signature"))])
def test_the_protected_header_is_read_up_to_4096_bytes(size: int, outcome: tuple[str, str]) -> None:
    pad = size - len(json.dumps({**HDR, "pad": ""}).encode())
    header = json.dumps({**HDR, "pad": "x" * pad}).encode()
    assert len(header) == size
    assert got(check(jws(body(), header))) == outcome


# Signed with ``jws`` and not rewritten after signing (which fails the signature first and hides the bound). A body
# integer beyond 2^53-1 is refused by ``canonical`` too, so an integer is tried in the protected header only; a float in both.
@pytest.mark.parametrize("number", [2.0**53, -(2.0**53), 2.0**54, -(2**53), 2**53],
                         ids=["f+2^53", "f-2^53", "f+2^54", "i-2^53", "i+2^53"])  # fmt: skip
def test_a_signed_number_at_or_beyond_2_53_in_the_protected_header_is_refused(number: float) -> None:
    assert got(check(jws(body(), {**HDR, "n": number}))) == ("reject", "signature")
    assert got(check(jws(body(), {**HDR, "n": 2.0**53 - 1}))) == ("accept", "revocation")  # control: just inside, in the header


@pytest.mark.parametrize("number", [2.0**53, -(2.0**53), 1e20], ids=["+2^53", "-2^53", "1e20"])
def test_a_signed_float_at_or_beyond_2_53_in_the_body_is_refused(number: float) -> None:
    assert got(check(jws(body(extra=number), HDR))) == ("reject", "signature")
    assert got(check(jws(body(extra=2.0**53 - 1), HDR))) == ("accept", "revocation")  # control: just inside the bound


#: U+FDD0..U+FDEF and the last two code points of every plane (RFC 7493 section 2.1).
NONCHARACTERS = ["\ufdd0", "\ufdef", "\ufffe", "\uffff", "\U0001fffe", "\U0001ffff", "\U0010fffe", "\U0010ffff"]


@pytest.mark.parametrize("char", NONCHARACTERS, ids=lambda c: f"U+{ord(c):04X}")
def test_a_noncharacter_in_a_signed_string_or_member_name_is_refused(char: str) -> None:
    reject = ("reject", "signature")
    assert got(check(jws(body(extra="a" + char), HDR))) == reject
    assert got(check(jws(body(**{"a" + char: 1}), HDR))) == reject
    assert got(check(jws(body(), {**HDR, "a" + char: 1}))) == reject
    assert got(check(jws(body(), {**HDR, "n": "a" + char}))) == reject
    with pytest.raises(ValueError):
        ap.sign(body(extra="a" + char), KEY, "k1", now_us=NOW)


@pytest.mark.parametrize("char", ["\ufdcf", "\ufdf0", "\ufffd", "\U00010000", "\U0010fffd"], ids=lambda c: f"U+{ord(c):04X}")
def test_the_characters_next_to_the_noncharacters_are_read(char: str) -> None:
    assert got(check(jws(body(extra="a" + char, **{"k" + char: 1}), HDR))) == ("accept", "revocation")


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b'{"a":1,"a":1}', b"x" * (ap.MAX_PASSPORT_BYTES + 1)],
                         ids=["empty", "array", "truncated", "duplicate", "oversize"])  # fmt: skip
def test_bytes_that_are_not_one_bounded_i_json_object_are_refused(raw: bytes) -> None:
    assert got(check(raw)) == ("reject", "signature")


def test_a_received_value_that_is_not_bytes_is_refused() -> None:
    assert got(check(json.dumps(ap.sign(body(), KEY, "k1", now_us=NOW)))) == ("reject", "signature")  # type: ignore[arg-type]


def test_a_nesting_deeper_than_the_walk_is_refused() -> None:
    deep: Any = 1
    for _ in range(70):
        deep = [deep]
    assert got(check(jws(body(extra=deep), {"alg": "ES256", "kid": "k1"}))) == ("reject", "signature")


# --- members: a received value of the wrong type rejects, never raises ------------------------------------------------


@pytest.mark.parametrize("member, value", [
    ("subject_type", ["agent"]), ("subject_type", {"a": 1}), ("issuance_class", ["owned"]),
    ("issuance_class", {"a": 1}), ("issuance_class", "rented"), ("schema_version", 1), ("subject", ""),
    ("revision", 0), ("revision", True), ("revision", 1.5), ("valid_from", "yesterday"), ("valid_to", 5),
    ("valid_to", "2026-09-01T00:00:00Z"), ("status", []), ("bindings", {}), ("business_context", []),
    ("name", 5), ("description", []), ("issued_at", 1), ("valid_from", "99999-01-01T00:00:00Z"),
])  # fmt: skip
def test_a_member_of_the_wrong_type_rejects_at_members(member: str, value: Any) -> None:
    raw = jws(body(**{member: value}), {"alg": "ES256", "kid": "k1"})
    assert got(check(raw)) == ("reject", "members")


@pytest.mark.parametrize("subject_type", ["agent", "harness", "tool_server", "model_endpoint"])
def test_every_subject_type_is_read(subject_type: str) -> None:
    assert got(check(raw_of(body(subject_type=subject_type)))) == ("accept", "revocation")


@pytest.mark.parametrize("issuance_class", ["owned", "proxy"])
def test_every_issuance_class_is_read(issuance_class: str) -> None:
    assert got(check(raw_of(body(issuance_class=issuance_class)))) == ("accept", "revocation")


def test_a_window_that_ends_when_it_starts_is_a_members_reject() -> None:
    same = "2026-11-01T00:00:00Z"
    assert got(check(jws(body(valid_from=same, valid_to=same), HDR))) == ("reject", "members")
    with pytest.raises(ValueError):
        ap.sign(body(valid_from=same, valid_to=same), KEY, "k1", now_us=NOW)


@pytest.mark.parametrize("issuer", ["http://issuer.example.com", "issuer.example.com", "https:///x", "https://u@issuer.example.com"])
def test_members_of_refuses_an_issuer_that_is_not_an_https_url(issuer: str) -> None:
    assert ap.members_of(body(issuer=issuer)) == "issuer is not an https URL of at most 2048 characters"


@pytest.mark.parametrize("binding", [
    "x", {"identifier": "a"}, {"authority": "x", "identifier": "a"}, {"authority": {}, "identifier": "a"},
    {"authority": {"id": "not a uri"}, "identifier": "a"}, {"authority": {"id": ""}, "identifier": "a"},
    {"authority": {"name": ""}, "identifier": "a"}, {"authority": {"id": AUTH}, "identifier": ""},
    {"authority": {"id": AUTH, "name": 5}, "identifier": "a"}, {"authority": {"id": ["x"]}, "identifier": "a"},
])  # fmt: skip
def test_a_malformed_binding_rejects_at_members(binding: Any) -> None:
    assert got(check(jws(body(bindings=[binding]), {"alg": "ES256", "kid": "k1"}))) == ("reject", "members")


@pytest.mark.parametrize("accountable", [
    [], [{"role": "owner", "principal": "x"}], [{"role": "manager"}], [{"role": "manager", "name": ""}], "x", ["x"],
])  # fmt: skip
def test_a_context_naming_no_manager_rejects(accountable: Any) -> None:
    raw = jws(body(business_context={"accountable": accountable}), {"alg": "ES256", "kid": "k1"})
    assert got(check(raw)) == ("reject", "members")


@pytest.mark.parametrize("context", [{}, {"accountable": None}, {"accountable": 5}, {"accountable": True},
                                     {"accountable": {"role": "manager", "principal": "bob"}}],
                         ids=["missing", "null", "number", "bool", "object"])  # fmt: skip
def test_a_context_whose_accountable_is_missing_or_not_an_array_rejects_at_members(context: dict[str, Any]) -> None:
    assert got(check(jws(body(business_context=context), HDR))) == ("reject", "members")


def test_an_issuer_of_another_type_is_refused_before_any_lookup() -> None:
    for issuer in (["x"], {"a": 1}, None, 5):
        assert got(check(jws(body(issuer=issuer), {"alg": "ES256", "kid": "k1"}))) == ("reject", "signature")


def test_members_of_reads_a_non_object() -> None:
    assert ap.members_of([]) is not None and ap.members_of(body()) is None


# --- validity: half-open, no skew -------------------------------------------------------------------------------------


@pytest.mark.parametrize("now, outcome", [
    (micros("2026-10-01T00:00:00Z"), "accept"), (micros("2026-10-01T00:00:00Z") - 1, "reject"),
    (micros("2026-12-30T00:00:00Z") - 1, "accept"), (micros("2026-12-30T00:00:00Z"), "reject"),
])  # fmt: skip
def test_the_window_is_valid_from_inclusive_valid_to_exclusive(now: int, outcome: str) -> None:
    verdict = check(raw_of(body()), now_us=now, revocation=answer(_received=now, evaluated_at=_text_of(now)))
    assert verdict.outcome == outcome


def _text_of(us: int) -> str:
    return (datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=us)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --- bindings and the presenter (F5) ----------------------------------------------------------------------------------


@pytest.mark.parametrize("presenter", [
    ap.Presenter(AUTH, "alice@idp", tenant=[]),  # type: ignore[arg-type]
    ap.Presenter(AUTH, "alice@idp", tenant={"t": 1}),  # type: ignore[arg-type]
    ap.Presenter(AUTH, "alice@idp", tenant=""),
    ap.Presenter([], "alice@idp"),  # type: ignore[arg-type]
    ap.Presenter({"a": 1}, "alice@idp"),  # type: ignore[arg-type]
    ap.Presenter("not a uri", "alice@idp"),
    ap.Presenter(AUTH, ["alice@idp"]),  # type: ignore[arg-type]
    ap.Presenter(AUTH, ""),
    ap.Presenter(AUTH, "alice@idp", authenticated="false"),  # type: ignore[arg-type]
    ap.Presenter(AUTH, "alice@idp", authenticated=1),  # type: ignore[arg-type]
    ap.Presenter(AUTH, "alice@idp", authenticated=False),
    ap.Presenter(AUTH, "alice@idp", resolved_by=["authentication"]),  # type: ignore[arg-type]
    ap.Presenter(AUTH, "alice@idp", resolved_by="presenter"),
    {"authority": AUTH, "identifier": "alice@idp"},
], ids=["tenant-list", "tenant-dict", "tenant-empty", "authority-list", "authority-dict", "authority-not-uri",
        "identifier-list", "identifier-empty", "authenticated-string", "authenticated-int", "unauthenticated",
        "resolved-list", "resolved-by-presenter", "not-a-presenter"])  # fmt: skip
def test_a_presenter_field_of_the_wrong_type_denies_at_bindings(presenter: Any) -> None:
    # The first two configurations deny every presenter for another reason (a tenant grant; two unranked co-acceptors),
    # which hides the field checks: plain ``anchors()`` has nothing else to deny with.
    for a in (anchors(grants=(ap.Grant(AUTH, frozenset({"t1"})),)), _two(), anchors()):
        assert got(check(raw_of(body()), a, presenter=presenter)) == ("deny", "bindings")


def test_a_shared_authority_needs_the_tenant_the_authentication_established() -> None:
    a = anchors(grants=(ap.Grant(AUTH, frozenset({"t1"})),))
    assert got(check(raw_of(body()), a, presenter=ap.Presenter(AUTH, "alice@idp"))) == ("deny", "bindings")
    assert got(check(raw_of(body()), a, presenter=ap.Presenter(AUTH, "alice@idp", tenant="t2"))) == ("deny", "bindings")
    verdict = check(raw_of(body()), a, presenter=ap.Presenter(AUTH, "alice@idp", tenant="t1"))
    assert got(verdict) == ("accept", "revocation") and verdict.attributed == (AUTH, "alice@idp")


def test_an_authority_the_issuer_may_not_bind_denies() -> None:
    a = anchors(grants=(ap.Grant("https://other.example/idp"),))
    assert got(check(raw_of(body()), a, presenter=ap.Presenter(AUTH, "alice@idp"))) == ("deny", "bindings")


@pytest.mark.parametrize("authority", [AUTH[:-1], "https://idp.example.net", AUTH + "-evil", AUTH + "/x"])
def test_a_grant_matches_the_presenters_authority_whole_not_as_a_prefix(authority: str) -> None:
    passport = body(bindings=[{"authority": {"id": authority}, "identifier": "alice@idp"}])
    verdict = check(raw_of(passport), anchors(grants=(ap.Grant(AUTH),)), presenter=ap.Presenter(authority, "alice@idp"))
    assert got(verdict) == ("deny", "bindings")


def test_a_configured_mapping_resolves_a_presenter() -> None:
    presenter = ap.Presenter(AUTH, "alice@idp", resolved_by="configured_mapping")
    assert got(check(raw_of(body()), presenter=presenter)) == ("accept", "revocation")


def test_a_pair_not_in_bindings_refetches_once_then_denies() -> None:
    presenter = ap.Presenter(AUTH, "mallory@idp")
    assert got(check(raw_of(body()), presenter=presenter)) == ("refetch", "bindings")
    assert got(check(raw_of(body()), presenter=presenter, refetched=True)) == ("deny", "bindings")


def test_a_refetched_flag_of_another_type_is_not_the_one_refetch() -> None:
    presenter = ap.Presenter(AUTH, "mallory@idp")
    assert got(check(raw_of(body()), presenter=presenter, refetched="yes")) == ("refetch", "bindings")


def test_a_binding_matched_by_name_alone_never_attributes() -> None:
    passport = body(bindings=[{"authority": {"name": AUTH}, "identifier": "alice@idp"}])
    assert got(check(raw_of(passport), presenter=ap.Presenter(AUTH, "alice@idp"))) == ("refetch", "bindings")


# --- several issuers: rank and the higher-ranked answer (F2) ----------------------------------------------------------


def _two(rank: tuple[str, ...] | None = (ISS2, ISS)) -> ap.Anchors:
    return ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}), ISS2: ap.IssuerAnchor(ISS2, {"k1": PUB2})},
                      {AUTH: rank} if rank is not None else {})  # fmt: skip


def unresolved(**over: Any) -> pc.Response:
    received = over.pop("_received", NOW)
    status = over.pop("_status", 200)
    cache = over.pop("_cache", ())
    age = over.pop("_age", ())
    b: dict[str, Any] = {"subject": None, "revoked": True, "revoked_scopes": [], "min_required_revision": 0,
                         "evaluated_at": NOW_TEXT, "state_version": 0, "reason": "unresolved_identity"}  # fmt: skip
    b.update(over)
    b = {k: v for k, v in b.items() if v is not _ABSENT}
    return pc.Response(status=status, body=json.dumps(b).encode(), cache_control=cache, age=age,
                       requested_at_us=received, received_at_us=received)


_ABSENT = object()
PRESENTER = ap.Presenter(AUTH, "alice@idp")


def test_a_lower_ranked_issuer_attributes_after_a_fresh_unresolved_answer() -> None:
    verdict = check(raw_of(body()), _two(), presenter=PRESENTER, higher_ranked={ISS2: unresolved()})
    assert got(verdict) == ("accept", "revocation") and verdict.attributed == (AUTH, "alice@idp")


@pytest.mark.parametrize("higher", [
    unresolved(evaluated_at="2026-10-15T13:00:00Z"),
    unresolved(_cache=("max-age=60",), _received=NOW - 61 * S),
    unresolved(_cache=("max-age=60",), _age=("61",)),
    unresolved(evaluated_at="2026-10-15T15:00:00Z"),
    unresolved(_received=NOW + 1),
    unresolved(subject="alice", revoked=False),
    unresolved(reason=_ABSENT),
    unresolved(reason="binding_revoked"),
    unresolved(reason="ambiguous_identity"),
    unresolved(_status=404),
    unresolved(_status=400),
    unresolved(revoked=False),
    unresolved(state_version=3),
    unresolved(state_version=1),
    unresolved(revoked_scopes=[{"type": "x"}]),
    pc.Response(status=200, body=b'{"subject":null', cache_control=(), age=(), requested_at_us=NOW, received_at_us=NOW),
    pc.Unanswered("timeout"),
    "not an answer",
], ids=["stale-evaluated", "stale-lifetime", "stale-age", "evaluated-in-future", "received-after-now", "a-subject",
        "no-reason", "binding-revoked", "ambiguous", "404", "400", "not-revoked", "state-version",
        "state-version-1", "scopes", "malformed-body", "timeout", "wrong-type"])  # fmt: skip
def test_any_other_higher_ranked_answer_denies(higher: Any) -> None:
    verdict = check(raw_of(body()), _two(), presenter=PRESENTER, higher_ranked={ISS2: higher})
    assert got(verdict) == ("deny", "bindings")


def test_an_unresolved_answer_with_any_floor_passes_as_the_suites_p73() -> None:
    verdict = check(raw_of(body()), _two(), presenter=PRESENTER, higher_ranked={ISS2: unresolved(min_required_revision=1)})
    assert got(verdict) == ("accept", "revocation")


def test_a_missing_higher_ranked_answer_denies() -> None:
    assert got(check(raw_of(body()), _two(), presenter=PRESENTER)) == ("deny", "bindings")
    assert got(check(raw_of(body()), _two(), presenter=PRESENTER, higher_ranked=[])) == ("deny", "bindings")


def test_co_acceptors_with_no_rank_deny() -> None:
    assert got(check(raw_of(body()), _two(None), presenter=PRESENTER)) == ("deny", "bindings")


def test_a_rank_that_omits_a_co_acceptor_denies() -> None:
    iss3 = "https://issuer3.example.com"
    a = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}), ISS2: ap.IssuerAnchor(ISS2, {"k1": PUB2}),
                    iss3: ap.IssuerAnchor(iss3, {"k1": PUB2})}, {AUTH: (ISS2, ISS)})  # fmt: skip
    verdict = check(raw_of(body()), a, presenter=PRESENTER, higher_ranked={ISS2: unresolved()})
    assert got(verdict) == ("deny", "bindings")


def test_the_highest_ranked_issuer_asks_no_one() -> None:
    assert got(check(raw_of(body()), _two((ISS, ISS2)), presenter=PRESENTER)) == ("accept", "revocation")


def test_an_issuer_that_does_not_accept_the_authority_is_not_a_co_acceptor() -> None:
    a = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}),
                    ISS2: ap.IssuerAnchor(ISS2, {"k1": PUB2}, grants=(ap.Grant("https://other.example/idp"),))})
    assert got(check(raw_of(body()), a, presenter=PRESENTER)) == ("accept", "revocation")


def test_a_higher_ranked_issuer_that_does_not_accept_the_authority_is_never_asked() -> None:
    """Three issuers, the highest of which does not accept AUTH: only ISS2 is asked, never the highest."""
    a = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}), ISS2: ap.IssuerAnchor(ISS2, {"k1": PUB2}),
                    UNRESOLVED_ISSUER: ap.IssuerAnchor(UNRESOLVED_ISSUER, {"k1": PUB2},
                                                       grants=(ap.Grant("https://other.example/idp"),))},
                   {AUTH: (UNRESOLVED_ISSUER, ISS2, ISS)})  # fmt: skip
    verdict = check(raw_of(body()), a, presenter=PRESENTER, higher_ranked={ISS2: unresolved()})
    assert got(verdict) == ("accept", "revocation") and verdict.attributed == (AUTH, "alice@idp")


def test_a_higher_ranked_issuer_too_long_for_the_caller_rule_is_never_read_as_answered() -> None:
    """The observation names the higher issuer, whose name must fit the caller rule's 2048 characters."""
    long_issuer = "https://" + "a" * 2050 + ".example.com"
    a = ap.Anchors({ISS: ap.IssuerAnchor(ISS, {"k1": PUB}), long_issuer: ap.IssuerAnchor(long_issuer, {"k1": PUB2})},
                   {AUTH: (long_issuer, ISS)})  # fmt: skip
    verdict = check(raw_of(body()), a, presenter=PRESENTER, higher_ranked={long_issuer: unresolved()})
    assert got(verdict) == ("deny", "bindings")


# --- parent -----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("parent, outcome", [
    ({"issuer": ISS, "subject": "fleet"}, ("accept", "revocation")), ({"issuer": ISS2, "subject": "fleet"},
    ("deny", "parent")), ({}, ("deny", "parent")), ("fleet", ("deny", "parent")), ({"issuer": ISS}, ("deny", "parent")),
    ({"subject": "fleet"}, ("deny", "parent")),
])  # fmt: skip
def test_a_parent_resolves_only_under_the_same_issuer(parent: Any, outcome: tuple[str, str]) -> None:
    assert got(check(jws(body(parent=parent), {"alg": "ES256", "kid": "k1"}))) == outcome


# --- the status URI (F3, F4) ------------------------------------------------------------------------------------------

RESPONDER = "https://status.example.net/revocation"


@pytest.mark.parametrize("uri", [
    ISS + "/revocation?subject={subject}", ISS + "/revocation?subject=alice", ISS + "/revocation?subject=al%69ce",
    ISS + ":443/revocation?subject={subject}", RESPONDER + "?subject={subject}",
    RESPONDER + "/v1?subject={subject}", "https://STATUS.example.net/revocation?subject={subject}",
])  # fmt: skip
def test_a_status_uri_on_the_issuer_or_under_a_configured_responder_is_asked(uri: str) -> None:
    raw = raw_of(body(status={"revocation_check": {"uri": uri}}))
    assert got(check(raw, anchors(responders=(RESPONDER,)))) == ("accept", "revocation")


@pytest.mark.parametrize("uri", [
    ISS + "/revocation?subject=bob", ISS + "/revocation?subject=alice2", ISS + "/revocation?subject=%61lice%",
    ISS + "/revocation?subject={subject}&subject=bob", ISS + "/revocation?subject={subject}&x=1",
    ISS + "/revocation?authority=https%3A%2F%2Fidp&identifier=x", ISS + "/revocation?subj={subject}",
    ISS + "/revocation", ISS + "/revocation?", ISS + "/revocation/{subject}", ISS + "/{subject}?subject={subject}",
    ISS + "/revocation?subject={subject}#f", ISS + "/revocation?subject=ali%63e#x",
    ISS + "/revocation?subject={SUBJECT}", "http://issuer.example.com/revocation?subject={subject}",
    "https://user@issuer.example.com/revocation?subject={subject}", "https://iss\tuer.example.com/r?subject={subject}",
    "https://issuer.example.com\n/r?subject={subject}", "https://issuer.example.com.evil/r?subject={subject}",
    "https://issuer.example.com:8443/r?subject={subject}", RESPONDER + "/%2e%2e/admin?subject={subject}",
    RESPONDER + "/%2E%2E/admin?subject={subject}", RESPONDER + "/../admin?subject={subject}",
    RESPONDER + "/./x?subject={subject}", RESPONDER + "/x%2fy?subject={subject}", RESPONDER + "/x%5Cy?subject={subject}",
    RESPONDER + "\\..\\admin?subject={subject}", RESPONDER + "x?subject={subject}",
    "https://status.example.net/other?subject={subject}", "https://status.example.net:444/revocation?subject={subject}",
    "https://status.example.net/revocation/%zz?subject={subject}",
    ISS + "/revocation#f?subject={subject}", "https://status.example.net/Revocation?subject={subject}",
    "https://issuer.example.com:0/revocation?subject={subject}",
])  # fmt: skip
def test_any_other_status_uri_denies_without_asking(uri: str) -> None:
    raw = jws(body(status={"revocation_check": {"uri": uri}}), {"alg": "ES256", "kid": "k1"})
    assert got(check(raw, anchors(responders=(RESPONDER,)))) == ("deny", "status")


@pytest.mark.parametrize("status", [{}, {"revocation_check": "x"}, {"revocation_check": {"uri": 5}},
                                    {"other_mechanism": {"uri": ISS}}])  # fmt: skip
def test_a_status_naming_no_supported_mechanism_denies(status: dict[str, Any]) -> None:
    assert got(check(jws(body(status=status), {"alg": "ES256", "kid": "k1"}))) == ("deny", "status")


def test_a_subject_holding_an_ampersand_is_not_asked_by_a_uri_with_two_parameters() -> None:
    subject = "alice&x=1"
    raw = jws(body(subject=subject, status={"revocation_check": {"uri": ISS + "/revocation?subject=alice&x=1"}}), HDR)
    assert got(check(raw, revocation=answer(subject))) == ("deny", "status")


def test_revocation_uri_of_a_subject_that_is_not_a_string_is_none() -> None:
    assert ap.revocation_uri(body(subject=5)) is None
    assert ap.revocation_uri({k: v for k, v in body().items() if k != "subject"}) is None


def test_revocation_uri_expands_the_subject_percent_encoded() -> None:
    passport = body(subject="a/b c?d")
    assert ap.revocation_uri(passport) == ISS + "/revocation?subject=a%2Fb%20c%3Fd"
    filled = body(status={"revocation_check": {"uri": ISS + "/revocation?subject=alice"}})
    assert ap.revocation_uri(filled) == ISS + "/revocation?subject=alice"
    assert ap.revocation_uri(body(status={})) is None and ap.revocation_uri(body(status=[])) is None


def test_a_filled_in_uri_in_the_spelling_revocation_uri_gives_is_asked() -> None:
    passport = body(subject="a/b c")
    filled = body(subject="a/b c", status={"revocation_check": {"uri": ap.revocation_uri(passport)}})
    assert got(check(raw_of(filled), revocation=answer("a/b c"))) == ("accept", "revocation")


@pytest.mark.parametrize("value, decoded", [("a%2Fb", "a/b"), ("a+b", "a+b"), ("", ""), ("a%", None), ("a%zz", None),
                                            ("%ff", None), ("a b", None), ("é", None), (5, None)])  # fmt: skip
def test_percent_decoded(value: Any, decoded: str | None) -> None:
    assert ap.percent_decoded(value) == decoded


# --- revocation -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("revocation, outcome", [
    (answer(revoked=True), "deny"), (answer("bob"), "deny"), (answer(min_required_revision=2), "refetch"),
    (pc.Unanswered("timeout"), "deny"),
    (pc.Response(status=500, body=b"", cache_control=(), age=(), requested_at_us=NOW, received_at_us=NOW), "deny"),
    (answer(_received=NOW + 1), "deny"),
    ("not an answer", "deny"),
])  # fmt: skip
def test_the_revocation_step_is_the_caller_rule(revocation: Any, outcome: str) -> None:
    assert got(check(raw_of(body()), revocation=revocation)) == (outcome, "revocation")


def test_a_floor_above_the_revision_denies_on_the_one_refetch() -> None:
    verdict = check(raw_of(body()), revocation=answer(min_required_revision=2), refetched=True)
    assert got(verdict) == ("deny", "revocation")


# --- the configuration (F6): refused once, when built -----------------------------------------------------------------


def _bad(value: Any) -> Any:
    """A deliberately wrong-typed configuration value, passed as the attacker-shaped input it is."""
    return value


def _anchor(**over: Any) -> ap.IssuerAnchor:
    fields: dict[str, Any] = {"issuer": ISS, "keys": {"k1": PUB}, "responders": (), "grants": None}
    fields.update(over)
    return ap.IssuerAnchor(**fields)


@pytest.mark.parametrize("build", [
    lambda: ap.Anchors({ISS: _anchor()}, rank=_bad({AUTH: None})),
    lambda: ap.Anchors({ISS: _anchor()}, rank=_bad({AUTH: [ISS]})),
    lambda: ap.Anchors({ISS: _anchor()}, rank={AUTH: (ISS, ISS)}),
    lambda: ap.Anchors({ISS: _anchor()}, rank={AUTH: (ISS2,)}),
    lambda: ap.Anchors({ISS: _anchor()}, rank=_bad({AUTH: (5,)})),
    lambda: ap.Anchors({ISS: _anchor()}, rank={"not a uri": (ISS,)}),
    lambda: ap.Anchors({ISS: _anchor()}, rank=_bad({5: (ISS,)})),
    lambda: ap.Anchors({ISS: _anchor()}, rank=_bad([(AUTH, (ISS,))])),
    lambda: ap.Anchors(_bad([_anchor()])),
    lambda: ap.Anchors({ISS2: _anchor()}),
    lambda: ap.Anchors(_bad({ISS: "anchor"})),
    lambda: ap.Anchors({"http://issuer.example.com": _anchor(issuer="http://issuer.example.com")}),
    lambda: ap.Anchors({ISS: _anchor(keys=[PUB])}),
    lambda: ap.Anchors({ISS: _anchor(keys={"k2": PUB})}),
    lambda: ap.Anchors({ISS: _anchor(keys={"k1": ap.Key("k1", "ES384", KEY.public_key())})}),
    lambda: ap.Anchors({ISS: _anchor(keys={"k1": ap.Key("k1", "ES256", ec.generate_private_key(ec.SECP384R1())
                                                                    .public_key())})}),
    lambda: ap.Anchors({ISS: _anchor(keys={"k1": ap.Key("k1", "ES256", _bad("pem"))})}),
    lambda: ap.Anchors({ISS: _anchor(keys={"": ap.Key("", "ES256", KEY.public_key())})}),
    lambda: ap.Anchors({ISS: _anchor(responders=["https://status.example.net"])}),
    lambda: ap.Anchors({ISS: _anchor(responders=("http://status.example.net",))}),
    lambda: ap.Anchors({ISS: _anchor(responders=("https://status.example.net/r?x=1",))}),
    lambda: ap.Anchors({ISS: _anchor(responders=("https://status.example.net/r#x",))}),
    lambda: ap.Anchors({ISS: _anchor(responders=("https://status.example.net/a/../b",))}),
    lambda: ap.Anchors({ISS: _anchor(responders=("https://status.example.net/a%2e%2e",))}),
    lambda: ap.Anchors({ISS: _anchor(responders=(5,))}),
    lambda: ap.Anchors({ISS: _anchor(grants=[ap.Grant(AUTH)])}),
    lambda: ap.Anchors({ISS: _anchor(grants=(AUTH,))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant("not a uri"),))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(_bad(["x"])),))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(AUTH), ap.Grant(AUTH)))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(AUTH, _bad(["t1"])),))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(AUTH, _bad({"t1"})),))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(AUTH, frozenset({""})),))}),
    lambda: ap.Anchors({ISS: _anchor(grants=(ap.Grant(AUTH, _bad(frozenset({5}))),))}),
])  # fmt: skip
def test_a_configuration_that_would_raise_or_mislead_is_refused_when_built(build: Any) -> None:
    with pytest.raises(ap.AnchorsInvalid):
        build()


def test_an_issuer_without_a_host_is_refused_when_built() -> None:
    with pytest.raises(ap.AnchorsInvalid):
        ap.Anchors({"https:///x": _anchor(issuer="https:///x")})


def test_a_rank_with_an_unhashable_member_is_refused_when_built() -> None:
    with pytest.raises(ap.AnchorsInvalid):
        ap.Anchors({ISS: _anchor()}, rank=_bad({AUTH: ([ISS],)}))


def test_a_key_that_is_not_a_key_object_is_refused_when_built() -> None:
    with pytest.raises(ap.AnchorsInvalid):
        ap.Anchors({ISS: _anchor(keys={"k1": _bad("not a key")})})


# Nothing after the colon, a digit first, white space inside: each is no absolute URI wherever one is read.
@pytest.mark.parametrize("uri", ["https:", "1ttp://x.example/a", "https://idp.example.net/tenant 42", "https://idp.example.net/ten\tant"],
                         ids=["bare-scheme", "digit-first", "space", "tab"])  # fmt: skip
def test_an_absolute_uri_needs_a_letter_first_something_after_the_colon_and_no_white_space(uri: str) -> None:
    assert got(check(jws(body(bindings=[{"authority": {"id": uri}, "identifier": "a"}]), HDR))) == ("reject", "members")
    assert got(check(raw_of(body()), anchors(), presenter=ap.Presenter(uri, "alice@idp"))) == ("deny", "bindings")
    with pytest.raises(ap.AnchorsInvalid):
        ap.Anchors({ISS: _anchor()}, rank={uri: (ISS,)})
    with pytest.raises(ap.AnchorsInvalid):
        ap.Anchors({ISS: _anchor(grants=(ap.Grant(uri),))})


def test_verify_refuses_a_caller_error_with_a_type_error() -> None:
    with pytest.raises(TypeError):
        ap.verify(raw_of(body()), anchors={}, now_us=NOW, revocation=GOOD)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ap.verify(raw_of(body()), anchors=anchors(), now_us=float(NOW), revocation=GOOD)  # type: ignore[arg-type]


def _jwk(**over: Any) -> dict[str, Any]:
    numbers = KEY.public_key().public_numbers()
    jwk: dict[str, Any] = {"kty": "EC", "crv": "P-256", "alg": "ES256", "kid": "k1",
                           "x": b64(numbers.x.to_bytes(32)), "y": b64(numbers.y.to_bytes(32))}  # fmt: skip
    jwk.update(over)
    return jwk


def test_a_jwks_entry_becomes_its_key() -> None:
    keys = ap.keys_of_jwks({"keys": [_jwk()]})
    assert keys["k1"].public.public_numbers() == KEY.public_key().public_numbers()


@pytest.mark.parametrize("jwks", [
    {"keys": [_jwk(), _jwk()]}, {"keys": {}}, {}, [], {"keys": ["x"]}, {"keys": [_jwk(kty="RSA")]},
    {"keys": [_jwk(crv="P-384")]}, {"keys": [_jwk(alg="ES384")]}, {"keys": [_jwk(kid="")]}, {"keys": [_jwk(kid=5)]},
    {"keys": [_jwk(d="AAAA")]}, {"keys": [_jwk(x="AAAA")]}, {"keys": [_jwk(x=5)]}, {"keys": [_jwk(x="A" * 43 + "=")]},
    {"keys": [_jwk(y=b64(b"\x00" * 31 + b"\x01"))]}, {"keys": [_jwk(x="A" * 42 + "B")]}, {"keys": [_jwk(x="A")]},
])  # fmt: skip
def test_a_jwks_entry_that_is_not_one_p256_public_key_is_refused(jwks: Any) -> None:
    with pytest.raises(ap.AnchorsInvalid):
        ap.keys_of_jwks(jwks)


def test_a_jwks_entry_of_another_key_type_is_refused_by_its_kty() -> None:
    with pytest.raises(ap.AnchorsInvalid, match="ES256 P-256 key with a kid"):
        ap.keys_of_jwks({"keys": [_jwk(kty="RSA", n=b64(b"\x01" * 256), e=b64(b"\x01\x00\x01"))]})


def test_a_jwks_entry_of_another_curve_names_the_curve_rule() -> None:
    with pytest.raises(ap.AnchorsInvalid, match="ES256 P-256 key with a kid"):
        ap.keys_of_jwks({"keys": [_jwk(crv="P-384")]})


def test_a_jwks_entry_with_a_private_member_names_the_private_key() -> None:
    with pytest.raises(ap.AnchorsInvalid, match="private key"):
        ap.keys_of_jwks({"keys": [_jwk(d="AAAA")]})


def test_ranked_applies_one_order_to_each_authority() -> None:
    assert ap.ranked([ISS, ISS2], [AUTH, "https://b.example"]) == {AUTH: (ISS, ISS2), "https://b.example": (ISS, ISS2)}


# --- verify round 1 repairs: each probe input of the r1 verdict is a test ---------------------------------------------


@pytest.mark.parametrize("path", ["/revocation/..;/admin", "/revocation/..%3b/admin", "/revocation/..%3B/admin",
                                  "/revocation/%252e%252e/admin", "/revocation/%c0%ae%c0%ae/admin", "/revocation;x/a",
                                  "/revocation/a%20b", "/revocation/a@b", "/revocation/a:b", "/revocation/a!b",
                                  "/revocation/%41"])  # fmt: skip
def test_a_status_path_outside_the_unreserved_allowlist_denies(path: str) -> None:
    uri = "https://status.example.net" + path + "?subject={subject}"
    raw = jws(body(status={"revocation_check": {"uri": uri}}), {"alg": "ES256", "kid": "k1"})
    assert got(check(raw, anchors(responders=(RESPONDER,)))) == ("deny", "status")


@pytest.mark.parametrize("prefix", ["https://status.example.net/revocation;x", "https://status.example.net/a%2Fb",
                                    "https://status.example.net/..;", "https://status.example.net/a%41",
                                    "https://status.example.net/r#", "https://status.example.net/r?",
                                    "https:///revocation", "https://:443/revocation"])  # fmt: skip
def test_a_responder_prefix_outside_the_allowlist_is_refused_when_built(prefix: str) -> None:
    with pytest.raises(ap.AnchorsInvalid):
        anchors(responders=(prefix,))


def test_a_responder_prefix_with_a_trailing_slash_matches_its_segments() -> None:
    raw = raw_of(body(status={"revocation_check": {"uri": RESPONDER + "/v1?subject={subject}"}}))
    assert got(check(raw, anchors(responders=(RESPONDER + "/",)))) == ("accept", "revocation")


def test_sign_refuses_a_window_that_has_ended() -> None:
    passport = body(valid_from="2000-01-01T00:00:00Z", valid_to="2000-01-02T00:00:00Z")
    with pytest.raises(ValueError):
        ap.sign(passport, KEY, "k1", now_us=NOW)
    with pytest.raises(ValueError):
        ap.sign(body(), KEY, "k1", now_us=micros("2026-12-30T00:00:00Z"))
    with pytest.raises(TypeError):
        ap.sign(body(), KEY, "k1", now_us=float(NOW))  # type: ignore[arg-type]


def test_sign_accepts_a_window_that_has_not_started() -> None:
    signed = ap.sign(body(valid_from="2026-11-01T00:00:00Z"), KEY, "k1", now_us=NOW)
    assert got(check(json.dumps(signed).encode())) == ("reject", "validity")


@pytest.mark.parametrize("member, value", [("subject", "s" * 2049), ("issuer", ISS + "/" + "i" * 2048)])
def test_a_subject_or_issuer_beyond_the_caller_rules_bound_rejects_at_members(member: str, value: str) -> None:
    with pytest.raises(ValueError):
        ap.sign(body(**{member: value}), KEY, "k1", now_us=NOW)
    a = ap.Anchors({value: ap.IssuerAnchor(value, {"k1": PUB})}) if member == "issuer" else anchors()
    raw = jws(body(**{member: value}), {"alg": "ES256", "kid": "k1"})
    assert got(check(raw, a, revocation=answer(value if member == "subject" else "alice"))) == ("reject", "members")


def test_a_subject_at_the_bound_is_read() -> None:
    subject = "s" * 2048
    assert got(check(raw_of(body(subject=subject)), revocation=answer(subject))) == ("accept", "revocation")


@pytest.mark.parametrize("presenter", [ap.Presenter(AUTH, "i" * 2049), ap.Presenter(AUTH + "/" + "a" * 2048, "x")],
                         ids=["identifier", "authority"])  # fmt: skip
def test_a_presenter_field_beyond_the_bound_denies_at_bindings(presenter: ap.Presenter) -> None:
    assert got(check(raw_of(body()), presenter=presenter)) == ("deny", "bindings")


@pytest.mark.parametrize("received", [None, 1.5, "now"])
def test_a_revocation_answer_with_no_integer_receipt_time_denies_and_never_raises(received: Any) -> None:
    response = pc.Response(status=200, body=GOOD.body, cache_control=(), age=(), requested_at_us=NOW,
                           received_at_us=received)
    assert got(check(raw_of(body()), revocation=response)) == ("deny", "revocation")


@pytest.mark.parametrize("spelling", [b"0.1", b"0.10000000000000000001", b"0.1000000000000000055511151231257827021181583404541015625",
                                      b"1e-1", b"0.10e0"])  # fmt: skip
def test_jcs_reads_every_spelling_of_one_double_as_the_signed_value(spelling: bytes) -> None:
    """RFC 8785 by design: the verified value is the parsed double. This is the documented behaviour, not a refusal."""
    raw = raw_of(body(x=0.1)).replace(b'"x": 0.1', b'"x": ' + spelling)
    verdict = check(raw)
    assert got(verdict) == ("accept", "revocation") and verdict.passport is not None and verdict.passport["x"] == 0.1


def test_an_inexact_spelling_below_the_bound_reads_as_the_signed_integer() -> None:
    raw = raw_of(body(x=9007199254740991)).replace(b'"x": 9007199254740991', b'"x": 9007199254740991.4')
    assert got(check(raw)) == ("accept", "revocation")


@pytest.mark.parametrize("number", [b"9007199254740991.5", b"9007199254740992.0", b"9007199254740993", b"1e16"])
def test_a_spelling_at_or_beyond_the_bound_rejects(number: bytes) -> None:
    raw = raw_of(body(x=1)).replace(b'"x": 1', b'"x": ' + number)
    assert got(check(raw)) == ("reject", "signature")


@pytest.mark.parametrize("path", ["/revocation/...", "/revocation/..../admin", "/.../revocation"])
def test_a_segment_made_only_of_dots_denies(path: str) -> None:
    for base in ("https://status.example.net", ISS):
        raw = jws(body(status={"revocation_check": {"uri": base + path + "?subject={subject}"}}), {"alg": "ES256", "kid": "k1"})
        assert got(check(raw, anchors(responders=(RESPONDER,)))) == ("deny", "status")


@pytest.mark.parametrize("prefix", ["https://status.example.net/rev/...", "https://status.example.net/...."])
def test_a_responder_prefix_with_a_dots_only_segment_is_refused(prefix: str) -> None:
    with pytest.raises(ap.AnchorsInvalid):
        anchors(responders=(prefix,))
